#!/usr/bin/env python3
"""
exposure_mapper.py - External Exposure Mapper (v1)

Maps an organization's internet-facing attack surface from its root domains
(and, optionally, IP ranges it owns) and writes a self-contained HTML dashboard
for exposure management, plus CSV and JSON exports.

v1 uses free sources and light, non-destructive active checks:
  * Certificate Transparency (crt.sh, CertSpotter fallback) for subdomains
  * Built-in / custom wordlist DNS brute force (wildcard-aware)
  * DNS and email posture: MX, NS, SPF, DMARC, CAA, DNSSEC, zone-transfer test
  * Dangling CNAME / subdomain-takeover detection
  * TCP connect scan of a curated list of high-signal ports (no root needed)
  * Banner and HTTP fingerprinting, TLS certificate + legacy-protocol checks
  * VPN / edge-appliance portal detection (Fortinet, GlobalProtect, Cisco, Ivanti, Citrix ...)
  * Offline version -> CVE / end-of-life rule matching
  * Safe unauthenticated-access checks (Redis PING, Elasticsearch /, Docker /version,
    anonymous FTP, exposed .git / .env / server-status ...)

v1.3 adds opt-in Shodan enrichment (--shodan): UDP and non-standard ports seen by a third party,
confirmed by the live scan where possible. The API key is read ONLY from SHODAN_API_KEY.
v2 (planned): Shodan / Censys search pivots and ASN / netblock discovery.

ONLY RUN AGAINST ASSETS YOU OWN OR HAVE WRITTEN AUTHORIZATION TO TEST.

Python 3.9+.  Recommended extras:  pip install dnspython cryptography
"""

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import string
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings

warnings.filterwarnings("ignore", category=DeprecationWarning, message=".*TLSv1.*")

try:
    import dns.exception
    import dns.query
    import dns.rdatatype
    import dns.resolver
    import dns.zone
    HAVE_DNSPY = True
except BaseException:  # pragma: no cover
    HAVE_DNSPY = False

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    HAVE_CRYPTO = True
except BaseException:  # pragma: no cover  (broken installs can raise pyo3 PanicException)
    HAVE_CRYPTO = False

VERSION = "1.3.0"
UA = f"ExposureMapper/{VERSION} (+authorized external exposure assessment)"
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}

# --------------------------------------------------------------------------- #
# Knowledge base
# --------------------------------------------------------------------------- #

# port: (service, severity if internet-exposed, why it matters)
PORT_DB = {
    21: ("FTP", "high", "Cleartext file transfer; credentials can be sniffed and it is a common brute-force target."),
    22: ("SSH", "medium", "Remote administration should be limited to VPN or allow-listed source IPs."),
    23: ("Telnet", "critical", "Cleartext remote shell. Should never be internet-facing."),
    25: ("SMTP", "info", "Expected on mail gateways only."),
    53: ("DNS", "info", "Expected on authoritative DNS servers only."),
    80: ("HTTP", "info", "Web service; should redirect to HTTPS."),
    102: ("Siemens S7", "critical", "OT/ICS protocol exposed to the internet; no authentication."),
    110: ("POP3", "medium", "Legacy mail protocol, often cleartext."),
    111: ("rpcbind", "high", "RPC portmapper; enables NFS/RPC enumeration and DDoS amplification."),
    135: ("MS-RPC", "critical", "Windows RPC endpoint mapper; internal-only service."),
    139: ("NetBIOS-SSN", "critical", "Windows file sharing; internal-only service."),
    143: ("IMAP", "medium", "Legacy mail protocol, often cleartext."),
    389: ("LDAP", "high", "Directory service; allows AD enumeration if anonymous bind is permitted."),
    443: ("HTTPS", "info", "Web service."),
    445: ("SMB", "critical", "Windows file sharing; worm and ransomware vector (e.g. EternalBlue)."),
    465: ("SMTPS", "info", "Mail submission over TLS."),
    502: ("Modbus", "critical", "OT/ICS protocol with no authentication; direct process control."),
    587: ("SMTP Submission", "info", "Mail submission."),
    636: ("LDAPS", "medium", "Directory service should not be internet-facing."),
    873: ("rsync", "high", "Often allows unauthenticated module listing and download."),
    993: ("IMAPS", "low", "Mail access; ensure modern auth and MFA."),
    995: ("POP3S", "low", "Legacy mail access; ensure modern auth and MFA."),
    1194: ("OpenVPN", "info", "VPN endpoint."),
    1433: ("MSSQL", "critical", "Database exposed to the internet; brute force and xp_cmdshell RCE risk."),
    1521: ("Oracle DB", "critical", "Database exposed to the internet."),
    1723: ("PPTP VPN", "high", "PPTP is cryptographically broken (MS-CHAPv2); replace it."),
    1883: ("MQTT", "high", "IoT message broker; frequently unauthenticated."),
    2049: ("NFS", "high", "Network file shares exposed to the internet."),
    2375: ("Docker API", "critical", "Unauthenticated Docker API gives full host takeover."),
    2376: ("Docker API (TLS)", "high", "Container management API exposed to the internet."),
    3000: ("HTTP-alt", "low", "Often Grafana / Node.js dev servers."),
    3306: ("MySQL", "critical", "Database exposed to the internet."),
    3389: ("RDP", "critical", "Top ransomware initial-access vector; place behind VPN or RD Gateway with MFA."),
    4443: ("HTTPS-alt", "info", "Alternate HTTPS; common for VPN and admin portals."),
    5000: ("HTTP-alt", "low", "Often dev servers, Docker registry, Synology DSM."),
    5432: ("PostgreSQL", "critical", "Database exposed to the internet."),
    5900: ("VNC", "critical", "Remote desktop, often weak or no authentication."),
    5985: ("WinRM (HTTP)", "high", "Windows remote management exposed to the internet."),
    5986: ("WinRM (HTTPS)", "high", "Windows remote management exposed to the internet."),
    6379: ("Redis", "critical", "In-memory datastore; frequently unauthenticated, leads to RCE."),
    6443: ("Kubernetes API", "high", "Cluster control plane exposed to the internet."),
    7001: ("WebLogic", "high", "Repeated target of KEV-listed deserialization RCEs."),
    8000: ("HTTP-alt", "low", "Alternate HTTP; often dev or admin services."),
    8080: ("HTTP-alt", "low", "Alternate HTTP / proxy; often admin consoles."),
    8443: ("HTTPS-alt", "low", "Alternate HTTPS; often admin or VPN portals."),
    8888: ("HTTP-alt", "low", "Alternate HTTP; often Jupyter or admin services."),
    9000: ("HTTP-alt", "low", "Often SonarQube, Portainer, PHP-FPM."),
    9200: ("Elasticsearch", "critical", "Search cluster; frequently unauthenticated data exposure."),
    9443: ("HTTPS-alt", "low", "Alternate HTTPS; often management consoles."),
    10000: ("Webmin", "high", "Server administration panel."),
    10250: ("Kubelet", "high", "Kubelet API can allow command execution in pods."),
    10443: ("HTTPS-alt", "info", "Common Fortinet SSL-VPN port."),
    11211: ("Memcached", "high", "Unauthenticated cache; data exposure and DDoS amplification."),
    20000: ("DNP3", "critical", "OT/ICS protocol exposed to the internet."),
    27017: ("MongoDB", "critical", "Database exposed to the internet."),
    44818: ("EtherNet/IP", "critical", "OT/ICS protocol exposed to the internet."),
    1911: ("Niagara Fox", "critical", "Building-automation (Tridium Niagara) protocol exposed to the internet."),
    4911: ("Niagara Fox (TLS)", "critical", "Building-automation (Tridium Niagara) protocol exposed to the internet."),
    1962: ("PCWorx", "critical", "Phoenix Contact PLC protocol exposed to the internet."),
    2404: ("IEC 60870-5-104", "critical", "Grid/SCADA telecontrol protocol exposed to the internet."),
    2455: ("CODESYS", "critical", "PLC runtime protocol exposed to the internet."),
    4840: ("OPC UA", "critical", "Industrial data/control protocol exposed to the internet."),
    9600: ("OMRON FINS", "critical", "OMRON PLC protocol exposed to the internet."),
    20547: ("ProConOS", "critical", "PLC runtime protocol exposed to the internet."),
    8009: ("AJP", "high", "Tomcat AJP connector; Ghostcat (CVE-2020-1938) file read / RCE."),
    8040: ("ScreenConnect", "high", "ConnectWise ScreenConnect remote-support server (CVE-2024-1709, KEV)."),
    8041: ("ScreenConnect relay", "medium", "ConnectWise ScreenConnect relay."),
    5938: ("TeamViewer", "medium", "Remote-access software exposed."),
    4848: ("GlassFish admin", "high", "Java application server admin console."),
    8088: ("HTTP-alt", "low", "Often Hadoop YARN / Splunk web."),
    8089: ("Splunk mgmt", "medium", "Splunk management API."),
    9090: ("HTTP-alt", "low", "Often Prometheus / Cockpit / WebSphere admin."),
}
OT_PORTS = {102, 502, 1911, 1962, 2404, 2455, 4840, 4911, 9600, 20000, 20547, 44818}
REMOTE_ADMIN_PORTS = {22, 23, 3389, 5900, 5938, 5985, 5986, 8040}
DATA_PORTS = {1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 2049, 873}
DEFAULT_PORTS = sorted(PORT_DB)
# UDP services are never probed by this tool; they are reported only when Shodan has seen them.
UDP_DB = {
    53: ("DNS", "info", "Expected on authoritative DNS servers only."),
    69: ("TFTP", "high", "Unauthenticated file transfer, often holding device configurations."),
    123: ("NTP", "info", "Time service; check that it cannot be used for amplification."),
    137: ("NetBIOS-NS", "medium", "Windows name service; internal-only."),
    161: ("SNMP", "high", "Device management; default community strings expose configuration."),
    389: ("CLDAP", "medium", "Directory service; DDoS amplification."),
    443: ("HTTP/3 (QUIC)", "info", "Normal for modern web servers and CDNs."),
    500: ("IKE / IPsec VPN", "low", "VPN endpoint; keep the edge device on current firmware."),
    623: ("IPMI", "high", "Server out-of-band management; password hashes can be retrieved without logging in."),
    1434: ("MSSQL Browser", "medium", "Reveals SQL Server instances."),
    1900: ("SSDP / UPnP", "medium", "Device discovery; DDoS amplification."),
    2222: ("EtherNet/IP implicit I/O", "high", "OT/ICS protocol exposed to the internet."),
    3389: ("RDP (UDP)", "high", "Remote Desktop transport; place behind VPN or RD Gateway with MFA."),
    4500: ("IKE NAT-T / IPsec VPN", "low", "VPN endpoint; keep the edge device on current firmware."),
    5060: ("SIP", "low", "Voice signalling; toll-fraud and brute-force target."),
    11211: ("Memcached", "high", "Data exposure and DDoS amplification."),
    44818: ("EtherNet/IP", "high", "OT/ICS protocol exposed to the internet."),
    47808: ("BACnet", "high", "Building-automation protocol with no authentication."),
}
OT_UDP_PORTS = {2222, 44818, 47808}
# Shodan module prefix -> usual TCP port, to recognise risky services on non-standard ports
SHODAN_MODULES = {"ssh": 22, "telnet": 23, "ftp": 21, "rdp": 3389, "vnc": 5900, "smb": 445, "mysql": 3306, "ms-sql": 1433,
                  "postgresql": 5432, "mongodb": 27017, "redis": 6379, "elastic": 9200, "memcache": 11211, "docker": 2375,
                  "ldap": 389, "winrm": 5985, "modbus": 502, "s7": 102, "ethernetip": 44818, "dnp3": 20000, "fox": 1911,
                  "opc-ua": 4840, "iec-104": 2404, "codesys": 2455, "omron": 9600, "pcworx": 1962, "proconos": 20547}
SHODAN_STALE_DAYS = 90     # older observations never carry more than low severity
SHODAN_NOISY_PORTS = 50    # more ports than this on one IP is a tarpit / honeypot, not real services
WEB_PORTS = [80, 443, 3000, 4443, 4848, 5000, 7001, 8000, 8040, 8080, 8088, 8089, 8443, 8888, 9000, 9090, 9443, 10000, 10443]
TLS_ONLY_PORTS = {465, 636, 993, 995, 2376, 5986, 6443, 10250}
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900, 5432}
LEGACY_TLS_PORTS = {443, 4443, 8443, 9443, 10443}

BRUTE_WORDS = """www mail webmail owa autodiscover remote vpn sslvpn ssl-vpn gp globalprotect
ra access portal citrix gateway netscaler secure sso adfs sts login auth idp okta
dev development staging stage test uat qa demo sandbox preprod api api-dev apis app apps
admin administrator manage management mgmt console dashboard monitor grafana kibana
jenkins git gitlab jira confluence wiki help support status files ftp sftp share
cloud backup db sql mysql intranet extranet internal corp ns1 ns2 smtp mx mx1
exchange lync teams meet rdweb rds rdgateway gw fw firewall edge proxy cdn static
shop store blog crm erp hr payroll partner partners vendor b2b ehs scada ot""".split()

# CNAME target suffix -> body fingerprint seen when the resource is unclaimed
TAKEOVER_SIGS = {
    "s3.amazonaws.com": "NoSuchBucket",
    "s3-website": "NoSuchBucket",
    "cloudfront.net": "The request could not be satisfied",
    "azurewebsites.net": "404 Web Site not found",
    "cloudapp.net": "",
    "cloudapp.azure.com": "",
    "trafficmanager.net": "",
    "blob.core.windows.net": "The specified resource does not exist",
    "azureedge.net": "",
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "herokudns.com": "No such app",
    "myshopify.com": "Sorry, this shop is currently unavailable",
    "wordpress.com": "Do you want to register",
    "zendesk.com": "Help Center Closed",
    "fastly.net": "Fastly error: unknown domain",
    "ghost.io": "Domain error",
    "pantheonsite.io": "The gods are wise",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
    "readme.io": "Project doesnt exist",
    "elasticbeanstalk.com": "",
    "unbouncepages.com": "The requested URL was not found on this server",
}

# Hosts CNAMEd to shared CDN / PaaS / SaaS infrastructure get web-only checks
# (no full port scan) because the IPs are shared with other tenants.
SHARED_INFRA = [
    "cloudfront.net", "akamaiedge.net", "akamai.net", "edgekey.net", "edgesuite.net",
    "azureedge.net", "azurefd.net", "azurewebsites.net", "cloudflare.net", "fastly.net",
    "herokuapp.com", "herokudns.com", "github.io", "netlify.app", "netlify.com",
    "vercel-dns.com", "vercel.app", "wpengine.com", "myshopify.com", "shopify.com",
    "zendesk.com", "salesforce.com", "force.com", "hubspot.net", "hs-sites.com",
    "squarespace.com", "wixdns.net", "pantheonsite.io", "googlehosted.com",
    "ghs.google.com", "s3.amazonaws.com", "s3-website", "blob.core.windows.net",
    "office.com", "outlook.com", "microsoftonline.com", "lync.com", "okta.com",
    "unbouncepages.com", "readme.io", "statuspage.io", "atlassian.net",
]

# (product, path, body/header markers - any match, lower-case)
VPN_SIGS = [
    ("Fortinet FortiGate SSL-VPN", "/remote/login", ["fgt_lang", "/remote/fgt_", "fortinet", "svpncookie"]),
    ("Palo Alto GlobalProtect", "/global-protect/login.esp", ["globalprotect", "global-protect/portal"]),
    ("Cisco ASA / FTD AnyConnect", "/+CSCOE+/logon.html", ["webvpn", "+cscoe+", "anyconnect"]),
    ("Ivanti / Pulse Connect Secure", "/dana-na/auth/url_default/welcome.cgi", ["dana-na", "pulse secure", "ivanti"]),
    ("Citrix NetScaler Gateway", "/vpn/index.html", ["netscaler", "citrix gateway", "/vpn/resources/", "nsc_"]),
    ("SonicWall SSL-VPN", "/cgi-bin/welcome", ["sonicwall", "sslvpn"]),
    ("Check Point Mobile Access", "/sslvpn/Login/Login", ["check point", "checkpoint", "cpvpn"]),
    ("F5 BIG-IP APM", "/my.policy", ["mrhsession", "f5_st", "/my.policy", "f5 networks"]),
    ("Microsoft RD Web / RD Gateway", "/RDWeb/", ["rdweb", "remote desktop web access", "tswa"]),
]
# High-value internet-facing apps repeatedly exploited for initial access.
# (product, path, markers, severity, note)
APP_SIGS = [
    ("ConnectWise ScreenConnect", "/SetupWizard.aspx", ["screenconnect", "connectwise"], "high", "e.g. CVE-2024-1709 (KEV)"),
    ("Progress MOVEit Transfer", "/human.aspx", ["moveit"], "high", "e.g. CVE-2023-34362 (KEV)"),
    ("Fortra GoAnywhere MFT", "/goanywhere/", ["goanywhere"], "high", "e.g. CVE-2023-0669, CVE-2025-10035 (KEV)"),
    ("CrushFTP", "/WebInterface/login.html", ["crushftp"], "high", "e.g. CVE-2024-4040, CVE-2025-31161 (KEV)"),
    ("Cleo Harmony/VLTrader/LexiCom", "/Synchronization", ["cleo", "vltrader", "lexicom"], "high", "e.g. CVE-2024-50623 (KEV)"),
    ("Citrix StoreFront", "/Citrix/StoreWeb/", ["storefront", "citrix receiver", "ctxs.loginbox"], "medium", "pair with NetScaler patch status"),
    ("Microsoft AD FS", "/adfs/ls/idpinitiatedsignon.aspx", ["idpinitiatedsignon", "ad fs", "adfs"], "medium", "password spraying / token theft target"),
    ("VMware vCenter", "/ui/", ["vsphere-client", "vmware vsphere", "vcenter"], "high", "e.g. CVE-2024-38812, CVE-2021-21985 (KEV)"),
    ("VMware Horizon", "/portal/info.jsp", ["clientversion", "vmware horizon"], "high", "e.g. Log4Shell CVE-2021-44228 (KEV)"),
    ("Atlassian Confluence", "/login.action", ["confluence", "ajs-version-number"], "high", "e.g. CVE-2023-22515, CVE-2023-22527 (KEV)"),
    ("Oracle WebLogic", "/console/login/LoginForm.jsp", ["weblogic", "oracle-console"], "high", "e.g. CVE-2020-14882 (KEV)"),
    ("Ivanti EPMM (MobileIron)", "/mifs/user/login.jsp", ["mobileiron", "ivanti endpoint manager"], "high", "e.g. CVE-2023-35078 (KEV)"),
    ("FortiGate admin console", "/login?redir=%2F", ["ftnt-fortinet-grid", "fortigate", "fortinet"], "high", "e.g. CVE-2024-55591 (KEV); management must never be internet-facing"),
]

VPN_KEV_EXAMPLES = {
    "Fortinet": "e.g. CVE-2024-21762, CVE-2023-27997, CVE-2022-42475",
    "Palo Alto": "e.g. CVE-2024-3400",
    "Cisco": "e.g. CVE-2023-20269, CVE-2020-3452",
    "Ivanti": "e.g. CVE-2025-0282, CVE-2023-46805 / CVE-2024-21887",
    "Citrix": "e.g. CVE-2025-5777 (CitrixBleed 2), CVE-2023-4966 (CitrixBleed), CVE-2019-19781",
    "SonicWall": "e.g. CVE-2024-53704, CVE-2024-40766",
    "Check Point": "e.g. CVE-2024-24919",
    "F5": "e.g. CVE-2022-1388, CVE-2023-46747",
    "Microsoft RD": "brute force / password spraying; ensure RD Gateway with MFA",
}

ADMIN_TITLES = [
    (r"jenkins", "Jenkins"), (r"grafana", "Grafana"), (r"kibana", "Kibana"),
    (r"phpmyadmin", "phpMyAdmin"), (r"apache tomcat", "Apache Tomcat"), (r"webmin", "Webmin"),
    (r"pfsense", "pfSense"), (r"fortigate|fortinet", "Fortinet admin"), (r"outlook web|outlook$", "Outlook Web Access"),
    (r"sonarqube", "SonarQube"), (r"portainer", "Portainer"), (r"rabbitmq", "RabbitMQ"),
    (r"jupyter", "Jupyter"), (r"vcenter|vsphere", "VMware vSphere"), (r"idrac|integrated dell remote", "Dell iDRAC"),
    (r"ilo |hpe? integrated lights", "HPE iLO"), (r"synology|diskstation", "Synology DSM"),
    (r"router|routeros|mikrotik", "Router admin"), (r"unifi", "UniFi controller"),
    (r"wordpress.*log in|wp-login", "WordPress login"), (r"gitlab", "GitLab"), (r"argo cd", "Argo CD"),
    (r"prometheus", "Prometheus"), (r"zabbix", "Zabbix"), (r"nagios", "Nagios"), (r"cpanel|whm", "cPanel/WHM"),
]
DEFAULT_PAGES = [
    ("iis windows server", "IIS default page"), ("apache2 ubuntu default page", "Apache default page"),
    ("apache2 debian default page", "Apache default page"), ("welcome to nginx", "nginx default page"),
    ("test page for the apache", "Apache test page"), ("it works!", "Apache 'It works!' page"),
]

# Safe, read-only paths. (path, label, regex that must match the body, severity)
SENSITIVE_PATHS = [
    ("/.git/HEAD", "Exposed .git repository", r"(?m)^ref:\s*refs/", "high"),
    ("/.git/config", "Exposed .git/config (may contain credentials)", r"\[core\]|\[remote ", "high"),
    ("/.svn/entries", "Exposed Subversion metadata", r"^\d+\s*$|svn:", "medium"),
    ("/actuator/heapdump", "Spring Boot heapdump exposed", r"JAVA PROFILE", "critical"),
    ("/web.config", "web.config exposed", r"<configuration>", "high"),
    ("/.aws/credentials", "AWS credentials file exposed", r"aws_access_key_id", "critical"),
    ("/swagger.json", "API schema exposed (swagger.json)", r"\"swagger\"\s*:|\"openapi\"\s*:", "low"),
    ("/.env", "Exposed .env file", r"(?m)^(APP_KEY|DB_PASSWORD|DB_HOST|AWS_[A-Z_]+|SECRET[A-Z_]*|API_KEY)\s*=", "critical"),
    ("/server-status", "Apache server-status exposed", r"Apache Server Status for", "medium"),
    ("/phpinfo.php", "phpinfo() page exposed", r"<title>PHP \d|phpinfo\(\)", "medium"),
    ("/actuator/env", "Spring Boot actuator /env exposed", r"\"propertySources\"", "high"),
    ("/.DS_Store", "Exposed .DS_Store file", r"Bud1", "low"),
]

# Version fingerprints: (product, regex with one capture group)
FINGERPRINTS = [
    ("OpenSSH (Windows)", r"OpenSSH_for_Windows_([0-9][0-9.]*)"),
    ("OpenSSH", r"OpenSSH[_-](?!for_Windows)([0-9][0-9.]*p?\d*)"),
    ("Apache httpd", r"Apache/(\d+\.\d+\.\d+)"),
    ("nginx", r"nginx/(\d+\.\d+\.\d+)"),
    ("Microsoft-IIS", r"Microsoft-IIS/(\d+\.\d+)"),
    ("PHP", r"PHP/(\d+\.\d+\.\d+)"),
    ("OpenSSL", r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)"),
    ("vsFTPd", r"vsFTPd (\d+\.\d+\.\d+)"),
    ("ProFTPD", r"ProFTPD (\d+\.\d+\.\d+[a-z]?)"),
    ("Exim", r"Exim (\d+\.\d+(?:\.\d+)?)"),
    ("Apache Tomcat", r"Apache Tomcat/(\d+\.\d+\.\d+)"),
    ("lighttpd", r"lighttpd/(\d+\.\d+\.\d+)"),
    ("Microsoft Exchange", r"X-OWA-Version:\s*([\d.]+)"),
    ("Jenkins", r"X-Jenkins:\s*([\d.]+)"),
    ("MySQL", r"\x0a(\d+\.\d+\.\d+)[-\w.]*\x00"),
    ("Apache Tomcat", r"Apache Tomcat/(\d+\.\d+\.\d+)"),
    ("Atlassian Confluence", r"ajs-version-number\" content=\"([\d.]+)"),
    ("Microsoft Exchange", r"/owa/auth/(15\.\d+\.\d+(?:\.\d+)?)/"),
    ("PostgreSQL", r"PostgreSQL (\d+\.\d+)"),
    ("Jetty", r"Jetty\((\d+\.\d+\.\d+)"),
    ("Microsoft HTTPAPI", r"Microsoft-HTTPAPI/(\d+\.\d+)"),
]

# Offline vulnerability / EOL rules. Banner-based: always validate before acting.
# ranges: list of (min_inclusive or None, max_exclusive or None); "eq": exact versions.
VULN_RULES = [
    {"product": "OpenSSH", "ranges": [("8.5p1", "9.8p1"), (None, "4.4p1")], "id": "CVE-2024-6387", "sev": "high",
     "title": "OpenSSH 'regreSSHion' unauthenticated RCE (CVE-2024-6387)", "kev": False,
     "fix": "Upgrade OpenSSH to 9.8p1+ (or the patched distro package) and restrict SSH to VPN/allow-listed IPs."},
    {"product": "OpenSSH", "ranges": [(None, "7.7")], "id": "CVE-2018-15473", "sev": "medium",
     "title": "OpenSSH username enumeration (CVE-2018-15473)", "kev": False,
     "fix": "Upgrade OpenSSH; restrict SSH exposure."},
    {"product": "Apache httpd", "eq": ["2.4.49"], "id": "CVE-2021-41773", "sev": "critical",
     "title": "Apache 2.4.49 path traversal / RCE (CVE-2021-41773)", "kev": True,
     "fix": "Upgrade Apache httpd to the current 2.4.x release immediately."},
    {"product": "Apache httpd", "eq": ["2.4.49", "2.4.50"], "id": "CVE-2021-42013", "sev": "critical",
     "title": "Apache 2.4.49/2.4.50 path traversal / RCE (CVE-2021-42013)", "kev": True,
     "fix": "Upgrade Apache httpd to the current 2.4.x release immediately."},
    {"product": "Apache httpd", "ranges": [("2.4.0", "2.4.56")], "id": "CVE-2023-25690", "sev": "high",
     "title": "Apache mod_proxy HTTP request smuggling (CVE-2023-25690)", "kev": False,
     "fix": "Upgrade Apache httpd to 2.4.56+ (exploitable only with certain mod_proxy RewriteRule configs)."},
    {"product": "Apache httpd", "ranges": [("2.4.0", "2.4.60")], "id": "CVE-2024-38475", "sev": "high",
     "title": "Apache mod_rewrite output escaping flaw (CVE-2024-38475)", "kev": True,
     "fix": "Upgrade Apache httpd to 2.4.60+."},
    {"product": "Apache httpd", "ranges": [(None, "2.4.0")], "id": "EOL", "sev": "high",
     "title": "End-of-life Apache httpd (< 2.4)", "kev": False, "fix": "Migrate to a supported Apache 2.4.x release."},
    {"product": "nginx", "ranges": [("0.6.18", "1.20.1")], "id": "CVE-2021-23017", "sev": "high",
     "title": "nginx resolver off-by-one (CVE-2021-23017)", "kev": False,
     "fix": "Upgrade nginx to 1.20.1+ (exploitable when the 'resolver' directive is used)."},
    {"product": "Microsoft-IIS", "eq": ["6.0"], "id": "CVE-2017-7269", "sev": "critical",
     "title": "IIS 6.0 WebDAV RCE (CVE-2017-7269) on end-of-life Windows Server 2003", "kev": True,
     "fix": "Decommission or migrate this server; Windows Server 2003 is long unsupported."},
    {"product": "Microsoft-IIS", "ranges": [(None, "10.0")], "id": "EOL", "sev": "high",
     "title": "IIS version implies end-of-life Windows Server (2012 R2 or older)", "kev": False,
     "fix": "Migrate to a supported Windows Server release (IIS 10)."},
    {"product": "vsFTPd", "eq": ["2.3.4"], "id": "CVE-2011-2523", "sev": "critical",
     "title": "vsFTPd 2.3.4 backdoor (CVE-2011-2523)", "kev": False, "fix": "Remove this build immediately and investigate the host."},
    {"product": "ProFTPD", "eq": ["1.3.5"], "id": "CVE-2015-3306", "sev": "critical",
     "title": "ProFTPD 1.3.5 mod_copy unauthenticated file copy / RCE (CVE-2015-3306)", "kev": True,
     "fix": "Upgrade ProFTPD and disable mod_copy."},
    {"product": "Exim", "ranges": [(None, "4.92")], "id": "CVE-2019-10149", "sev": "critical",
     "title": "Exim 'Return of the WIZard' RCE (CVE-2019-10149)", "kev": True, "fix": "Upgrade Exim to a current release."},
    {"product": "Exim", "ranges": [("4.92", "4.96.1")], "id": "CVE-2023-42115", "sev": "critical",
     "title": "Exim AUTH out-of-bounds write RCE (CVE-2023-42115)", "kev": False, "fix": "Upgrade Exim to 4.96.1+."},
    {"product": "PHP", "ranges": [("8.1.0", "8.1.29"), ("8.2.0", "8.2.20"), ("8.3.0", "8.3.8")], "id": "CVE-2024-4577",
     "sev": "high", "title": "PHP-CGI argument injection RCE (CVE-2024-4577; Windows + CGI mode)", "kev": True,
     "fix": "Upgrade PHP; critical if PHP runs in CGI mode on Windows."},
    {"product": "PHP", "ranges": [(None, "8.2")], "id": "EOL", "sev": "high",
     "title": "End-of-life PHP version", "kev": False, "fix": "Upgrade to a supported PHP branch (see php.net/supported-versions)."},
    {"product": "PHP", "ranges": [("8.2", "8.3")], "id": "EOL-SOON", "sev": "medium",
     "title": "PHP 8.2 reaches end of security support on 31 Dec 2026", "kev": False, "fix": "Plan upgrade to PHP 8.3+."},
    {"product": "OpenSSL", "ranges": [("1.0.1", "1.0.1g")], "id": "CVE-2014-0160", "sev": "critical",
     "title": "OpenSSL Heartbleed (CVE-2014-0160)", "kev": True, "fix": "Upgrade OpenSSL, revoke and reissue certificates, rotate secrets."},
    {"product": "OpenSSL", "ranges": [(None, "3.5")], "id": "EOL", "sev": "medium",
     "title": "End-of-life OpenSSL branch advertised", "kev": False,
     "fix": "Upgrade to a supported OpenSSL branch (3.5 LTS or newer); check openssl.org release strategy. Distros may backport fixes."},
    {"product": "Microsoft Exchange", "ranges": [(None, "15.2.2562")], "id": "EOL", "sev": "high",
     "title": "End-of-life Microsoft Exchange (2013/2016/2019 support ended; SE is current)", "kev": False,
     "fix": "Migrate to Exchange Server SE or Exchange Online; ensure ESU coverage in the meantime."},
    {"product": "Jenkins", "ranges": [(None, "2.426.3")], "parts": 3, "id": "CVE-2024-23897", "sev": "critical",
     "title": "Jenkins CLI arbitrary file read -> RCE (CVE-2024-23897)", "kev": True,
     "fix": "Upgrade Jenkins to 2.442+ / LTS 2.426.3+ and remove internet exposure."},
    {"product": "Jenkins", "ranges": [(None, "2.442")], "parts": 2, "id": "CVE-2024-23897", "sev": "critical",
     "title": "Jenkins CLI arbitrary file read -> RCE (CVE-2024-23897)", "kev": True,
     "fix": "Upgrade Jenkins to 2.442+ / LTS 2.426.3+ and remove internet exposure."},
    {"product": "Atlassian Confluence", "ranges": [(None, "7.4.17"), ("7.5", "7.13.7"), ("7.14", "7.14.3"), ("7.15", "7.15.2"),
                                                   ("7.16", "7.16.4"), ("7.17", "7.17.4"), ("7.18", "7.18.1")],
     "id": "CVE-2022-26134", "sev": "critical", "title": "Confluence OGNL injection unauthenticated RCE (CVE-2022-26134)", "kev": True,
     "fix": "Upgrade Confluence to a fixed release immediately and check for compromise."},
    {"product": "Atlassian Confluence", "ranges": [("8.0", "8.5.4")], "id": "CVE-2023-22527", "sev": "critical",
     "title": "Confluence template injection RCE (CVE-2023-22527)", "kev": True, "fix": "Upgrade Confluence to 8.5.4+."},
    {"product": "Apache Tomcat", "ranges": [(None, "9.0")], "id": "EOL", "sev": "high",
     "title": "End-of-life Apache Tomcat (8.5 and older)", "kev": False, "fix": "Upgrade to a supported Tomcat branch."},
]

# Governance mapping per finding category: (NIST CSF 2.0, CIS Controls v8)
FRAMEWORK_MAP = {
    "Exposed Service": ("PR.IR-01, ID.AM-03", "CIS 4.4, 12.2"),
    "OT / ICS Exposure": ("PR.IR-01, ID.AM-03", "CIS 12.2, 13.4"),
    "Unauthenticated Access": ("PR.AA-05, PR.PS-01", "CIS 4.1, 6.1"),
    "Vulnerable Version": ("ID.RA-01, PR.PS-02", "CIS 7.1, 7.4, 7.7"),
    "End-of-Life Software": ("ID.AM-08, PR.PS-02", "CIS 2.2, 7.7"),
    "Remote Access / Edge": ("PR.AA-03, PR.IR-01", "CIS 6.4, 12.7, 7.7"),
    "High-Value Application": ("ID.RA-01, PR.PS-02", "CIS 7.7, 12.2"),
    "Exposed Admin Interface": ("PR.AA-05, PR.IR-01", "CIS 4.6, 12.3"),
    "Sensitive Exposure": ("PR.DS-01, PR.PS-01", "CIS 3.3, 16.7"),
    "Subdomain Takeover": ("ID.AM-03, PR.PS-01", "CIS 1.1, 4.1"),
    "DNS & Email": ("PR.PS-01, PR.DS-02", "CIS 9.5"),
    "Certificate": ("PR.DS-02, PR.PS-01", "CIS 3.10"),
    "TLS Configuration": ("PR.DS-02", "CIS 3.10"),
    "Web Misconfiguration": ("PR.PS-01", "CIS 4.1, 16.7"),
    "Information Disclosure": ("PR.PS-01", "CIS 4.1"),
    "Asset Hygiene": ("ID.AM-01, ID.AM-03", "CIS 1.1, 12.1"),
}
SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
ASSET_CLASS_BONUS = {"OT/ICS": 20, "Edge / remote access": 15, "Remote admin": 20, "Identity / messaging": 10,
                     "Data store": 10, "DevOps / admin": 8, "Web": 0, "DNS / email": 0}

REFS = {
    "kev": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    "nvd": "https://nvd.nist.gov/vuln/detail/",
    "dmarc": "https://www.cisa.gov/news-events/directives/bod-18-01-enhance-email-and-web-security",
}

# --------------------------------------------------------------------------- #
# Utilities
# --------------------------------------------------------------------------- #

_print_lock = threading.Lock()
QUIET = False


def log(msg, level="*"):
    if QUIET:
        return
    with _print_lock:
        sys.stderr.write(f"[{level}] {scrub(msg)}\n")
        sys.stderr.flush()


def scrub(v):
    """Remove the Shodan API key from anything about to be logged or written to a report."""
    key = os.environ.get("SHODAN_API_KEY", "").strip()
    if len(key) < 8:
        return v
    if isinstance(v, str):
        return v.replace(key, "[REDACTED]")
    if isinstance(v, dict):
        return {scrub(k): scrub(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [scrub(x) for x in v]
    return v


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def vtuple(v):
    """'8.9p1' -> (8, 9, 16, 1); '1.0.1f' -> (1, 0, 1, 6). Letters map to 1-26."""
    out = []
    for tok in re.findall(r"\d+|[a-z]", str(v).lower()):
        out.append(int(tok) if tok.isdigit() else ord(tok) - 96)
    return tuple(out)


def vcmp(a, b):
    ta, tb = vtuple(a), vtuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return (ta > tb) - (ta < tb)


def version_matches(rule, version):
    if rule.get("parts") and len(re.findall(r"\d+", str(version))) != rule["parts"]:
        return False
    if "eq" in rule and any(vcmp(version, e) == 0 for e in rule["eq"]):
        return True
    for lo, hi in rule.get("ranges", []):
        if (lo is None or vcmp(version, lo) >= 0) and (hi is None or vcmp(version, hi) < 0):
            return True
    return False


def insecure_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx


def matches_suffix(name, suffixes):
    name = (name or "").lower().rstrip(".")
    for s in suffixes:
        if name == s or name.endswith("." + s):
            return s
        if s.startswith("s3-website") and re.search(r"\.s3-website[.-]", name):
            return s
    return None


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #

class DNS:
    def __init__(self, timeout=4.0, nameservers=None):
        self.timeout = timeout
        if HAVE_DNSPY:
            self.r = dns.resolver.Resolver()
            if nameservers:
                self.r.nameservers = nameservers
            self.r.lifetime = timeout
            self.r.timeout = timeout

    def query(self, name, rtype):
        """Return (status, [records]); status in ok|nxdomain|noanswer|error."""
        if not HAVE_DNSPY:
            if rtype in ("A", "AAAA"):
                fam = socket.AF_INET if rtype == "A" else socket.AF_INET6
                try:
                    infos = socket.getaddrinfo(name, None, fam, socket.SOCK_STREAM)
                    return "ok", sorted({i[4][0] for i in infos})
                except socket.gaierror as e:
                    return ("nxdomain" if e.errno in (socket.EAI_NONAME,) else "error"), []
            return "error", []
        try:
            ans = self.r.resolve(name, rtype)
            return "ok", [r.to_text() for r in ans]
        except dns.resolver.NXDOMAIN:
            return "nxdomain", []
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return "noanswer", []
        except (dns.exception.DNSException, OSError):
            return "error", []

    def cname_chain(self, name):
        chain, cur = [], name
        if not HAVE_DNSPY:
            try:
                canon, _aliases, _ips = socket.gethostbyname_ex(name)
                if canon.lower() != name.lower():
                    chain.append(canon.lower())
            except OSError:
                pass
            return chain
        for _ in range(8):
            st, recs = self.query(cur, "CNAME")
            if st != "ok" or not recs:
                break
            cur = recs[0].rstrip(".").lower()
            if cur in chain:
                break
            chain.append(cur)
        return chain

    def resolve_host(self, name):
        info = {"name": name, "a": [], "aaaa": [], "cname_chain": [], "status": "ok", "dangling": False}
        info["cname_chain"] = self.cname_chain(name)
        st4, a = self.query(name, "A")
        st6, aaaa = self.query(name, "AAAA")
        info["a"], info["aaaa"] = sorted(set(a)), sorted(set(aaaa))
        if info["cname_chain"]:
            tst, _ = self.query(info["cname_chain"][-1], "A")
            if tst == "nxdomain" or (st4 == "nxdomain" and not a):
                info["dangling"] = True
        if not a and not aaaa:
            info["status"] = "nxdomain" if st4 == "nxdomain" else "noaddr"
        return info

    def axfr(self, domain, ns_host):
        """True = transfer allowed, False = refused, None = could not test."""
        if not HAVE_DNSPY:
            return None
        try:
            st, ips = self.query(ns_host, "A")
            if not ips:
                return None
            z = dns.zone.from_xfr(dns.query.xfr(ips[0], domain, lifetime=self.timeout * 2))
            return bool(z.nodes)
        except Exception:  # refused / timeout / formerr are all "not allowed"
            return False


def ct_subdomains(domain, timeout=40, codomains=None):
    """Certificate Transparency subdomains via crt.sh, falling back to CertSpotter.
    If `codomains` (dict) is given, other registrable domains that appear on the SAME
    certificates (<=25 names, so not big shared-hosting certs) are recorded there."""
    names = set()

    def add(n):
        n = n.strip().lower().lstrip("*.").rstrip(".")
        if n == domain or n.endswith("." + domain):
            if re.fullmatch(r"[a-z0-9.-]+", n):
                names.add(n)

    def cert_names(all_names):
        all_names = [x.strip().lower().lstrip("*.").rstrip(".") for x in all_names if x.strip()]
        for n in all_names:
            add(n)
        if codomains is not None and len(set(all_names)) <= 25:
            for n in all_names:
                if n and not (n == domain or n.endswith("." + domain)):
                    codomains.setdefault(n, f"on the same certificate as {domain} names (CT log)")

    for attempt in range(2):
        try:
            url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                for row in json.loads(r.read().decode("utf-8", "replace") or "[]"):
                    cert_names(str(row.get("name_value", "")).split("\n") + [str(row.get("common_name", ""))])
            log(f"crt.sh: {len(names)} names for {domain}")
            return names, "crt.sh"
        except Exception as e:
            log(f"crt.sh attempt {attempt + 1} failed for {domain}: {e}", "!")
            time.sleep(3)
    try:
        url = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
               "&include_subdomains=true&expand=dns_names")
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            for row in json.loads(r.read().decode("utf-8", "replace")):
                cert_names(row.get("dns_names", []))
        log(f"CertSpotter: {len(names)} names for {domain}")
        return names, "certspotter"
    except Exception as e:
        log(f"CertSpotter failed for {domain}: {e}", "!")
    return names, None


def brute_subdomains(dnsr, domain, words, threads):
    """Wordlist resolution. Wildcard-aware (3 probes) and CNAME-aware so dangling
    CNAMEs (NXDOMAIN on A) are still discovered for takeover checks."""
    wild = set()
    for _ in range(3):
        rnd = "".join(random.choices(string.ascii_lowercase, k=14))
        wild |= set(dnsr.query(f"{rnd}.{domain}", "A")[1])
    found = set()

    def check(w):
        name = f"{w}.{domain}"
        st, ips = dnsr.query(name, "A")
        if st == "ok" and ips and not (wild and set(ips) <= wild):
            return name
        cst, cn = dnsr.query(name, "CNAME")
        if cst == "ok" and cn and not wild:
            return name
        return None

    with cf.ThreadPoolExecutor(max_workers=min(threads, 50)) as ex:
        for r in ex.map(check, words):
            if r:
                found.add(r)
    if words and len(found) > 0.8 * len(words):  # rotating/CDN wildcard defeated the probe
        log(f"{len(found)}/{len(words)} wordlist names resolved for {domain}: treating as wildcard, discarding", "!")
        return set(), sorted(wild) or ["(rotating wildcard)"]
    return found, sorted(wild)


def dns_posture(dnsr, domain):
    p = {"domain": domain}
    p["mx"] = dnsr.query(domain, "MX")[1]
    p["ns"] = [n.rstrip(".") for n in dnsr.query(domain, "NS")[1]]
    txt_status, txt_raw = dnsr.query(domain, "TXT")
    p["posture_unknown"] = (not HAVE_DNSPY) or txt_status == "error"
    txt = [t.strip('"').replace('" "', "") for t in txt_raw]
    p["spf"] = [t for t in txt if t.lower().startswith("v=spf1")]
    dm = [t.strip('"').replace('" "', "") for t in dnsr.query(f"_dmarc.{domain}", "TXT")[1]]
    p["dmarc"] = [t for t in dm if t.lower().startswith("v=dmarc1")]
    p["caa"] = dnsr.query(domain, "CAA")[1]
    p["mta_sts"] = [t for t in dnsr.query(f"_mta-sts.{domain}", "TXT")[1] if "sts" in t.lower()]
    p["dnssec"] = (dnsr.query(domain, "DNSKEY")[0] == "ok") if HAVE_DNSPY else None
    p["axfr"] = {ns: dnsr.axfr(domain, ns) for ns in p["ns"]}
    # SPF pivots: ip4/ip6 ranges are usually the org's own egress / on-prem netblocks (reported, never auto-scanned)
    nets, incs = [], []
    for rec in p["spf"]:
        nets += re.findall(r"\bip[46]:([0-9a-fA-F:./]+)", rec)
        incs += re.findall(r"\binclude:([\w.-]+)", rec)
    p["spf_netblocks"], p["spf_includes"] = sorted(set(nets)), sorted(set(incs))
    # Dangling MX / NS targets
    p["dangling_targets"] = []
    for kind, recs in (("MX", [m.split()[-1] for m in p["mx"]]), ("NS", p["ns"])):
        for t in recs:
            t = t.rstrip(".")
            if t and dnsr.query(t, "A")[0] == "nxdomain" and dnsr.query(t, "AAAA")[0] == "nxdomain":
                p["dangling_targets"].append(f"{kind} {t}")
    return p


def m365_realm(domain, timeout=10):
    """Public Microsoft endpoint: is the domain an Entra/M365 tenant, managed or federated (and to which IdP)?"""
    try:
        url = f"https://login.microsoftonline.com/getuserrealm.srf?login=user@{urllib.parse.quote(domain)}&json=1"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
        auth_url = d.get("AuthURL", "") or ""
        return {"namespace": d.get("NameSpaceType", ""), "brand": d.get("FederationBrandName", ""),
                "federated_idp": urllib.parse.urlparse(auth_url).hostname if auth_url else ""}
    except Exception:
        return None


def load_threat_feeds(cves, timeout=20):
    """CISA KEV catalog + FIRST EPSS scores for the CVEs we matched. Best-effort; offline flags used on failure."""
    kev, epss = None, {}
    try:
        req = urllib.request.Request("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                                     headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            kev = {v["cveID"]: v for v in json.loads(r.read().decode("utf-8", "replace")).get("vulnerabilities", [])}
        log(f"CISA KEV feed loaded ({len(kev)} entries)")
    except Exception as e:
        log(f"CISA KEV feed unavailable ({e}); using built-in KEV flags", "!")
    cves = sorted({c for c in cves if c.startswith("CVE-")})
    if cves:
        try:
            url = "https://api.first.org/data/v1/epss?cve=" + ",".join(cves)
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                for row in json.loads(r.read().decode("utf-8", "replace")).get("data", []):
                    epss[row["cve"]] = float(row.get("epss", 0))
            log(f"EPSS scores loaded for {len(epss)} CVEs")
        except Exception as e:
            log(f"EPSS feed unavailable ({e})", "!")
    return kev, epss


# --------------------------------------------------------------------------- #
# Related-domain discovery (other domains the same organization owns)
# --------------------------------------------------------------------------- #

# Second-level public suffixes we see in practice (no external PSL dependency)
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "com.mx", "org.mx", "com.br", "com.au", "net.au",
    "org.au", "co.in", "net.in", "org.in", "co.jp", "co.nz", "co.za", "com.cn", "com.hk", "com.sg", "com.tw",
    "com.tr", "com.ar", "com.co", "com.pe", "com.my", "co.kr", "co.id", "com.ph", "com.vn", "co.th", "com.sa",
    "com.eg", "co.il", "com.pl", "com.es", "co.ke", "com.ng",
}
# Vendors / platforms that show up in CNAMEs, links and certs but are not owned by the target
VENDOR_DOMAINS = {
    "amazonaws.com", "cloudfront.net", "awsdns.com", "azurewebsites.net", "azureedge.net", "azurefd.net",
    "windows.net", "cloudapp.net", "trafficmanager.net", "microsoft.com", "microsoftonline.com", "office.com",
    "outlook.com", "office365.com", "lync.com", "live.com", "sharepoint.com", "onmicrosoft.com", "cloud.microsoft",
    "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com", "googletagmanager.com", "youtube.com",
    "facebook.com", "fb.com", "instagram.com", "twitter.com", "x.com", "linkedin.com", "pinterest.com", "tiktok.com",
    "cloudflare.com", "cloudflare.net", "akamai.net", "akamaiedge.net", "edgekey.net", "edgesuite.net", "fastly.net",
    "platform.sh", "platformsh.site", "netlify.app", "vercel.app", "herokuapp.com", "github.io", "wpengine.com",
    "shopify.com", "myshopify.com", "squarespace.com", "wixdns.net", "hubspot.com", "hubspot.net", "hs-sites.com",
    "mktoweb.com", "mktossl.com", "marketo.com", "salesforce.com", "force.com", "pardot.com", "zendesk.com",
    "jobs2web.com", "successfactors.com", "workday.com", "myworkdayjobs.com", "icims.com", "greenhouse.io",
    "okta.com", "oktapreview.com", "auth0.com", "mimecast.com", "proofpoint.com", "pphosted.com", "vali.email",
    "dmarcanalyzer.com", "agari.com", "sendgrid.net", "mailchimp.com", "mcsv.net", "kineoedition.com",
    "websitewelcome.com", "hostgator.com", "whsecure.net", "mivamerchant.net", "godaddy.com", "secureserver.net",
    "wordpress.com", "wp.com", "statuspage.io", "atlassian.net", "zoom.us", "doubleclick.net", "bing.com",
    "apple.com", "adobe.com", "typekit.net", "jsdelivr.net", "cdnjs.cloudflare.com", "bootstrapcdn.com",
}
VENDOR_ORGS = re.compile(r"amazon|microsoft|google|cloudflare|akamai|fastly|let'?s encrypt|digicert|sectigo|entrust|"
                         r"godaddy|salesforce|okta|zendesk|hubspot|shopify|automattic|github|heroku|platform\.sh|"
                         r"websitewelcome|hostgator|newfold|mimecast|proofpoint|marketo|adobe|sap se|workday", re.I)
VARIANT_TLDS = ["com", "net", "org", "us", "ca", "mx", "com.mx", "co.uk", "uk", "de", "fr", "it", "es", "nl", "eu",
                "in", "co.in", "cn", "com.cn", "com.au", "com.br", "jp", "co", "io", "info", "biz", "asia", "ae", "sg"]
GENERIC_DMARC_TOKENS = re.compile(r"^(dmarc|dmarc_agg|dmarc-reports?|rua|ruf|reports?|postmaster|abuse|admin)$", re.I)


def registrable(name):
    """'a.b.example.co.uk' -> 'example.co.uk' (small built-in suffix list)."""
    parts = (name or "").lower().strip(".").split(".")
    if len(parts) < 2:
        return ""
    if ".".join(parts[-2:]) in MULTI_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def base_label(domain):
    reg = registrable(domain)
    return reg.split(".")[0] if reg else ""


def is_vendor(domain):
    reg = registrable(domain)
    return not reg or reg in VENDOR_DOMAINS or any(reg == registrable(s) for s in SHARED_INFRA)


def org_keywords(domains):
    """Brand keywords from the seed domains: {'sloan', 'flushmate'} from sloan.com / eflushmate.com / sloanwatertechnology.co.uk."""
    labels = sorted({base_label(d) for d in domains if len(base_label(d)) >= 4}, key=len)
    kws = []
    for l in labels:
        if not any(k in l for k in kws):
            kws.append(l)
    return kws


def _http_get(url, timeout, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.geturl(), r.read(400000).decode("utf-8", "replace")


def m365_tenant_domains(domain, timeout=15):
    """Domains registered in the same Microsoft 365 tenant (Autodiscover GetFederationInformation).
    Best-effort: Microsoft has restricted this endpoint, so it may return few or no domains."""
    body = f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:exm="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:ext="http://schemas.microsoft.com/exchange/services/2006/types" xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
<soap:Header><a:Action soap:mustUnderstand="1">http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation</a:Action>
<a:To soap:mustUnderstand="1">https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc</a:To>
<a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo></soap:Header>
<soap:Body><GetFederationInformationRequestMessage xmlns="http://schemas.microsoft.com/exchange/2010/Autodiscover">
<Request><Domain>{domain}</Domain></Request></GetFederationInformationRequestMessage></soap:Body></soap:Envelope>"""
    try:
        _, text = _http_get("https://autodiscover-s.outlook.com/autodiscover/autodiscover.svc", timeout, body.encode(),
                            {"Content-Type": "text/xml; charset=utf-8", "User-Agent": "AutodiscoverClient",
                             "SOAPAction": '"http://schemas.microsoft.com/exchange/2010/Autodiscover/Autodiscover/GetFederationInformation"'})
    except Exception as e:
        log(f"M365 tenant domain lookup failed for {domain}: {e.__class__.__name__}", "!")
        return None, []
    doms = sorted({d.strip().lower() for d in re.findall(r"<Domain>([^<]+)</Domain>", text)})
    tenant = next((d.split(".")[0] for d in doms if d.endswith(".onmicrosoft.com") and ".mail." not in d), None)
    return tenant, [d for d in doms if not d.endswith("onmicrosoft.com")]


def crtsh_by_org(org, timeout=60):
    """Domains on certificates whose Subject Organization equals `org` (OV/EV certificates)."""
    names = set()
    try:
        _, text = _http_get(f"https://crt.sh/?O={urllib.parse.quote(org)}&output=json", timeout)
        for row in json.loads(text or "[]"):
            for n in str(row.get("name_value", "")).split("\n"):
                n = n.strip().lower().lstrip("*.").rstrip(".")
                if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", n):
                    names.add(registrable(n))
        log(f"crt.sh organization '{org}': {len(names)} registrable domains")
    except Exception as e:
        log(f"crt.sh organization search failed for '{org}': {e}", "!")
    return names


def homepage_links(domain, timeout=12):
    """(final_url_domain, {linked registrable domains}) from the site's homepage."""
    for scheme in ("https", "http"):
        try:
            final, html_text = _http_get(f"{scheme}://{domain}/", timeout)
            hosts = {urllib.parse.urlparse(h).hostname or "" for h in re.findall(r"""href=["'](https?://[^"'\s>]+)""", html_text, re.I)}
            return urllib.parse.urlparse(final).hostname or "", {registrable(h) for h in hosts if h}
        except Exception:
            continue
    return "", set()


class RelatedDomains:
    """Collects candidate sister domains with evidence and a confidence score.
    Candidates are reported, not scanned, unless the user opts in (--scan-related)."""

    WEIGHTS = {"m365-tenant": 4, "shared-cert": 3, "served-cert-san": 3, "cert-org": 3, "redirect": 3,
               "cname-target": 2, "dmarc-report-token": 3, "homepage-link": 1, "tld-variant": 0, "shared-mx": 1}

    def __init__(self, seeds, dnsr, timeout=15):
        self.seeds = {registrable(s) for s in seeds}
        self.dns, self.timeout = dnsr, timeout
        self.kws = org_keywords(seeds)
        self.cands = {}

    def add(self, domain, source, evidence):
        reg = registrable(domain)
        if not reg or reg in self.seeds or is_vendor(reg) or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", reg):
            return
        c = self.cands.setdefault(reg, {"domain": reg, "sources": set(), "evidence": []})
        if source not in c["sources"]:
            c["sources"].add(source)
            c["evidence"].append(f"{source}: {evidence}"[:200])

    def score(self, c):
        s = sum(self.WEIGHTS.get(src, 1) for src in c["sources"])
        if any(k in c["domain"].split(".")[0] for k in self.kws):
            s += 1
        return s

    # ---- passive sources -------------------------------------------------------
    def from_ct_codomains(self, codomains):
        for dom, ev in codomains.items():
            self.add(dom, "shared-cert", ev)

    def from_m365(self, seed):
        tenant, doms = m365_tenant_domains(seed, self.timeout)
        for d in doms:
            self.add(d, "m365-tenant", f"same Microsoft 365 tenant as {seed}" + (f" ({tenant})" if tenant else ""))
        return tenant, doms

    def from_org_names(self, orgs):
        for org in sorted(orgs):
            for d in crtsh_by_org(org, self.timeout * 4):
                self.add(d, "cert-org", f"certificate issued to organization '{org}'")

    def from_homepages(self, domains):
        for d in sorted(domains):
            final_host, links = homepage_links(d, self.timeout)
            if final_host and registrable(final_host) != registrable(d):
                self.add(final_host, "redirect", f"{d} redirects to {final_host}")
            for l in links:
                if any(k in l.split(".")[0] for k in self.kws):  # only brand-matching links; others are usually partners
                    self.add(l, "homepage-link", f"linked from https://{d}/")

    def from_cnames(self, hosts):
        for h in hosts.values():
            for t in h.get("cname_chain", []):
                reg = registrable(t)
                if any(k in reg.split(".")[0] for k in self.kws):
                    self.add(reg, "cname-target", f"{h['name']} -> {t}")

    def from_served_certs(self, services, in_scope):
        orgs = set()
        for s in services:
            for t in s.get("tls", []):
                c = t["cert"]
                sans = [n.lower().lstrip("*.") for n in c.get("sans", [])]
                if not any(in_scope(n) for n in sans) or len(sans) > 25:
                    continue  # only certs that actually cover our names; skip big shared/hosting certs
                for n in sans:
                    if not in_scope(n):
                        self.add(n, "served-cert-san", f"SAN on the certificate served by {t['sni'] or s['ip']}:{s['port']}")
                o = (c.get("subject_o") or "").strip()
                if o and not VENDOR_ORGS.search(o):
                    orgs.add(o)
        return orgs

    def tld_variants(self, posture):
        """Brand-name lookalikes on other TLDs. Reported for brand protection; ownership needs a corroborating signal."""
        seed_mx = {m.split()[-1].rstrip(".").lower() for p in posture.values() for m in p.get("mx", [])}
        seed_tokens = set()
        for p in posture.values():
            for rec in p.get("dmarc", []):
                for local in re.findall(r"mailto:([^@;,\s]+)@", rec):
                    if not GENERIC_DMARC_TOKENS.match(local) and len(local) >= 8:
                        seed_tokens.add(local.lower())
        bases = sorted({base_label(s) for s in self.seeds if base_label(s)})
        cands = [f"{b}.{t}" for b in bases for t in VARIANT_TLDS]
        cands = [c for c in cands if registrable(c) not in self.seeds]

        def check(dom):
            st, ns = self.dns.query(dom, "NS")
            if st != "ok" or not ns:
                return None
            mx = {m.split()[-1].rstrip(".").lower() for m in self.dns.query(dom, "MX")[1]}
            dm = " ".join(self.dns.query(f"_dmarc.{dom}", "TXT")[1]).lower()
            return dom, mx, dm

        with cf.ThreadPoolExecutor(max_workers=20) as ex:
            for res in ex.map(check, cands):
                if not res:
                    continue
                dom, mx, dm = res
                self.add(dom, "tld-variant", "same brand name on another TLD (registered)")
                if mx and mx & seed_mx and not all(is_vendor(m) for m in mx & seed_mx):
                    self.add(dom, "shared-mx", f"same MX as seed domains ({', '.join(sorted(mx & seed_mx))})")
                tok = next((t for t in seed_tokens if t in dm), None)
                if tok:
                    self.add(dom, "dmarc-report-token", f"DMARC reports go to the same unique mailbox ({tok}@...)")

    def results(self):
        out = []
        for c in self.cands.values():
            sc = self.score(c)
            out.append({"domain": c["domain"], "score": sc, "sources": sorted(c["sources"]), "evidence": c["evidence"],
                        "confidence": "high" if sc >= 4 else "medium" if sc >= 2 else "low",
                        "brand_match": any(k in c["domain"].split(".")[0] for k in self.kws)})
        for r in out:  # does it resolve / have a website?
            r["resolves"] = bool(self.dns.query(r["domain"], "A")[1] or self.dns.query(f"www.{r['domain']}", "A")[1])
        return sorted(out, key=lambda r: (-r["score"], r["domain"]))


# --------------------------------------------------------------------------- #
# Shodan (opt-in, read-only: looks up existing records, never asks Shodan to scan)
# --------------------------------------------------------------------------- #

SHODAN_API = "https://api.shodan.io"
SHODAN_INTERNETDB = "https://internetdb.shodan.io"


class ShodanError(Exception):
    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # the key travels in the query string; never forward it elsewhere
        return None


class Shodan:
    """Host lookups through the Shodan API, or the keyless InternetDB when no usable key is set.
    The key comes only from the environment, so it cannot reach shell history, saved flags or reports."""

    INTERVAL = 1.05  # API plans allow 1 request/second

    def __init__(self, timeout=20):
        self._key = os.environ.get("SHODAN_API_KEY", "").strip()
        self.source, self.plan, self.warning = "internetdb", "", ""
        self.timeout, self._last = timeout, 0.0
        self._open = urllib.request.build_opener(_NoRedirect()).open

    def start(self):
        if not self._key:
            self.warning = "SHODAN_API_KEY is not set; using keyless InternetDB (weekly data, no dates or UDP detail)."
            return self
        try:
            info = self._get(f"{SHODAN_API}/api-info?" + urllib.parse.urlencode({"key": self._key}))
            self.source, self.plan = "api", str((info or {}).get("plan", "unknown"))
        except ShodanError as e:
            why = "Shodan rejected the API key" if e.code in (401, 403) else f"Shodan API check failed ({e})"
            self.warning = f"{why}; using keyless InternetDB instead."
        return self

    def _get(self, url):
        """Parsed JSON, or None for 404 (no record). Error text never includes the URL, which holds the key."""
        err = None
        for attempt in range(3):
            if url.startswith(SHODAN_API):
                time.sleep(max(0.0, self._last + self.INTERVAL - time.monotonic()))
                self._last = time.monotonic()
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with self._open(req, timeout=self.timeout) as r:
                    return json.loads(r.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                err = ShodanError(f"HTTP {e.code}", e.code)
                if e.code != 429 and e.code < 500:
                    raise err from None
            except (OSError, ValueError) as e:
                err = ShodanError(e.__class__.__name__)
            if attempt < 2:
                time.sleep(self.INTERVAL * (attempt + 1))
        raise err from None

    def host(self, ip):
        """Normalised record for one IP, or None if Shodan has nothing."""
        if self.source == "api":
            try:
                d = self._get(f"{SHODAN_API}/shodan/host/{ip}?" + urllib.parse.urlencode({"key": self._key}))
                return self._from_api(d) if d else None
            except ShodanError as e:
                if e.code not in (401, 403):
                    raise
                self.source = "internetdb"
                self.warning = "Shodan refused host lookups for this key; remaining IPs use keyless InternetDB."
        d = self._get(f"{SHODAN_INTERNETDB}/{ip}")
        return self._from_internetdb(d) if d else None

    @staticmethod
    def _from_api(d):
        svcs = {}
        for b in d.get("data") or []:
            try:
                port, tr = int(b["port"]), "udp" if b.get("transport") == "udp" else "tcp"
            except (KeyError, TypeError, ValueError):
                continue
            vulns = b.get("vulns") or {}
            s = {"port": port, "transport": tr, "module": str((b.get("_shodan") or {}).get("module") or ""),
                 "product": f"{b.get('product') or ''} {b.get('version') or ''}".strip()[:120],
                 "last_seen": str(b.get("timestamp") or "")[:10], "vulns": sorted(_cves(vulns)),
                 "verified": sorted(c for c in _cves(vulns) if isinstance(vulns, dict) and (vulns.get(c) or {}).get("verified"))}
            old = svcs.get((port, tr))
            if not old or s["last_seen"] > old["last_seen"]:
                svcs[(port, tr)] = s
        return {"source": "shodan", "services": [svcs[k] for k in sorted(svcs)], "host_vulns": [],
                "tags": [str(t) for t in d.get("tags") or []], "org": str(d.get("org") or "")}

    @staticmethod
    def _from_internetdb(d):
        # InternetDB does not state the transport: assume UDP only for ports we know as UDP and not as TCP
        svcs = [{"port": p, "transport": "udp" if p in UDP_DB and p not in PORT_DB else "tcp", "module": "", "product": "",
                 "last_seen": "", "vulns": [], "verified": []} for p in sorted({int(p) for p in d.get("ports") or []})]
        return {"source": "shodan-internetdb", "services": svcs, "host_vulns": sorted(_cves(d.get("vulns") or [])),
                "tags": [str(t) for t in d.get("tags") or []], "org": ""}


def _cves(items):
    return {c for c in items if isinstance(c, str) and re.fullmatch(r"CVE-\d{4}-\d{4,7}", c)}


# --------------------------------------------------------------------------- #
# Network probes
# --------------------------------------------------------------------------- #

def tcp_open(ip, port, timeout):
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((ip, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


def grab_banner(ip, port, timeout, send=None):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if send:
                s.sendall(send)
            data = s.recv(2048)
            return data.decode("latin-1", "replace")
    except OSError:
        return ""


def raw_http(ip, port, host, path="/", tls=False, timeout=5.0, max_bytes=131072):
    """Minimal HTTP/1.1 GET to a specific IP with Host header + SNI. Returns dict or None."""
    host_hdr = host if port in (80, 443) else f"{host}:{port}"
    if ":" in ip and host == ip:
        host_hdr = f"[{ip}]" if port in (80, 443) else f"[{ip}]:{port}"
    data, slow = b"", False
    deadline = time.monotonic() + timeout * 3
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        if tls:
            sock = insecure_ctx().wrap_socket(sock, server_hostname=None if is_ip(host) else host)
        req = (f"GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {UA}\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode())
        while len(data) < max_bytes and time.monotonic() < deadline:
            sock.settimeout(max(0.1, min(timeout, deadline - time.monotonic())))
            chunk = sock.recv(16384)
            if not chunk:
                break
            data += chunk
    except (OSError, ssl.SSLError):
        if not data:
            return None
    finally:
        try:
            sock.close()
        except OSError:
            pass
    slow = time.monotonic() >= deadline - 0.05 and len(data) < max_bytes  # server still sending at deadline
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    if not m:
        return None
    headers, cookies = {}, []
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip().lower()
            if k == "set-cookie":
                cookies.append(v.strip())
            headers[k] = (headers[k] + ", " + v.strip()) if k in headers else v.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = dechunk(body)
    text = body.decode("utf-8", "replace")
    t = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    return {
        "slow": slow,
        "status": int(m.group(1)), "headers": headers, "cookies": cookies,
        "raw_headers": "\n".join(lines[1:]), "body": text,
        "title": re.sub(r"\s+", " ", t.group(1)).strip()[:150] if t else "",
    }


def dechunk(b):
    out, i = b"", 0
    while i < len(b):
        j = b.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(b[i:j].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return b  # not really chunked; keep raw
        if size == 0:
            break
        out += b[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return out or b


def parse_cert(der):
    c = {"subject_cn": "", "issuer": "", "not_before": "", "not_after": "", "sans": [],
         "sig_alg": "", "key": "", "key_bits": None, "self_signed": False, "serial": "", "subject_o": ""}
    if HAVE_CRYPTO:
        try:
            cert = x509.load_der_x509_certificate(der)

            def attr(name, oid):
                v = name.get_attributes_for_oid(oid)
                return v[0].value if v else ""
            from cryptography.x509.oid import NameOID
            c["subject_cn"] = attr(cert.subject, NameOID.COMMON_NAME)
            c["subject_o"] = attr(cert.subject, NameOID.ORGANIZATION_NAME)
            c["issuer"] = attr(cert.issuer, NameOID.ORGANIZATION_NAME) or attr(cert.issuer, NameOID.COMMON_NAME)
            nb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
            na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
            c["not_before"], c["not_after"] = nb.isoformat(), na.isoformat()
            try:
                ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                c["sans"] = ext.value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound:
                pass
            c["sig_alg"] = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
            pk = cert.public_key()
            if isinstance(pk, rsa.RSAPublicKey):
                c["key"], c["key_bits"] = "RSA", pk.key_size
            elif isinstance(pk, ec.EllipticCurvePublicKey):
                c["key"], c["key_bits"] = "EC", pk.curve.key_size
            else:
                c["key"] = type(pk).__name__
            c["self_signed"] = cert.issuer == cert.subject
            c["serial"] = format(cert.serial_number, "x")
            return c
        except Exception:
            pass
    # Fallback: CPython private decoder
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            path = f.name
        d = ssl._ssl._test_decode_cert(path)  # noqa
        os.unlink(path)
        subj = {k: v for t in d.get("subject", ()) for k, v in t}
        iss = {k: v for t in d.get("issuer", ()) for k, v in t}
        c["subject_cn"] = subj.get("commonName", "")
        c["subject_o"] = subj.get("organizationName", "")
        c["issuer"] = iss.get("organizationName") or iss.get("commonName", "")
        fmt = "%b %d %H:%M:%S %Y %Z"
        c["not_after"] = dt.datetime.strptime(d["notAfter"], fmt).replace(tzinfo=dt.timezone.utc).isoformat()
        c["not_before"] = dt.datetime.strptime(d["notBefore"], fmt).replace(tzinfo=dt.timezone.utc).isoformat()
        c["sans"] = [v for k, v in d.get("subjectAltName", ()) if k == "DNS"]
        c["self_signed"] = subj == iss
    except Exception:
        pass
    return c


def tls_probe(ip, port, sni, timeout):
    """Return TLS observation dict or None if no TLS."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            with insecure_ctx().wrap_socket(s, server_hostname=sni) as ss:
                der = ss.getpeercert(binary_form=True)
                proto, cipher = ss.version(), (ss.cipher() or ("",))[0]
    except (OSError, ssl.SSLError, ValueError):
        return None
    if not der:
        return None
    obs = {"sni": sni, "protocol": proto, "cipher": cipher, "cert": parse_cert(der), "verify_error": None}
    if sni:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((ip, port), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=sni):
                    pass
        except ssl.SSLCertVerificationError as e:
            obs["verify_error"] = getattr(e, "verify_message", None) or str(e)
        except (OSError, ssl.SSLError):
            pass
    return obs


def legacy_tls(ip, port, sni, timeout):
    res = {}
    for label, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((ip, port), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=sni):
                    res[label] = True
        except ssl.SSLError as e:
            res[label] = None if "NO_PROTOCOLS_AVAILABLE" in str(e).upper() else False
        except (OSError, ValueError):
            res[label] = False
    return res


def ot_handshake(ip, port, timeout):
    """Read-only protocol confirmation for OT ports. Returns (confirmed: bool|None, evidence)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port == 502:  # Modbus FC43/14 Read Device Identification (read-only)
                s.sendall(bytes.fromhex("000100000005002b0e0100"))
                r = s.recv(512)
                if len(r) >= 8 and r[2:4] == b"\x00\x00" and r[7] in (0x2B, 0xAB):
                    txt = re.sub(rb"[^\x20-\x7e]+", b" ", r[8:]).decode().strip()
                    return True, f"Modbus device identification reply {txt[:60]}".strip()
                return False, "no valid Modbus reply"
            if port == 102:  # ISO-TSAP / COTP Connection Request
                s.sendall(bytes.fromhex("0300001611e00000000100c0010ac1020100c2020102"))
                r = s.recv(512)
                if len(r) >= 6 and r[0] == 3 and r[5] == 0xD0:
                    return True, "COTP connection confirm (Siemens S7 / ISO-TSAP)"
                return False, "no COTP connection confirm"
            if port == 44818:  # EtherNet/IP ListIdentity
                s.sendall(bytes.fromhex("63000000000000000000000000000000000000000000000000"[:48]))
                r = s.recv(1024)
                if len(r) >= 24 and r[0:2] == b"\x63\x00":
                    name = re.findall(rb"[\x20-\x7e]{4,}", r[24:])
                    return True, "EtherNet/IP ListIdentity reply" + (f": {name[-1].decode()[:50]}" if name else "")
                return False, "no ListIdentity reply"
    except OSError as e:
        return False, f"handshake failed ({e.__class__.__name__})"
    return None, "no handshake implemented"


CDN_RANGES = {  # published Cloudflare IPv4 ranges (stable); others detected via PTR
    "Cloudflare": ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
                   "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
                   "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"],
}
_CDN_NETS = {k: [ipaddress.ip_network(n) for n in v] for k, v in CDN_RANGES.items()}
CDN_PTR = {"akamaitechnologies.com": "Akamai", "akamaiedge.net": "Akamai", "cloudfront.net": "AWS CloudFront",
           "fastly.net": "Fastly", "incapdns.net": "Imperva", "edgecastcdn.net": "Edgio", "googleusercontent.com": "Google Cloud"}


def cdn_provider(ip, ptr=""):
    try:
        ipo = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for prov, nets in _CDN_NETS.items():
        if any(ipo in n for n in nets if n.version == ipo.version):
            return prov
    suf = matches_suffix(ptr, list(CDN_PTR))
    return CDN_PTR.get(suf) if suf else None


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0].lower().rstrip(".")
    except (OSError, UnicodeError):
        return ""


def decode_bigip_cookie(value):
    """BIGipServer<pool>=<ip_le>.<port_le>.0000 -> internal 'ip:port'."""
    m = re.match(r"(\d{1,10})\.(\d{1,5})\.0000", value or "")
    if not m or int(m.group(1)) > 0xFFFFFFFF or int(m.group(2)) > 0xFFFF:
        return None
    ip = ".".join(str(b) for b in int(m.group(1)).to_bytes(4, "little"))
    port = int.from_bytes(int(m.group(2)).to_bytes(2, "little"), "big")
    return f"{ip}:{port}"


def fingerprint(text, source):
    found = []
    for product, rx in FINGERPRINTS:
        m = re.search(rx, text or "", re.I | re.S)
        if m:
            ev = m.group(0)[:120]
            found.append({"product": product, "version": m.group(1), "evidence": ev, "source": source})
    mdb = re.search(r"(?:5\.5\.5-)?(\d+\.\d+\.\d+)-MariaDB", text or "", re.I)
    if mdb:
        found = [f for f in found if f["product"] != "MySQL"]
        found.append({"product": "MariaDB", "version": mdb.group(1), "evidence": mdb.group(0)[:120], "source": source})
    return found


# --------------------------------------------------------------------------- #
# Collection
# --------------------------------------------------------------------------- #

class Collector:
    def __init__(self, args):
        self.a = args
        self.dns = DNS(timeout=args.dns_timeout, nameservers=args.resolver)
        self.obs = {"domains": {}, "hosts": {}, "services": [], "errors": [], "ct_source": {}}

    def run(self):
        a = self.a
        self.obs.update({"internal_ips": [], "ip_meta": {}, "m365": {}, "related": [], "related_scanned": [],
                         "related_orgs": [], "m365_tenant": None})
        names = {}
        self.codomains = {}
        for d in list(a.domains):
            self._seed(d, names)
        self.rel = None
        if not a.no_related:
            self.rel = RelatedDomains(a.domains, self.dns)
            self._related_passive(names)
        names = {n: s for n, s in names.items() if not self._excluded(n)}
        if len(names) > a.max_hosts:
            # Keep the highest-value names: seeds, edge/remote-access keywords, wordlist hits, then CT.
            edge_rx = re.compile(r"(^|[.-])(vpn|sslvpn|remote|gp|ra|access|portal|citrix|gateway|owa|mail|adfs|sso|rdweb|ftp|sftp|admin|jenkins)\d*([.-]|$)")

            def rank(item):
                n, srcs = item
                return (0 if "seed" in srcs else 1 if edge_rx.search(n) else 2 if "brute" in srcs else 3, n.count("."), n)
            log(f"{len(names)} hostnames found; keeping the {a.max_hosts} highest-value (--max-hosts)", "!")
            self.obs["errors"].append(f"Hostname list capped at {a.max_hosts} of {len(names)} (seed / edge-keyword / wordlist names kept first).")
            names = dict(sorted(names.items(), key=rank)[: a.max_hosts])
        self._resolve(names)

        self.owned = [ipaddress.ip_network(c, strict=False) for c in a.cidr]
        for net in self.owned:
            if net.num_addresses > a.max_ips:
                raise SystemExit(f"CIDR {net} has {net.num_addresses} addresses (> --max-ips {a.max_ips}).")
        self.ip_hosts, self.web_only = self._targets()
        self.obs["passive"], self.obs["tried"] = a.passive, {}
        self.shodan = Shodan().start() if a.shodan else None
        self._shodan_lookup(set(self.ip_hosts))
        if a.passive:
            log("Passive mode: skipping port scans and HTTP/TLS probes")
            self.takeover_checks()
            self._related_finish()
            return self.obs
        self.scanned = set()
        self._scan_round(set(self.ip_hosts))

        # Pivot: in-scope certificate SANs and PTR names on scanned IPs -> new vhosts / IPs
        new = {}
        for svc in self.obs["services"]:
            for t in svc["tls"]:
                for san in t["cert"].get("sans", []):
                    san = san.lower().lstrip("*.").rstrip(".")
                    if self._in_scope_name(san) and san not in self.obs["hosts"]:
                        new.setdefault(san, set()).add("cert-san")
        for ip, meta in self.obs["ip_meta"].items():
            ptr = meta.get("ptr", "")
            if ptr and self._in_scope_name(ptr) and ptr not in self.obs["hosts"]:
                new.setdefault(ptr, set()).add("ptr")
        new = {n: s for n, s in new.items() if not self._excluded(n)}
        if new:
            log(f"Pivot: {len(new)} new in-scope names from certificate SANs / PTR")
            self._resolve(new)
            self.ip_hosts, self.web_only = self._targets()
            fresh_ips = set(self.ip_hosts) - self.scanned
            # re-probe web services on already-scanned IPs for newly learned vhosts
            for svc in self.obs["services"]:
                added = sorted(set(self.ip_hosts.get(svc["ip"], set())) - set(svc["hostnames"]))
                if added and svc["http"]:
                    svc["hostnames"] = sorted(set(svc["hostnames"]) | set(added))
                    self._probe_vhosts(svc, svc["ip"], svc["port"], added[: a.max_vhosts], bool(svc["tls"]))
            if fresh_ips:
                self._shodan_lookup(fresh_ips)
                self._scan_round(fresh_ips)
        self.takeover_checks()
        self._related_finish()
        return self.obs

    def _seed(self, d, names):
        """DNS posture + CT + wordlist discovery for one root domain."""
        a = self.a
        log(f"DNS posture for {d}")
        self.obs["domains"][d] = dns_posture(self.dns, d)
        if not a.no_m365:
            self.obs["m365"][d] = m365_realm(d)
        for n in (d, f"www.{d}"):
            names.setdefault(n, set()).add("seed")
        if not a.no_ct:
            ct, src = ct_subdomains(d, codomains=self.codomains)
            self.obs["ct_source"][d] = src
            if src is None:
                self.obs["errors"].append(f"Certificate Transparency lookup failed for {d}; subdomain coverage reduced.")
            for n in ct:
                names.setdefault(n, set()).add("ct")
        if not a.no_brute:
            words = list(BRUTE_WORDS)
            if a.wordlist:
                with open(a.wordlist, encoding="utf-8", errors="ignore") as f:
                    words += [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
            found, wild = brute_subdomains(self.dns, d, sorted(set(words)), a.threads)
            self.obs["domains"][d]["wildcard"] = wild
            log(f"brute force: {len(found)} names for {d}" + (f" (wildcard {wild})" if wild else ""))
            for n in found:
                names.setdefault(n, set()).add("brute")

    def _related_passive(self, names):
        """Find sister domains before scanning; optionally pull high-confidence ones into scope."""
        a, rel = self.a, self.rel
        log("Related-domain discovery (passive: CT co-domains, M365 tenant, redirects/links, TLD variants)")
        rel.from_ct_codomains(self.codomains)
        if not a.no_m365:
            for d in a.domains:
                tenant, doms = rel.from_m365(d)
                if tenant:
                    self.obs["m365_tenant"] = tenant
                if doms:
                    break  # one tenant answer covers the whole tenant
        if a.org_name:
            rel.from_org_names(set(a.org_name))
        if not a.passive:  # fetching a homepage is traffic to the target
            rel.from_homepages(a.domains)
        if not a.no_tld_variants:
            rel.tld_variants(self.obs["domains"])
        if a.scan_related:
            for r in rel.results():
                if r["confidence"] == "high" and r["resolves"] and r["domain"] not in a.domains \
                        and len(self.obs["related_scanned"]) < a.max_related:
                    log(f"Adding related domain to scope (--scan-related): {r['domain']} ({', '.join(r['sources'])})", "+")
                    a.domains.append(r["domain"])
                    self.obs["related_scanned"].append(r["domain"])
                    self._seed(r["domain"], names)
            rel.seeds |= {registrable(d) for d in a.domains}

    def _related_finish(self):
        if not self.rel:
            return
        self.rel.from_cnames(self.obs["hosts"])
        orgs = self.rel.from_served_certs(self.obs["services"], self._in_scope_name)
        orgs -= set(self.a.org_name or [])
        self.obs["related_orgs"] = sorted(orgs | set(self.a.org_name or []))
        if orgs and not self.a.no_ct:
            self.rel.from_org_names(orgs)
        res = self.rel.results()
        self.obs["related"] = [r for r in res if r["domain"] not in self.a.domains]
        hi = sum(1 for r in self.obs["related"] if r["confidence"] == "high")
        log(f"Related domains: {len(self.obs['related'])} candidates ({hi} high confidence) - see related_domains.txt")

    # -- helpers ---------------------------------------------------------------
    def _excluded(self, n):
        return any(n == x or n.endswith("." + x) for x in self.a.exclude)

    def _in_scope_name(self, n):
        return any(n == d or n.endswith("." + d) for d in self.a.domains)

    def _resolve(self, names):
        log(f"Resolving {len(names)} hostnames")
        with cf.ThreadPoolExecutor(max_workers=min(self.a.threads, 50)) as ex:
            for info in ex.map(self.dns.resolve_host, sorted(names)):
                info["sources"] = sorted(names[info["name"]])
                info["domain"] = next((d for d in self.a.domains if info["name"] == d or info["name"].endswith("." + d)), "")
                target = info["cname_chain"][-1] if info["cname_chain"] else ""
                info["provider"] = matches_suffix(target, SHARED_INFRA) or ""
                info["shared"] = bool(info["provider"])
                info["takeover"] = None
                self.obs["hosts"][info["name"]] = info

    def _targets(self):
        """ip -> hostnames for scanning. Non-public addresses found in DNS are recorded, not scanned.
        IPs reached only via shared CDN/SaaS hostnames (or inside CDN ranges) get web-only checks."""
        a = self.a
        ip_hosts, web_only, internal = {}, set(), []
        for h in self.obs["hosts"].values():
            for ip in h["a"] + (h["aaaa"] if a.ipv6 else []):
                ipo = ipaddress.ip_address(ip)
                if not ipo.is_global and not any(ipo in n for n in self.owned):
                    internal.append({"host": h["name"], "ip": ip})
                    continue
                ip_hosts.setdefault(ip, set()).add(h["name"])
        self.obs["internal_ips"] = internal
        for ip, hs in ip_hosts.items():
            if all(self.obs["hosts"][n]["shared"] for n in hs) or cdn_provider(ip):
                web_only.add(ip)
        for net in self.owned:
            for ip in (net.hosts() if net.num_addresses > 2 else net):
                ip_hosts.setdefault(str(ip), set())
                web_only.discard(str(ip))
        if a.only_owned_ips:
            ip_hosts = {ip: hs for ip, hs in ip_hosts.items() if any(ipaddress.ip_address(ip) in n for n in self.owned)}
        ip_hosts = {ip: hs for ip, hs in ip_hosts.items() if ip not in a.exclude}
        return ip_hosts, web_only

    def _shodan_lookup(self, ips):
        """Enrich in-scope IPs. Shared CDN/SaaS IPs are skipped: their records describe other tenants."""
        if not self.shodan:
            return
        a, sh = self.a, self.shodan
        out = self.obs.setdefault("shodan", {"plan": sh.plan, "ips": {}, "checked": [], "not_checked": []})
        ips = [ip for ip in ips if ip not in self.web_only and ipaddress.ip_address(ip).is_global
               and ip not in out["checked"] and ip not in out["not_checked"]]
        ips.sort(key=lambda ip: (not self.ip_hosts.get(ip), ipaddress.ip_address(ip).version, ipaddress.ip_address(ip)))
        room = max(0, a.shodan_max_ips - len(out["checked"]))
        todo, over = ips[:room], ips[room:]
        out["not_checked"] += over
        if over:
            self.obs["errors"].append(f"Shodan: {len(over)} IP(s) not looked up (--shodan-max-ips {a.shodan_max_ips}).")
        if todo:
            log(f"Shodan: looking up {len(todo)} IPs ({'API, about 1 per second' if sh.source == 'api' else 'InternetDB'})")
        fails = 0
        for i, ip in enumerate(todo):
            try:
                rec = sh.host(ip)
            except ShodanError as e:
                out["not_checked"].append(ip)
                fails += 1
                if fails >= 3:
                    out["not_checked"] += todo[i + 1:]
                    self.obs["errors"].append(f"Shodan lookups stopped after repeated errors ({e}); "
                                              f"{len(out['not_checked'])} IP(s) not looked up.")
                    break
                continue
            fails = 0
            out["checked"].append(ip)
            if rec:
                rec["noisy"] = len(rec["services"]) > SHODAN_NOISY_PORTS or "honeypot" in rec["tags"]
                if "cdn" in rec["tags"] and not any(ipaddress.ip_address(ip) in n for n in self.owned):
                    self.web_only.add(ip)
                    continue
                out["ips"][ip] = rec
        if sh.warning:
            self.obs["errors"].append(sh.warning)
            log(sh.warning, "!")
            sh.warning = ""
        if todo:
            log(f"Shodan: records for {len(out['ips'])} of {len(out['checked'])} IPs")

    def _shodan_ports(self, ip):
        """Extra TCP ports to confirm live. An explicit --ports list is a scope decision, so it is not widened."""
        rec = ((self.obs.get("shodan") or {}).get("ips") or {}).get(ip)
        if not rec or rec["noisy"] or self.a.ports != "default":
            return []
        return [s["port"] for s in rec["services"] if s["transport"] == "tcp" and s["port"] not in self.a.port_list]

    def _scan_round(self, ips):
        a = self.a
        ips = sorted(ips - self.scanned, key=lambda x: (ipaddress.ip_address(x).version, ipaddress.ip_address(x)))
        self.scanned |= set(ips)
        with cf.ThreadPoolExecutor(max_workers=min(a.threads, 50)) as ex:
            for ip, ptr in zip(ips, ex.map(reverse_dns, ips)):
                self.obs["ip_meta"].setdefault(ip, {})["ptr"] = ptr
                prov = cdn_provider(ip, ptr)
                if prov:
                    self.obs["ip_meta"][ip]["cdn"] = prov
                    if not any(ipaddress.ip_address(ip) in n for n in self.owned):
                        self.web_only.add(ip)
        jobs = []
        for ip in ips:
            plist = [p for p in (80, 443)] if ip in self.web_only else list(a.port_list) + self._shodan_ports(ip)
            self.obs["tried"][ip] = set(plist)
            jobs += [(ip, p) for p in plist]
        log(f"TCP connect scan: {len(ips)} IPs, {len(jobs)} ip:port pairs "
            f"({len(set(ips) & self.web_only)} shared/CDN IPs limited to 80/443)")
        open_ports = []
        with cf.ThreadPoolExecutor(max_workers=a.threads) as ex:
            futs = {ex.submit(tcp_open, ip, p, a.timeout): (ip, p) for ip, p in jobs}
            for f in cf.as_completed(futs):
                if f.result():
                    open_ports.append(futs[f])
        # Tarpit / accept-all detection: a host answering on most ports is not really running them all
        per_ip = {}
        for ip, p in open_ports:
            per_ip.setdefault(ip, []).append(p)
        for ip, ps in per_ip.items():
            tried = len(self.obs["tried"][ip])
            if tried >= 15 and len(ps) / tried > 0.8:
                self.obs["ip_meta"].setdefault(ip, {})["tarpit"] = f"{len(ps)}/{tried} ports open"
                log(f"{ip}: {len(ps)}/{tried} ports open - likely tarpit/accept-all firewall; port findings downgraded", "!")
        open_ports.sort(key=lambda x: (ipaddress.ip_address(x[0]).version, ipaddress.ip_address(x[0]), x[1]))
        log(f"{len(open_ports)} open services; fingerprinting")
        with cf.ThreadPoolExecutor(max_workers=max(4, a.threads // 4)) as ex:
            for svc in ex.map(lambda t: self._safe_probe(*t), open_ports):
                if svc["ip"] not in self.web_only and svc["port"] not in a.port_list:
                    svc["via"] = "shodan"
                self.obs["services"].append(svc)

    def _safe_probe(self, ip, port):
        try:
            return self.probe_service(ip, port)
        except Exception as e:  # one misbehaving service must not abort the scan
            log(f"probe error on {ip}:{port}: {e.__class__.__name__}: {e}", "!")
            self.obs["errors"].append(f"Fingerprinting failed for {ip}:{port} ({e.__class__.__name__}); port listed without details.")
            return {"ip": ip, "port": port, "service": PORT_DB.get(port, ("unknown",))[0],
                    "hostnames": sorted(self.ip_hosts.get(ip, set())), "banner": "", "tls": [], "legacy_tls": {}, "http": [],
                    "products": [], "probes": [], "web_paths": [], "vpn": [], "apps": [], "ot": None,
                    "tarpit": None, "cdn": None, "shared": False}

    def probe_service(self, ip, port):
        a = self.a
        hosts = sorted(self.ip_hosts.get(ip, set()))
        vhosts = hosts[: a.max_vhosts] or [ip]
        meta = self.obs["ip_meta"].get(ip, {})
        svc = {"ip": ip, "port": port, "service": PORT_DB.get(port, ("unknown",))[0], "hostnames": hosts,
               "banner": "", "tls": [], "legacy_tls": {}, "http": [], "products": [], "probes": [],
               "web_paths": [], "vpn": [], "apps": [], "ot": None, "tarpit": meta.get("tarpit"), "cdn": meta.get("cdn"),
               "shared": (all(self.obs["hosts"][h]["shared"] for h in hosts) if hosts else False) or bool(meta.get("cdn")),
               "_t0": time.monotonic()}
        is_web = port in WEB_PORTS or port not in PORT_DB

        if port in BANNER_PORTS or port == 22:
            raw = grab_banner(ip, port, a.timeout + 2)
            svc["products"] += fingerprint(raw, f"{port}/tcp banner")
            svc["banner"] = re.sub(r"[^\x20-\x7e]+", ".", raw).strip(". ")[:300]
        if port in OT_PORTS:
            ok, ev = ot_handshake(ip, port, a.timeout + 2)
            svc["ot"] = {"confirmed": ok, "evidence": ev}

        tls_seen = False
        if is_web or port in TLS_ONLY_PORTS:
            for vh in vhosts:
                t = tls_probe(ip, port, None if is_ip(vh) else vh, a.timeout + 2)
                if t:
                    tls_seen = True
                    svc["tls"].append(t)
            if tls_seen and port in LEGACY_TLS_PORTS and not a.no_legacy_tls:
                sni = None if is_ip(vhosts[0]) else vhosts[0]
                svc["legacy_tls"] = legacy_tls(ip, port, sni, a.timeout + 2)

        if is_web:
            self._probe_vhosts(svc, ip, port, vhosts, tls_seen)
            if svc["http"] and not self._over_budget(svc):
                # Error pages leak versions (Tomcat, Jetty, IIS detailed errors)
                nx = "/nx-" + "".join(random.choices(string.ascii_lowercase, k=10))
                r = raw_http(ip, port, vhosts[0], nx, tls=tls_seen, timeout=a.timeout + 3, max_bytes=32768)
                if r:
                    svc["products"] += fingerprint(r["raw_headers"] + "\n" + r["body"][:20000], f"HTTP 404 page ({vhosts[0]})")
                    if r["status"] in (200, 401, 403):  # soft-404 / catch-all: remember its content
                        svc["_nx_blob"] = (r["body"][:30000].replace(nx, " ") + " " + r["title"]).lower()
                if not a.no_web_checks:
                    self._vpn_detect(svc, ip, port, vhosts[0], tls_seen)
                    self._app_detect(svc, ip, port, vhosts[0], tls_seen)
                svc["service"] = ("HTTPS" if tls_seen else "HTTP") + (f" ({svc['service']})" if svc["service"] not in ("HTTP", "HTTPS", "unknown") else "")

        self._service_probes(svc, ip, port)
        for k in ("_nx_blob", "_t0", "_slow", "_budget_noted"):
            svc.pop(k, None)
        seen, prods = set(), []
        for p in svc["products"]:
            k = (p["product"], p["version"])
            if k not in seen:
                seen.add(k)
                prods.append(p)
        svc["products"] = prods
        return svc

    def _over_budget(self, svc):
        if svc.get("_slow") or time.monotonic() - svc.get("_t0", time.monotonic()) > self.a.service_budget:
            if not svc.get("_budget_noted"):
                svc["_budget_noted"] = True
                self.obs["errors"].append(f"{svc['ip']}:{svc['port']} responded slowly; deep web checks were cut short (possible tarpit).")
            return True
        return False

    def _probe_vhosts(self, svc, ip, port, vhosts, tls):
        for vh in vhosts:
            if self._over_budget(svc):
                return
            r = raw_http(ip, port, vh, "/", tls=tls, timeout=self.a.timeout + 3)
            if not r:
                continue
            if r.get("slow"):
                svc["_slow"] = True
            svc["http"].append(self._http_obs(vh, tls, r))
            svc["products"] += fingerprint(r["raw_headers"] + "\n" + r["body"][:50000], f"HTTP response ({vh})")
            if not self.a.no_web_checks:
                self._web_paths(svc, ip, port, vh, tls)

    def _http_obs(self, vh, tls, r):
        h = r["headers"]
        body_l = r["body"].lower()
        default = next((label for marker, label in DEFAULT_PAGES if marker in (r["title"] + " " + body_l[:3000]).lower()), None)
        return {
            "vhost": vh, "scheme": "https" if tls else "http", "status": r["status"],
            "server": h.get("server", ""), "powered_by": h.get("x-powered-by", ""), "title": r["title"],
            "location": h.get("location", ""), "hsts": "strict-transport-security" in h,
            "dir_listing": bool(re.search(r"<title>\s*index of /", r["body"], re.I)),
            "default_page": default, "cookies": [c.split("=", 1)[0] for c in r["cookies"]][:10],
            "bigip_internal": sorted({x for x in (decode_bigip_cookie(c.split("=", 1)[1].split(";")[0])
                                                for c in r["cookies"] if c.lower().startswith("bigipserver") and "=" in c) if x}),
            "takeover_body": next((sig for suf, sig in TAKEOVER_SIGS.items() if sig and sig.lower() in body_l), None),
        }

    def _web_paths(self, svc, ip, port, vh, tls):
        for path, label, rx, sev in SENSITIVE_PATHS:
            if self._over_budget(svc):
                return
            r = raw_http(ip, port, vh, path, tls=tls, timeout=self.a.timeout + 3, max_bytes=32768)
            if r and r["status"] == 200 and re.search(rx, r["body"], re.I):
                ev = re.search(rx, r["body"], re.I).group(0)[:60]
                svc["web_paths"].append({"vhost": vh, "path": path, "label": label, "sev": sev,
                                         "url": f"{'https' if tls else 'http'}://{vh}:{port}{path}",
                                         "evidence": f"HTTP 200, body matched '{ev}'"})
        if port in (443, 80, 8443):
            r = raw_http(ip, port, vh, "/owa/auth/logon.aspx", tls=tls, timeout=self.a.timeout + 3, max_bytes=16384)
            if r and ("x-owa-version" in r["headers"] or "outlook" in r["body"].lower()[:5000]):
                svc["products"] += fingerprint(r["raw_headers"], f"OWA ({vh})")
                svc["web_paths"].append({"vhost": vh, "path": "/owa/", "label": "Outlook Web Access exposed", "sev": "info",
                                         "url": f"{'https' if tls else 'http'}://{vh}/owa/",
                                         "evidence": f"X-OWA-Version: {r['headers'].get('x-owa-version', 'n/a')}"})

    def _path_probe(self, svc, ip, port, vh, tls, path, markers):
        if self._over_budget(svc):
            return None, None
        return self._path_probe_inner(svc, ip, port, vh, tls, path, markers)

    def _path_probe_inner(self, svc, ip, port, vh, tls, path, markers):
        """Fetch a product-specific path and look for markers. Guards against false positives:
        redirects are ignored, the requested path (and its encodings) is stripped from the response
        before matching, Location headers are ignored, and markers also present on the random-path
        (soft-404) page are discarded."""
        r = raw_http(ip, port, vh, path, tls=tls, timeout=self.a.timeout + 3, max_bytes=65536)
        if not r or r["status"] not in (200, 401, 403):
            return None, None
        hdrs = "\n".join(l for l in r["raw_headers"].split("\n") if not l.lower().startswith(("location:", "content-location:")))
        blob = (r["body"][:30000] + " " + hdrs + " " + " ".join(r["cookies"])).lower()
        for variant in {path, urllib.parse.unquote(path), urllib.parse.quote(path), path.rstrip("/")}:
            if variant and len(variant) > 1:
                blob = blob.replace(variant.lower(), " ")
        nx = svc.get("_nx_blob", "")
        hit = next((m for m in markers if m in blob and m not in nx), None)
        return (hit, r) if hit else (None, None)

    def _vpn_detect(self, svc, ip, port, vh, tls):
        root = svc["http"][0]
        root_blob = " ".join([root["title"], root["server"], " ".join(root["cookies"])]).lower()
        for product, path, markers in VPN_SIGS:
            hit = next((m for m in markers if m in root_blob), None)
            ev = f"root page marker '{hit}'" if hit else ""
            if not hit:
                hit, r = self._path_probe(svc, ip, port, vh, tls, path, markers)
                if hit:
                    ev = f"{path} -> HTTP {r['status']}, marker '{hit}'"
            if hit:
                ver = None
                svc["vpn"].append({"product": product, "url": f"{'https' if tls else 'http'}://{vh}:{port}{path}",
                                   "evidence": ev, "version": ver})
                break

    def _app_detect(self, svc, ip, port, vh, tls):
        root = svc["http"][0]
        root_blob = " ".join([root["title"], root["server"]]).lower()
        for product, path, markers, sev, note in APP_SIGS:
            hit = next((m for m in markers if m in root_blob), None)
            ev = f"root page marker '{hit}'" if hit else ""
            if not hit:
                hit, r = self._path_probe(svc, ip, port, vh, tls, path, markers)
                if hit:
                    ev = f"{path} -> HTTP {r['status']}, marker '{hit}'"
                    svc["products"] += fingerprint(r["raw_headers"] + "\n" + r["body"][:30000], f"{product} ({vh})")
            if hit:
                svc["apps"].append({"product": product, "url": f"{'https' if tls else 'http'}://{vh}:{port}{path}",
                                    "evidence": ev, "severity": sev, "note": note})

    def _service_probes(self, svc, ip, port):
        t = self.a.timeout + 2
        if port == 6379:
            b = grab_banner(ip, port, t, b"PING\r\n")
            if b.startswith("+PONG"):
                svc["probes"].append({"check": "Redis unauthenticated access", "result": "vulnerable", "evidence": "PING -> +PONG"})
            elif "NOAUTH" in b:
                svc["probes"].append({"check": "Redis unauthenticated access", "result": "auth-required", "evidence": b[:60]})
        elif port == 11211:
            b = grab_banner(ip, port, t, b"version\r\n")
            if b.startswith("VERSION"):
                svc["probes"].append({"check": "Memcached unauthenticated access", "result": "vulnerable", "evidence": b.strip()[:60]})
        elif port == 9200:
            for tls in (False, True):
                r = raw_http(ip, port, ip, "/", tls=tls, timeout=t)
                if r and r["status"] == 200 and "cluster_name" in r["body"]:
                    m = re.search(r'"number"\s*:\s*"([\d.]+)"', r["body"])
                    svc["probes"].append({"check": "Elasticsearch unauthenticated access", "result": "vulnerable",
                                          "evidence": "GET / returned cluster_name" + (f", version {m.group(1)}" if m else "")})
                    break
        elif port == 2375:
            r = raw_http(ip, port, ip, "/version", timeout=t)
            if r and r["status"] == 200 and "ApiVersion" in r["body"]:
                svc["probes"].append({"check": "Docker API unauthenticated access", "result": "vulnerable", "evidence": "GET /version returned ApiVersion"})
        elif port == 21 and self.a.auth_checks:
            try:
                with socket.create_connection((ip, port), timeout=t) as s:
                    s.settimeout(t)
                    s.recv(1024)
                    s.sendall(b"USER anonymous\r\n")
                    r1 = s.recv(1024).decode("latin-1", "replace")
                    if r1.startswith("331"):
                        s.sendall(b"PASS anonymous@example.com\r\n")
                        r2 = s.recv(1024).decode("latin-1", "replace")
                        if r2.startswith("230"):
                            svc["probes"].append({"check": "Anonymous FTP login", "result": "vulnerable", "evidence": r2.strip()[:60]})
                    elif r1.startswith("230"):
                        svc["probes"].append({"check": "Anonymous FTP login", "result": "vulnerable", "evidence": r1.strip()[:60]})
                    s.sendall(b"QUIT\r\n")
            except OSError:
                pass

    def takeover_checks(self):
        for h in self.obs["hosts"].values():
            if not h["cname_chain"]:
                continue
            target = h["cname_chain"][-1]
            prov = matches_suffix(target, list(TAKEOVER_SIGS))
            if h["dangling"]:
                h["takeover"] = {"provider": prov or target, "evidence": f"CNAME -> {target} does not resolve (NXDOMAIN)",
                                 "likely": bool(prov)}
                continue
            if prov and TAKEOVER_SIGS.get(prov) and h["a"] and not self.a.passive:
                for tls in (True, False):
                    r = raw_http(h["a"][0], 443 if tls else 80, h["name"], "/", tls=tls, timeout=self.a.timeout + 3)
                    if r and TAKEOVER_SIGS[prov].lower() in r["body"].lower():
                        h["takeover"] = {"provider": prov, "evidence": f"Body contains '{TAKEOVER_SIGS[prov]}'", "likely": True}
                        break


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

class Findings:
    def __init__(self):
        self.items, self._keys = [], set()

    def add(self, sev, category, asset, title, detail, fix, evidence="", refs=None, confidence="high", group=None,
            validated=True, svc_key=None, asset_class="Web", cves=None, kev=False, epss=None, source="live"):
        key = (asset, title)
        if key in self._keys:
            return
        self._keys.add(key)
        csf, cis = FRAMEWORK_MAP.get(category, ("", ""))
        self.items.append({"severity": sev, "category": category, "asset": asset, "title": title, "detail": detail,
                           "recommendation": fix, "evidence": evidence, "refs": refs or [], "confidence": confidence,
                           "group": group or title, "validated": validated, "svc_key": svc_key or asset,
                           "asset_class": asset_class, "cves": cves or [], "kev": kev, "epss": epss,
                           "csf": csf, "cis": cis, "source": source})


def service_class(s):
    port = s["port"]
    titles = " ".join(h.get("title", "") for h in s["http"]).lower()
    prods = " ".join(p["product"] for p in s["products"]).lower()
    apps = " ".join(a["product"] for a in s.get("apps", [])).lower()
    if port in OT_PORTS:
        return "OT/ICS"
    if s["vpn"] or "fortigate" in apps or "fortigate" in titles:
        return "Edge / remote access"
    if port in REMOTE_ADMIN_PORTS:
        return "Remote admin"
    if "exchange" in prods or "outlook" in titles or "ad fs" in apps:
        return "Identity / messaging"
    if port in DATA_PORTS or port in (445, 139, 135) or re.search(r"moveit|goanywhere|crushftp|cleo", apps):
        return "Data store"
    if apps or re.search(r"jenkins|grafana|kibana|gitlab|vsphere|portainer|webmin|tomcat", titles):
        return "DevOps / admin"
    return "Web"


def priority_of(f):
    if f["severity"] == "info":
        return 0, "P4"
    p = {"critical": 40, "high": 25, "medium": 10, "low": 3}[f["severity"]]
    if f["kev"]:
        p += 25
    if f["validated"] and f["category"] in ("Unauthenticated Access", "Sensitive Exposure", "Subdomain Takeover", "OT / ICS Exposure"):
        p += 20
    p += ASSET_CLASS_BONUS.get(f["asset_class"], 0)
    if not f["validated"]:
        p -= 10
    if f.get("epss") is not None:
        p += 10 if f["epss"] >= 0.5 else 5 if f["epss"] >= 0.1 else 0
    if f.get("source", "live") != "live":  # third-party observation: at most P2 until confirmed
        p = max(0, min(59, p))
        return p, "P2" if p >= 40 or f["kev"] else "P3" if p >= 15 else "P4"
    p = max(0, min(100, p))
    tier = "P1" if p >= 60 or f["kev"] else "P2" if p >= 40 else "P3" if p >= 15 else "P4"
    return p, tier


def shodan_status(obs, ip, s):
    """How a Shodan observation compares with this run's live scan."""
    if s["transport"] == "udp":
        return "UDP: not checked live"
    if any(x["ip"] == ip and x["port"] == s["port"] for x in obs["services"]):
        return "confirmed open"
    return "not reachable from scanner" if s["port"] in obs.get("tried", {}).get(ip, ()) else "not scanned"


def shodan_findings(F, obs, now, kev_feed, epss):
    """Findings for what the live scan could not see. Never marked validated."""
    tarpits = {s["ip"] for s in obs["services"] if s.get("tarpit")}
    for ip, rec in sorted((obs.get("shodan") or {}).get("ips", {}).items()):
        if rec["noisy"] or ip in tarpits:
            continue
        names = sorted(h["name"] for h in obs["hosts"].values() if ip in h["a"] + h["aaaa"])
        suffix = f" ({', '.join(names[:4])})" if names else ""
        base = {"validated": False, "confidence": "third-party (Shodan)", "source": rec["source"]}
        cve_sets, reachable = [], False
        for s in rec["services"]:
            state = shodan_status(obs, ip, s)
            if state == "not reachable from scanner":
                continue
            reachable = True
            udp = s["transport"] == "udp"
            key = f"{ip}:{s['port']}" + ("/udp" if udp else "")
            seen = f"last seen {s['last_seen']}" if s["last_seen"] else "date not provided"
            stale = False
            if s["last_seen"]:
                try:
                    stale = (now.date() - dt.date.fromisoformat(s["last_seen"])).days > SHODAN_STALE_DAYS
                except ValueError:
                    pass
            alias = next((p for m, p in SHODAN_MODULES.items() if s["module"].startswith(m)), None)
            odd = not udp and alias and s["port"] not in PORT_DB
            db_port = alias if odd else s["port"]
            name, sev, why = (UDP_DB if udp else PORT_DB).get(db_port, (s["module"] or "unknown service", "low", "Non-standard service."))
            ot = db_port in (OT_UDP_PORTS if udp else OT_PORTS)
            ac = "OT/ICS" if ot else "Remote admin" if db_port in REMOTE_ADMIN_PORTS or db_port == 623 else \
                "Edge / remote access" if udp and db_port in (500, 4500) else "Data store" if db_port in DATA_PORTS else "Web"
            if (state != "confirmed open" or odd) and sev != "info" and not (sev == "low" and not udp):
                sev = "low" if stale else "high" if sev == "critical" else sev
                title = f"{name} on non-standard port {s['port']}/tcp (seen by Shodan)" if odd else \
                    f"{name} ({s['port']}/{s['transport']}) seen by Shodan"
                F.add(sev, "OT / ICS Exposure" if ot else "Exposed Service", key + suffix, title,
                      why + f" Observed by Shodan, needs validation. Live scan: {state}.",
                      f"Confirm whether {name} is reachable from the internet; if so, firewall it or require VPN / allow-listed IPs.",
                      evidence=f"Shodan: {s['port']}/{s['transport']} {s['product'] or s['module']} {seen}".strip(),
                      group=f"Shodan: {name}", svc_key=key, asset_class=ac, **base)
            if s["vulns"] and not stale:
                cve_sets.append((key, key + suffix, ac, s["vulns"], s["verified"], seen))
        if rec["host_vulns"] and reachable:
            cve_sets.append((ip, ip + suffix, "Web", rec["host_vulns"], [], "date not provided"))
        for key, label, ac, cves, verified, seen in cve_sets:
            known = {c for f in F.items if f["source"] == "live" and (f["svc_key"] == key or f["svc_key"].startswith(key + ":")) for c in f["cves"]}
            cves = [c for c in cves if c not in known]
            kevs = [c for c in cves if kev_feed and c in kev_feed]
            for c in kevs:
                F.add("high", "Vulnerable Version", label, f"{c} reported by Shodan [CISA KEV]",
                      f"CISA lists this as actively exploited: {kev_feed[c].get('vulnerabilityName', c)}. "
                      + ("Shodan marks it as verified. " if c in verified else "Shodan infers this from the software version. ")
                      + "Observed by Shodan, needs validation.",
                      "Check the installed version now; patch or remove internet exposure if affected.",
                      evidence=f"Shodan: {c}, {seen}", refs=[REFS["nvd"] + c, REFS["kev"]], group=f"Shodan: {c}",
                      svc_key=key, asset_class=ac, cves=[c], kev=True, epss=epss.get(c), **base)
            rest = sorted((c for c in cves if c not in kevs), key=lambda c: (c not in verified, -(epss.get(c) or 0), c))
            if rest:
                F.add("medium", "Vulnerable Version", label, f"{len(rest)} other CVE(s) reported by Shodan",
                      "Mostly inferred from software versions, so backported fixes cause false positives. "
                      "Observed by Shodan, needs validation.",
                      "Confirm the installed version, then patch to a supported release.",
                      evidence=f"Shodan ({seen}): " + ", ".join(rest[:8]) + (" ..." if len(rest) > 8 else ""),
                      group="Shodan: other reported CVEs", svc_key=key, asset_class=ac, cves=rest[:50],
                      epss=max((epss[c] for c in rest if c in epss), default=None), **base)


def analyze(obs, now=None, kev_feed=None, epss=None):
    now = now or utcnow()
    epss = epss or {}
    F = Findings()

    # --- DNS & email posture --------------------------------------------------
    for d, p in obs["domains"].items():
        cat, ac = "DNS & Email", "DNS / email"
        spf = p.get("spf", [])
        if p.get("posture_unknown"):
            F.add("info", cat, d, "Email/DNS posture could not be determined",
                  "TXT/CAA lookups failed (resolver error or dnspython not installed); SPF/DMARC/CAA were not assessed.",
                  "Install dnspython and re-run, or check the resolver.", validated=False, asset_class=ac)
        elif not spf:
            F.add("medium", cat, d, "No SPF record", "Domain publishes no SPF policy; anyone can spoof mail from it.",
                  "Publish an SPF record ending in -all (or 'v=spf1 -all' if the domain sends no mail).", group="Missing SPF", asset_class=ac)
        elif len(spf) > 1:
            F.add("medium", cat, d, "Multiple SPF records", "More than one SPF record causes a permerror and SPF failure.",
                  "Merge into a single SPF record.", evidence=" | ".join(spf), asset_class=ac)
        else:
            s0 = spf[0].lower()
            if re.search(r"(^|\s)\+?all\b", s0) and not re.search(r"[-~?]all\b", s0):
                F.add("high", cat, d, "SPF allows any sender (+all)", "SPF policy authorizes the whole internet.",
                      "Change to -all.", evidence=spf[0], asset_class=ac)
            elif "?all" in s0:
                F.add("medium", cat, d, "SPF neutral policy (?all)", "SPF does not instruct receivers to reject spoofed mail.",
                      "Move to ~all then -all.", evidence=spf[0], asset_class=ac)
        dm = p.get("dmarc", [])
        if p.get("posture_unknown"):
            pass
        elif not dm:
            F.add("medium", cat, d, "No DMARC record", "Spoofed mail from this domain will not be rejected by receivers.",
                  "Publish DMARC (start p=none with rua reporting, move to p=reject).", refs=[REFS["dmarc"]], group="Missing DMARC", asset_class=ac)
        else:
            pol = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dm[0], re.I)
            pol = pol.group(1).lower() if pol else "none"
            if pol == "none":
                F.add("medium", cat, d, "DMARC policy is monitor-only (p=none)", "Receivers are not told to block spoofed mail.",
                      "Move DMARC to p=quarantine then p=reject once reports are clean.", evidence=dm[0], refs=[REFS["dmarc"]],
                      group="DMARC p=none", asset_class=ac)
            pct = re.search(r"\bpct\s*=\s*(\d+)", dm[0], re.I)
            if pol != "none" and pct and int(pct.group(1)) < 100:
                F.add("low", cat, d, "DMARC enforced on partial traffic", f"pct={pct.group(1)}.", "Raise pct to 100.", evidence=dm[0], asset_class=ac)
        if not p.get("caa") and not p.get("posture_unknown"):
            F.add("low", cat, d, "No CAA record", "Any public CA may issue certificates for this domain.",
                  "Publish CAA records naming the CAs you use.", group="Missing CAA", asset_class=ac)
        if p.get("dnssec") is False and not p.get("posture_unknown"):
            F.add("info", cat, d, "DNSSEC not enabled", "Zone is unsigned.", "Consider enabling DNSSEC at your DNS provider.",
                  group="DNSSEC not enabled", asset_class=ac)
        for ns, ok in (p.get("axfr") or {}).items():
            if ok:
                F.add("high", cat, f"{d} @ {ns}", "DNS zone transfer (AXFR) allowed",
                      "The full zone, including internal hostnames, can be downloaded by anyone.",
                      "Restrict AXFR to secondary name servers only.", evidence=f"AXFR {d} @ {ns} succeeded", asset_class=ac)
        for t in p.get("dangling_targets", []):
            F.add("high", "Subdomain Takeover", f"{d} ({t})", f"Dangling {t.split()[0]} record",
                  "An MX/NS target that does not resolve can be registered by an attacker to receive mail or answer DNS for the domain.",
                  "Remove or correct the record immediately.", evidence=f"{t} -> NXDOMAIN", group="Dangling MX/NS record", asset_class=ac)
        if p.get("spf_netblocks"):
            F.add("info", "Asset Hygiene", d, "SPF lists sender netblocks (candidate owned ranges)",
                  "SPF ip4/ip6 ranges usually belong to the organization's mail egress or on-prem networks.",
                  "Confirm ownership and add owned ranges to --cidr scope for the next run.",
                  evidence=", ".join(p["spf_netblocks"][:10]), group="SPF netblocks to verify", asset_class=ac)
        realm = (obs.get("m365") or {}).get(d)
        if realm and realm.get("namespace") == "Federated" and realm.get("federated_idp"):
            F.add("low", "Remote Access / Edge", d, f"Microsoft 365 sign-in federated to {realm['federated_idp']}",
                  "Federated IdPs (e.g. AD FS) are internet-facing password-spray and token-forgery targets.",
                  "Confirm the IdP is patched, has smart lockout/MFA, and consider migrating to cloud authentication.",
                  evidence=f"getuserrealm: NameSpaceType=Federated, AuthURL host={realm['federated_idp']}",
                  group="Federated M365 identity provider", asset_class="Identity / messaging")

    for item in obs.get("internal_ips", []):
        F.add("low", "Asset Hygiene", item["host"], "Internal IP address published in public DNS",
              "Public DNS reveals internal addressing; useful reconnaissance for attackers. Not scanned.",
              "Move internal records to split-horizon/internal DNS.", evidence=f"{item['host']} -> {item['ip']}",
              group="Internal IPs in public DNS")

    for r in obs.get("related", []):
        if r["confidence"] == "high":
            F.add("low", "Asset Hygiene", r["domain"], "Domain likely owned by the organization but not in scan scope",
                  "Unmonitored domains are a common source of forgotten, unpatched sites and subdomain takeovers.",
                  "Confirm ownership; add it to the domains list for the next run (see related_domains.txt) or retire it.",
                  evidence="; ".join(r["evidence"][:3]), group="Out-of-scope related domain", validated=False,
                  asset_class="DNS / email")

    # --- Takeover ---------------------------------------------------------------
    for h in obs["hosts"].values():
        tk = h.get("takeover")
        if tk:
            if tk.get("likely"):
                F.add("high", "Subdomain Takeover", h["name"], f"Possible subdomain takeover ({tk['provider']})",
                      "Hostname points to a third-party resource that appears unclaimed. An attacker who claims it serves content on your domain (phishing, cookie theft).",
                      "Remove the DNS record or reclaim the resource.", evidence=f"{h['name']} -> {' -> '.join(h['cname_chain'])}; {tk['evidence']}",
                      group="Possible subdomain takeover")
            else:
                F.add("medium", "Subdomain Takeover", h["name"], "Dangling CNAME record",
                      "Hostname CNAMEs to a name that no longer resolves.", "Remove stale DNS records.",
                      evidence=f"{h['name']} -> {' -> '.join(h['cname_chain'])}", group="Dangling CNAME", validated=False)

    # --- Services ---------------------------------------------------------------
    tarpits = {}
    for s in obs["services"]:
        key = f"{s['ip']}:{s['port']}"
        names = ", ".join(s["hostnames"][:4]) + (" ..." if len(s["hostnames"]) > 4 else "")
        label = key + (f" ({names})" if names else "")
        ac = service_class(s)
        kw = {"svc_key": key, "asset_class": ac}
        if s.get("tarpit"):
            tarpits[s["ip"]] = s["tarpit"]
        svc_name, port_sev, why = PORT_DB.get(s["port"], (s["service"], "low", "Non-standard service exposed."))
        vuln_probes = [p for p in s["probes"] if p["result"] == "vulnerable"]

        for p in vuln_probes:  # confirmed unauthenticated access supersedes "port exposed"
            F.add("critical", "Unauthenticated Access", label, p["check"],
                  f"{svc_name} is reachable from the internet and accepts requests without authentication.",
                  "Remove internet exposure and enable authentication immediately; review the host for compromise.",
                  evidence=f"{s['port']}/tcp open; {p['evidence']}", group=p["check"], **kw)

        if s["port"] in OT_PORTS and not s.get("tarpit"):
            ot = s.get("ot") or {}
            if ot.get("confirmed"):
                F.add("critical", "OT / ICS Exposure", label, f"{svc_name} ({s['port']}/tcp) reachable from the internet - protocol confirmed",
                      why + " Attackers can read or change process values directly.",
                      "Remove internet exposure now (firewall / segmentation); require VPN + jump host for remote OT access; check for unauthorized changes.",
                      evidence=ot.get("evidence", ""), group=f"Internet-exposed OT protocol ({svc_name})", **kw)
            else:
                F.add("high", "OT / ICS Exposure", label, f"OT port {s['port']}/tcp ({svc_name}) open - protocol not confirmed",
                      "Port is open but did not answer a read-only protocol handshake (could be a proxy, honeypot or filtered device).",
                      "Identify the listener; if it is an OT device, remove internet exposure.",
                      evidence=ot.get("evidence", "TCP port open"), group="Open OT port (unconfirmed)", validated=False, **kw)
        elif port_sev in ("critical", "high", "medium") and not s["shared"] and not s.get("tarpit") and not vuln_probes:
            F.add(port_sev, "Exposed Service", label, f"{svc_name} ({s['port']}/tcp) exposed to the internet", why,
                  f"Remove internet exposure for {svc_name}: firewall it, or require VPN / ZTNA / allow-listed IPs.",
                  evidence=s["banner"][:120] or "TCP port open", group=f"Exposed {svc_name}", **kw)

        backport = bool(re.search(r"ubuntu|debian|deb\d|el\d|centos|rhel|amzn", (s["banner"] or "") + " ".join(h["server"] for h in s["http"]), re.I))
        for prod in s["products"]:
            for rule in VULN_RULES:
                if rule["product"] == prod["product"] and version_matches(rule, prod["version"]):
                    cve = rule["id"] if rule["id"].startswith("CVE") else None
                    kev = rule["kev"] or bool(kev_feed and cve and cve in kev_feed)
                    conf = "low (distro backports possible)" if backport else "medium (banner-based)"
                    refs = ([REFS["nvd"] + cve] if cve else []) + ([REFS["kev"]] if kev else [])
                    cat = "End-of-Life Software" if rule["id"].startswith("EOL") else "Vulnerable Version"
                    detail = f"{prod['product']} {prod['version']} detected via {prod['source']}."
                    if kev_feed and cve in (kev_feed or {}):
                        k = kev_feed[cve]
                        detail += f" CISA KEV: added {k.get('dateAdded', '?')}, ransomware use: {k.get('knownRansomwareCampaignUse', 'Unknown')}."
                    F.add(rule["sev"], cat, label, rule["title"] + (" [CISA KEV]" if kev else ""), detail, rule["fix"],
                          evidence=prod["evidence"], refs=refs, confidence=conf, group=rule["title"], validated=False,
                          cves=[cve] if cve else [], kev=kev, epss=epss.get(cve) if cve else None, **kw)
            if prod["product"] in ("Apache httpd", "nginx", "Microsoft-IIS", "PHP", "OpenSSL", "Apache Tomcat", "lighttpd", "Jetty") \
                    and "HTTP" in prod["source"]:
                F.add("low", "Information Disclosure", label, "Software version disclosed in HTTP responses",
                      "Exact versions help attackers pick exploits.", "Suppress version strings (ServerTokens Prod, expose_php Off, removeServerHeader).",
                      evidence=prod["evidence"], group="Version disclosure", **kw)

        for w in s["web_paths"]:
            if w["sev"] == "info":
                continue
            F.add(w["sev"], "Sensitive Exposure", w["url"], w["label"], "Sensitive file or diagnostic endpoint publicly reachable.",
                  "Remove the file/endpoint or block it at the web server; rotate any exposed secrets.", evidence=w["evidence"],
                  group=w["label"], **kw)

        for v in s["vpn"]:
            vendor = next((k for k in VPN_KEV_EXAMPLES if k.lower() in v["product"].lower()), None)
            F.add("high", "Remote Access / Edge", label, f"Internet-facing {v['product']} portal - verify patch level",
                  f"Edge/VPN appliances are the leading initial-access target and recur in CISA KEV ({VPN_KEV_EXAMPLES.get(vendor, '')}). Firmware version is not visible externally.",
                  "Confirm firmware is on the vendor's latest fixed release, enforce phishing-resistant MFA, keep the admin interface off the internet, and forward auth logs to the SIEM.",
                  evidence=f"{v['url']} - {v['evidence']}", refs=[REFS["kev"]], group="Internet-facing VPN / edge portal",
                  svc_key=key, asset_class="Edge / remote access")

        for app in s.get("apps", []):
            app_ac = "Edge / remote access" if "FortiGate" in app["product"] else \
                "Identity / messaging" if "AD FS" in app["product"] else \
                "Data store" if re.search(r"MOVEit|GoAnywhere|CrushFTP|Cleo", app["product"]) else "DevOps / admin"
            F.add(app["severity"], "High-Value Application", label, f"Internet-facing {app['product']}",
                  f"Frequently exploited for initial access / data theft ({app['note']}).",
                  "Verify it is fully patched (check CISA KEV for this product), restrict access to VPN/allow-list where possible, and enable MFA.",
                  evidence=f"{app['url']} - {app['evidence']}", refs=[REFS["kev"]], group=f"Internet-facing {app['product']}",
                  svc_key=key, asset_class=app_ac)

        for h in s["http"]:
            tgt = f"{h['scheme']}://{h['vhost']}:{s['port']}"
            if h["dir_listing"]:
                F.add("medium", "Web Misconfiguration", tgt, "Directory listing enabled", "Web server lists directory contents.",
                      "Disable autoindex / directory browsing.", evidence=h["title"], group="Directory listing enabled", **kw)
            if h["default_page"]:
                F.add("low", "Web Misconfiguration", tgt, f"Default web server page ({h['default_page']})",
                      "Default pages often indicate orphaned or unmanaged servers.", "Confirm ownership; decommission or configure the site.",
                      evidence=h["title"], group="Default web server page", **kw)
            t = (h["title"] or "").lower()
            admin = next((lbl for rx, lbl in ADMIN_TITLES if re.search(rx, t)), None)
            if admin and not s["vpn"] and not s.get("apps"):
                edge = admin in ("Fortinet admin", "pfSense", "Router admin", "UniFi controller")
                F.add("high" if edge else "medium", "Exposed Admin Interface", tgt, f"Administrative interface exposed: {admin}",
                      "Management and DevOps consoles should not be reachable from the internet." +
                      (" Edge-device management interfaces are a recurring KEV target." if edge else ""),
                      "Move behind VPN/ZTNA or IP allow-list; enforce SSO + MFA.", evidence=f"Title: {h['title']}",
                      group="Exposed admin interface", svc_key=key, asset_class="Edge / remote access" if edge else "DevOps / admin")
            if h["scheme"] == "http" and s["port"] == 80 and h["status"] == 200 and not h["location"].lower().startswith("https"):
                F.add("low", "Web Misconfiguration", tgt, "HTTP served without redirect to HTTPS",
                      "Content is available over cleartext HTTP.", "Redirect all HTTP to HTTPS and enable HSTS.",
                      evidence=f"HTTP {h['status']}", group="No HTTPS redirect", **kw)
            if h["scheme"] == "https" and not h["hsts"] and h["status"] < 400:
                F.add("low", "Web Misconfiguration", tgt, "HSTS header missing", "Browsers may be downgraded to HTTP.",
                      "Add Strict-Transport-Security with a long max-age.", group="HSTS missing", **kw)
            if h.get("bigip_internal"):
                F.add("low", "Information Disclosure", tgt, "Internal IP disclosed via F5 BIG-IP persistence cookie",
                      "Unencrypted BIGipServer cookies encode the internal pool member address.",
                      "Enable cookie encryption on the BIG-IP persistence profile.", evidence=", ".join(h["bigip_internal"]),
                      group="BIG-IP cookie internal IP disclosure", **kw)

        for t in s["tls"]:
            c = t["cert"]
            who = t["sni"] or s["ip"]
            tgt = f"{who}:{s['port']}"
            if c.get("not_after"):
                exp = dt.datetime.fromisoformat(c["not_after"])
                days = (exp - now).days
                if days < 0:
                    F.add("high", "Certificate", tgt, "TLS certificate expired", f"Expired {-days} days ago ({exp.date()}).",
                          "Renew the certificate and automate renewal (ACME).", evidence=f"CN={c['subject_cn']}", group="Expired certificate", **kw)
                elif days <= 14:
                    F.add("high", "Certificate", tgt, "TLS certificate expires within 14 days", f"Expires {exp.date()} ({days} days).",
                          "Renew now and automate renewal.", evidence=f"CN={c['subject_cn']}", group="Certificate expiring <=14 days", **kw)
                elif days <= 30:
                    F.add("medium", "Certificate", tgt, "TLS certificate expires within 30 days", f"Expires {exp.date()} ({days} days).",
                          "Schedule renewal.", evidence=f"CN={c['subject_cn']}", group="Certificate expiring <=30 days", **kw)
            ve = (t.get("verify_error") or "").lower()
            if c.get("self_signed") or "self-signed" in ve or "self signed" in ve:
                F.add("medium", "Certificate", tgt, "Self-signed certificate", "Users are trained to click through warnings; enables MITM.",
                      "Use a publicly trusted certificate.", evidence=f"Issuer={c['issuer']}", group="Self-signed certificate", **kw)
            elif "hostname mismatch" in ve or "doesn't match" in ve or "not valid for" in ve:
                F.add("medium", "Certificate", tgt, "Certificate hostname mismatch", t["verify_error"],
                      "Issue a certificate covering this hostname.", evidence=f"CN={c['subject_cn']}; SANs={', '.join(c['sans'][:5])}",
                      group="Certificate hostname mismatch", **kw)
            elif "unable to get local issuer" in ve or "unable to verify" in ve:
                F.add("medium", "Certificate", tgt, "Untrusted or incomplete certificate chain", t["verify_error"],
                      "Serve the full intermediate chain from a public CA.", evidence=f"Issuer={c['issuer']}", group="Untrusted certificate chain", **kw)
            if c.get("key") == "RSA" and c.get("key_bits") and c["key_bits"] < 2048:
                F.add("medium", "Certificate", tgt, f"Weak RSA key ({c['key_bits']}-bit)", "RSA keys below 2048 bits are breakable.",
                      "Reissue with RSA 2048+/ECDSA P-256.", group="Weak certificate key", **kw)
            if c.get("sig_alg") in ("sha1", "md5"):
                F.add("medium", "Certificate", tgt, f"Weak certificate signature ({c['sig_alg'].upper()})", "Deprecated signature algorithm.",
                      "Reissue with SHA-256.", group="Weak certificate signature", **kw)
        legacy = [k for k, v in (s.get("legacy_tls") or {}).items() if v]
        if legacy:
            F.add("medium", "TLS Configuration", label, f"Legacy TLS supported ({', '.join(legacy)})",
                  "TLS 1.0/1.1 are deprecated (RFC 8996) and fail PCI DSS.", "Disable TLS 1.0 and 1.1.", group="Legacy TLS supported", **kw)

    for ip, why in tarpits.items():
        F.add("info", "Asset Hygiene", ip, "Host answers on most ports (tarpit / accept-all firewall)",
              "Port-exposure findings for this IP were suppressed because open ports could not be trusted.",
              "Verify manually which services are really exposed (or review firewall NAT rules).", evidence=why,
              group="Tarpit / accept-all host", validated=False)

    shodan_findings(F, obs, now, kev_feed, epss)
    via_shodan = {f"{s['ip']}:{s['port']}" for s in obs["services"] if s.get("via") == "shodan"}
    for f in F.items:
        f["discovered_by"] = "shodan" if f["source"] != "live" or f["svc_key"] in via_shodan else "live"
        f["priority_score"], f["priority"] = priority_of(f)
        f["sla_days"] = SLA_DAYS[f["priority"]] if f["severity"] != "info" else None
        ident = f["svc_key"] if f["asset"].startswith(f["svc_key"] + " ") or f["asset"] == f["svc_key"] else f["asset"]
        f["id"] = "EXP-" + hashlib.sha1(f"{f['group']}|{ident}".encode()).hexdigest()[:8].upper()
        f["status"], f["first_seen"] = "new", now.strftime("%Y-%m-%d")
    return sorted(F.items, key=lambda f: (int(f["priority"][1]), -f["priority_score"], -SEV_ORDER[f["severity"]], f["category"], f["asset"]))


def _baseline_state(f, obs):
    """Is an earlier finding that is absent from this run fixed, or was it simply not looked at?"""
    m = re.fullmatch(r"(.+):(\d+)(/udp)?", f.get("svc_key", ""))
    ip, port = (m.group(1), int(m.group(2))) if m else (f.get("svc_key", ""), None)
    if not is_ip(ip):
        return "fixed"
    if f.get("source", "live") != "live":
        sh = obs.get("shodan") or {}
        if ip not in sh.get("checked", []):
            return "not_checked"
        rec = sh.get("ips", {}).get(ip)
        now_src = rec["source"] if rec else f["source"]
        if now_src != f["source"] or (rec and rec["noisy"]):
            return "not_checked"  # InternetDB and the full API do not see the same detail
        if m and not m.group(3) and any(s["ip"] == ip and s["port"] == port for s in obs["services"]) and not f.get("cves"):
            return "superseded"   # the live scan now reports this port itself
        return "fixed"
    if port and (obs.get("passive") or f.get("discovered_by") == "shodan") and port not in obs.get("tried", {}).get(ip, ()):
        return "not_checked"
    return "fixed"


def apply_baseline(findings, path, obs=None):
    """Mark findings new/recurring vs a previous exposure_report.json. Returns (fixed, not_checked)."""
    with open(path, encoding="utf-8") as fh:
        rep = json.load(fh)
    old = {f["id"]: f for f in rep.get("not_checked", []) + rep.get("findings", [])}
    cur = {f["id"] for f in findings}
    for f in findings:
        if f["id"] in old:
            f["status"], f["first_seen"] = "recurring", old[f["id"]].get("first_seen", f["first_seen"])
    fixed, not_checked = [], []
    for i, o in old.items():
        if i in cur:
            continue
        state = _baseline_state(o, obs or {"services": []})
        if state == "not_checked":
            not_checked.append({**o, "status": "not checked"})  # carried forward so history survives a gap
        elif state == "fixed":
            fixed.append({"id": o["id"], "severity": o["severity"], "asset": o["asset"], "title": o["title"],
                          "first_seen": o.get("first_seen", "")})
    return fixed, not_checked


def summarize(obs, findings, now=None, fixed=None):
    now = now or utcnow()
    sev = {k: 0 for k in SEV_ORDER}
    for f in findings:
        sev[f["severity"]] += 1
    pri = {k: 0 for k in SLA_DAYS}
    for f in findings:
        pri[f["priority"]] += 1 if f["severity"] != "info" else 0
    # Exposure index: mean of the worst priority score of the 10 riskiest assets (not saturated by finding volume)
    asset_worst = {}
    for f in findings:
        asset_worst[f["svc_key"]] = max(asset_worst.get(f["svc_key"], 0), f["priority_score"])
    top = sorted(asset_worst.values(), reverse=True)[:10]
    score = round(sum(top) / len(top)) if top else 0
    p1v = any(f["priority"] == "P1" and f["validated"] for f in findings)
    kevs = [f for f in findings if f["kev"]]
    grade = "F" if (p1v or any(f["source"] == "live" for f in kevs)) else "D" if pri["P1"] else "C" if pri["P2"] else "B" if pri["P3"] else "A"

    certs = []
    for s in obs["services"]:
        for t in s["tls"]:
            c = t["cert"]
            days = (dt.datetime.fromisoformat(c["not_after"]) - now).days if c.get("not_after") else None
            certs.append({"host": t["sni"] or s["ip"], "port": s["port"], "ip": s["ip"], "subject_cn": c.get("subject_cn", ""),
                          "issuer": c.get("issuer", ""), "not_after": (c.get("not_after") or "")[:10], "days_left": days,
                          "sans": c.get("sans", [])[:20], "key": f"{c.get('key', '')} {c.get('key_bits') or ''}".strip(),
                          "sig_alg": c.get("sig_alg", ""), "protocol": t.get("protocol", ""),
                          "trusted": not bool(t.get("verify_error")) and not c.get("self_signed"),
                          "verify_error": t.get("verify_error") or ""})
    edge = [{"asset": f"{s['ip']}:{s['port']}", "hostnames": s["hostnames"], "kind": "VPN / remote access", **v}
            for s in obs["services"] for v in s["vpn"]]
    edge += [{"asset": f"{s['ip']}:{s['port']}", "hostnames": s["hostnames"], "kind": "High-value application", **a}
             for s in obs["services"] for a in s.get("apps", [])]

    groups = {}
    for f in findings:
        if f["severity"] == "info":
            continue
        g = groups.setdefault(f["group"], {"title": f["group"], "severity": f["severity"], "priority": f["priority"],
                                           "score": f["priority_score"], "count": 0, "recommendation": f["recommendation"],
                                           "assets": [], "kev": False, "validated": False})
        g["count"] += 1
        g["kev"] |= f["kev"]
        g["validated"] |= f["validated"]
        if f["priority_score"] > g["score"]:
            g.update(score=f["priority_score"], priority=f["priority"])
        if SEV_ORDER[f["severity"]] > SEV_ORDER[g["severity"]]:
            g["severity"] = f["severity"]
        if len(g["assets"]) < 6:
            g["assets"].append(f["asset"])
    for g in groups.values():
        g["sla_days"] = SLA_DAYS[g["priority"]]
    actions = sorted(groups.values(), key=lambda g: (int(g["priority"][1]), -g["score"], -g["count"]))[:12]

    by_asset = {}
    for f in findings:
        if f["severity"] == "info":
            continue
        a = by_asset.setdefault(f["svc_key"], {"asset": f["svc_key"], "class": f["asset_class"], "score": 0, "priority": "P4",
                                              "findings": 0, "kev": 0, "titles": []})
        a["findings"] += 1
        a["kev"] += 1 if f["kev"] else 0
        if f["priority_score"] >= a["score"]:
            a.update(score=f["priority_score"], priority=f["priority"], **{"class": f["asset_class"]})
        if len(a["titles"]) < 4:
            a["titles"].append(f["title"])
    for s in obs["services"]:
        k = f"{s['ip']}:{s['port']}"
        if k in by_asset:
            by_asset[k]["hostnames"] = s["hostnames"][:4]
    assets = sorted(by_asset.values(), key=lambda a: (-a["score"], -a["findings"]))[:25]

    cats = {}
    for f in findings:
        cats[f["category"]] = cats.get(f["category"], 0) + 1
    hosts = obs["hosts"].values()
    ot = sum(1 for f in findings if f["category"] == "OT / ICS Exposure" and f["source"] == "live")
    crit_valid = sum(1 for f in findings if f["severity"] == "critical" and f["validated"])

    # 60-second narrative for leadership
    p1_titles = [g["title"] for g in actions if g["priority"] == "P1"][:3]
    narrative = []
    if pri["P1"]:
        narrative.append(f"{pri['P1']} priority-1 exposure(s) need remediation within {SLA_DAYS['P1']} days, led by: "
                         + "; ".join(p1_titles) + ".")
    else:
        narrative.append("No priority-1 exposures were found in this scan.")
    bits = []
    if kevs:
        bits.append(f"{len(kevs)} finding(s) match vulnerabilities CISA lists as actively exploited (pending version validation)")
    if ot:
        bits.append(f"{ot} industrial-control (OT/ICS) service(s) answer from the internet")
    if edge:
        bits.append(f"{len(edge)} VPN/edge or high-value application portal(s) are internet-facing and must be kept on current firmware")
    if bits:
        txt = "; ".join(bits)
        narrative.append(txt[0].upper() + txt[1:] + ".")
    third = [f for f in findings if f["source"] != "live"]
    if third:
        narrative.append(f"Shodan reported {len(third)} further item(s) this scan could not confirm; validate them before acting.")
    narrative.append("Ask of leadership: approve emergency change windows for P1 items and confirm owners for each affected asset"
                     + (f"; {len(fixed)} item(s) were fixed since the last scan." if fixed else "."))

    return {
        "severity": sev, "priority": pri, "score": score, "grade": grade, "narrative": narrative,
        "hostnames": len(obs["hosts"]), "live_hosts": sum(1 for h in hosts if h["a"] or h["aaaa"]),
        "ips": len({s["ip"] for s in obs["services"]} | {ip for h in hosts for ip in h["a"]
                    if ipaddress.ip_address(ip).is_global}),
        "services": len(obs["services"]), "edge_count": len(edge), "ot_exposures": ot, "critical_validated": crit_valid,
        "validated": sum(1 for f in findings if f["validated"]), "needs_validation": sum(1 for f in findings if not f["validated"]),
        "certs_expiring_30": sum(1 for c in certs if c["days_left"] is not None and 0 <= c["days_left"] <= 30),
        "certs_expired": sum(1 for c in certs if c["days_left"] is not None and c["days_left"] < 0),
        "kev_findings": len(kevs), "new": sum(1 for f in findings if f["status"] == "new"),
        "recurring": sum(1 for f in findings if f["status"] == "recurring"), "fixed": fixed or [],
        "categories": dict(sorted(cats.items(), key=lambda kv: -kv[1])),
        "actions": actions, "assets": assets,
        "certs": sorted(certs, key=lambda c: (c["days_left"] if c["days_left"] is not None else 99999)),
        "edge": edge,
    }


def build_report(obs, findings, meta, fixed=None, not_checked=None):
    summ = summarize(obs, findings, fixed=fixed)
    worst = {}
    for f in findings:
        if SEV_ORDER[f["severity"]] > SEV_ORDER.get(worst.get(f["svc_key"], "info"), 0):
            worst[f["svc_key"]] = f["severity"]
    services = []
    for s in obs["services"]:
        k = f"{s['ip']}:{s['port']}"
        services.append({
            "ip": s["ip"], "port": s["port"], "service": s["service"], "hostnames": s["hostnames"],
            "risk": worst.get(k, "info"), "class": service_class(s),
            "products": [f"{p['product']} {p['version']}" for p in s["products"]],
            "banner": s["banner"][:160], "titles": sorted({h["title"] for h in s["http"] if h["title"]})[:3],
            "shared": s["shared"], "cdn": s.get("cdn") or "", "tarpit": bool(s.get("tarpit")),
            "via": s.get("via", ""),
        })
    hosts = []
    internal = {i["host"]: i["ip"] for i in obs.get("internal_ips", [])}
    for h in sorted(obs["hosts"].values(), key=lambda x: x["name"]):
        tags = []
        if h["shared"]:
            tags.append(f"shared:{h['provider']}")
        if h.get("takeover"):
            tags.append("takeover-risk" if h["takeover"].get("likely") else "dangling")
        if h["status"] != "ok":
            tags.append(h["status"])
        if h["name"] in internal:
            tags.append("internal-ip (not scanned)")
        if h["aaaa"] and not meta.get("flags", {}).get("ipv6"):
            tags.append("ipv6 not scanned")
        hosts.append({"name": h["name"], "a": h["a"], "aaaa": h["aaaa"], "cname": h["cname_chain"],
                      "sources": h.get("sources", []), "tags": tags})
    dnsp = []
    for d, p in obs["domains"].items():
        realm = (obs.get("m365") or {}).get(d) or {}
        dnsp.append({"domain": d, "mx": p.get("mx", []), "ns": p.get("ns", []), "spf": p.get("spf", []),
                     "dmarc": p.get("dmarc", []), "caa": bool(p.get("caa")), "dnssec": p.get("dnssec"),
                     "mta_sts": bool(p.get("mta_sts")), "axfr_open": [ns for ns, v in (p.get("axfr") or {}).items() if v],
                     "wildcard": p.get("wildcard", []), "spf_netblocks": p.get("spf_netblocks", []),
                     "spf_includes": p.get("spf_includes", []), "dangling": p.get("dangling_targets", []),
                     "m365": (realm.get("namespace", "") + (f" -> {realm['federated_idp']}" if realm.get("federated_idp") else "")) or "n/a"})
    related = [{**r, "evidence": r["evidence"][:4]} for r in obs.get("related", [])]
    summ["related_high"] = sum(1 for r in related if r["confidence"] == "high")
    summ["related_total"] = len(related)
    if summ["related_high"]:
        summ["narrative"].insert(len(summ["narrative"]) - 1,
                                 f"{summ['related_high']} other domain(s) appear to belong to the organization but were not in scope; "
                                 "confirm ownership and add them to the next scan.")
    shodan = [{"ip": ip, "org": r["org"], **s, "vulns": len(s["vulns"]), "source": r["source"],
               "status": "ignored: tarpit / honeypot" if r["noisy"] else shodan_status(obs, ip, s)}
              for ip, r in sorted((obs.get("shodan") or {}).get("ips", {}).items()) for s in r["services"]]
    return {"shodan": shodan, "not_checked": not_checked or [], "meta": meta, "summary": summ, "findings": findings, "services": services, "hosts": hosts,
            "dns": dnsp, "related": related, "errors": obs.get("errors", [])}


def _csv_safe(v):
    """Neutralize spreadsheet formula injection from attacker-controlled banners/titles."""
    v = "" if v is None else str(v)
    if re.fullmatch(r"-?\d+(\.\d+)?", v):
        return v
    return "'" + v if v.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@") or v[:1] in ("\t", "\r", "\n") else v


def write_outputs(report, outdir):
    report = scrub(report)
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "exposure_report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)

    def wcsv(name, header, rows):
        with open(os.path.join(outdir, name), "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(header)
            for r in rows:
                w.writerow([_csv_safe(x) for x in r])
    wcsv("findings.csv",
         ["id", "priority", "priority_score", "severity", "sla_days", "status", "first_seen", "owner", "category", "asset_class",
          "asset", "title", "detail", "evidence", "recommendation", "validated", "confidence", "kev", "epss", "cves",
          "nist_csf", "cis_v8", "refs", "source"],
         [[x["id"], x["priority"], x["priority_score"], x["severity"], x["sla_days"] or "", x["status"], x["first_seen"], "",
           x["category"], x["asset_class"], x["asset"], x["title"], x["detail"], x["evidence"], x["recommendation"],
           "yes" if x["validated"] else "needs validation", x["confidence"], "yes" if x["kev"] else "",
           "" if x["epss"] is None else f"{x['epss']:.3f}", " ".join(x["cves"]), x["csf"], x["cis"], " ".join(x["refs"]), x["source"]]
          for x in report["findings"]])
    wcsv("services.csv", ["ip", "port", "service", "risk", "asset_class", "hostnames", "products", "titles", "banner", "cdn", "tarpit", "found_via"],
         [[s["ip"], s["port"], s["service"], s["risk"], s["class"], " ".join(s["hostnames"]), "; ".join(s["products"]),
           "; ".join(s["titles"]), s["banner"], s["cdn"], s["tarpit"], s["via"] or "scan"] for s in report["services"]])
    wcsv("hosts.csv", ["hostname", "ipv4", "ipv6", "cname_chain", "sources", "tags"],
         [[h["name"], " ".join(h["a"]), " ".join(h["aaaa"]), " -> ".join(h["cname"]), " ".join(h["sources"]), " ".join(h["tags"])]
          for h in report["hosts"]])
    if report["meta"].get("shodan"):
        wcsv("shodan.csv", ["ip", "port", "transport", "service", "product", "last_seen", "cve_count", "live_scan", "org", "source"],
             [[x["ip"], x["port"], x["transport"], x["module"], x["product"], x["last_seen"], x["vulns"], x["status"], x["org"],
               x["source"]] for x in report["shodan"]])
    rel = report.get("related", [])
    wcsv("related_domains.csv", ["domain", "confidence", "score", "resolves", "brand_match", "sources", "evidence"],
         [[r["domain"], r["confidence"], r["score"], r["resolves"], r["brand_match"], " ".join(r["sources"]),
           " | ".join(r["evidence"])] for r in rel])
    with open(os.path.join(outdir, "related_domains.txt"), "w", encoding="utf-8") as f:
        f.write("# Candidate domains owned by the same organization (high + medium confidence).\n"
                "# VERIFY OWNERSHIP before scanning, then use: --domains-file related_domains.txt\n")
        for r in rel:
            if r["confidence"] in ("high", "medium"):
                f.write(f"{r['domain']}    # {r['confidence']}: {', '.join(r['sources'])}\n")
    data = json.dumps(report, default=str).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    data = data.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    head, tail = DASHBOARD_HTML.split("__REPORT_JSON__", 1)
    html = head.replace("__TITLE__", _esc(report["meta"]["org"])) + data + tail
    path = os.path.join(outdir, "dashboard.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    return path


def _esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>External Exposure Report - __TITLE__</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#14181f;--mute:#5b6472;--line:#e3e6eb;--crit:#b42318;--high:#e04f16;--med:#b88704;--low:#2e62d9;--info:#6b7280;--ok:#16794a}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#0f1720;color:#fff;padding:22px 28px}header h1{margin:0 0 4px;font-size:22px}header .sub{color:#aab4c3;font-size:13px}
main{max-width:1440px;margin:0 auto;padding:20px 24px 60px}
h2{font-size:16px;margin:28px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.kpi .v{font-size:26px;font-weight:700}.kpi .l{color:var(--mute);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.grade{display:inline-block;width:44px;height:44px;border-radius:10px;color:#fff;font-weight:800;font-size:26px;text-align:center;line-height:44px;margin-right:10px;vertical-align:middle}
.row{display:grid;grid-template-columns:1fr 1.4fr;gap:14px}@media(max-width:1000px){.row{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;overflow:auto}
.narr{background:#fff;border-left:5px solid #0f1720;border-radius:8px;padding:14px 18px;font-size:15px;margin-bottom:12px}.narr p{margin:4px 0}
.bar{display:flex;height:22px;border-radius:6px;overflow:hidden;background:#eef0f3}.bar div{height:100%}
.legend{display:flex;flex-wrap:wrap;gap:12px;margin-top:8px;font-size:12px;color:var(--mute)}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
.hbar{display:grid;grid-template-columns:190px 1fr 40px;gap:8px;align-items:center;margin:5px 0;font-size:13px}.hbar .t{background:#eef0f3;border-radius:4px;height:12px}.hbar .t div{height:100%;border-radius:4px;background:#3b4a5e}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f0f2f5;font-weight:600;position:sticky;top:0;cursor:pointer;white-space:nowrap}tr:hover td{background:#fafbfc}
.sev,.pri{display:inline-block;padding:2px 8px;border-radius:999px;color:#fff;font-size:11px;font-weight:700;text-transform:uppercase;white-space:nowrap}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}.low{background:var(--low)}.info{background:var(--info)}
.P1{background:#7a0f0f}.P2{background:#c2410c}.P3{background:#a16207}.P4{background:#64748b}
.badge{display:inline-block;border-radius:4px;padding:1px 6px;font-size:11px;font-weight:600;margin:2px 4px 0 0}
.b-ok{background:#dcfce7;color:#14532d}.b-val{background:#fef3c7;color:#78350f}.b-kev{background:#fee2e2;color:#7f1d1d}.b-new{background:#dbeafe;color:#1e3a8a}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}.mute{color:var(--mute)}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}.controls input,.controls select{padding:7px 10px;border:1px solid var(--line);border-radius:8px;font:inherit}
.chip{padding:5px 10px;border:1px solid var(--line);border-radius:999px;background:#fff;cursor:pointer;font-size:12px}.chip.on{background:#0f1720;color:#fff;border-color:#0f1720}
.tag{display:inline-block;background:#eef0f3;border-radius:4px;padding:1px 6px;margin:1px;font-size:11px}
.good{color:var(--ok);font-weight:600}.bad{color:var(--crit);font-weight:600}.warn{color:var(--med);font-weight:600}
.note{background:#fff8e6;border:1px solid #f2d48a;border-radius:8px;padding:10px 14px;font-size:13px;margin-bottom:10px}
.cov{font-size:12px;color:var(--mute);margin-top:8px}
details summary{cursor:pointer;color:var(--low)}
@media print{header{background:#fff;color:#000;border-bottom:2px solid #000}header .sub{color:#000}.controls{display:none}th{position:static}.card{break-inside:avoid}details{display:none}}
</style></head><body>
<header><h1>External Exposure Report &mdash; <span id="org"></span></h1><div class="sub" id="sub"></div><div class="sub" id="sub2"></div></header>
<main>
<div id="errors"></div>
<h2>Executive summary</h2>
<div class="narr" id="narr"></div>
<div class="kpis" id="kpis"></div>
<div class="cov" id="cov"></div>
<div class="row" style="margin-top:14px">
 <div class="card"><b>Open findings by severity</b><div class="bar" id="sevbar" style="margin-top:10px"></div><div class="legend" id="sevleg"></div>
  <div style="margin-top:16px"><b>By category</b><div id="catbars" style="margin-top:8px"></div></div>
  <div style="margin-top:16px" id="fixedbox"></div></div>
 <div class="card"><b>Top priority actions</b> <span class="mute">(ranked by exploitability, CISA KEV, asset class and confidence)</span>
  <table id="actions"><thead><tr><th>Priority</th><th>Issue</th><th>#</th><th>SLA</th><th>Action</th></tr></thead><tbody></tbody></table></div>
</div>
<h2>Assets at risk</h2><div class="card"><table id="assets"><thead><tr><th>Priority</th><th>Asset</th><th>Class</th><th>Findings</th><th>Top issues</th></tr></thead><tbody></tbody></table></div>
<h2>All findings</h2>
<div class="card">
 <div class="controls"><span id="prichips"></span><select id="catsel"><option value="">All categories</option></select>
 <select id="valsel"><option value="">Validated + needs validation</option><option value="1">Validated only</option><option value="0">Needs validation only</option></select>
 <input id="q" placeholder="Search asset, title, evidence..." size="30"><span class="mute" id="fcount"></span></div>
 <table id="ftable"><thead><tr><th data-k="priority_score">Priority</th><th data-k="severity">Severity</th><th data-k="id">ID</th><th data-k="asset">Asset</th><th data-k="title">Finding</th><th>Evidence</th><th>Recommendation</th><th data-k="sla_days">SLA</th></tr></thead><tbody></tbody></table>
</div>
<h2>VPN, edge &amp; high-value applications</h2><div class="card"><table id="edge"><thead><tr><th>Product</th><th>Type</th><th>Asset</th><th>Hostnames</th><th>URL</th><th>Evidence</th></tr></thead><tbody></tbody></table></div>
<h2>Exposed services</h2><div class="card"><div class="controls"><input id="sq" placeholder="Filter services..." size="30"></div><table id="svc"><thead><tr><th>Worst finding</th><th>IP</th><th>Port</th><th>Service</th><th>Class</th><th>Software</th><th>Hostnames</th><th>Banner / title</th></tr></thead><tbody></tbody></table></div>
<div id="shodanbox" style="display:none"><h2>Shodan observations</h2><div class="card"><p class="mute" id="shnote"></p><table id="shodan"><thead><tr><th>IP</th><th>Port</th><th>Service</th><th>Software</th><th>Last seen</th><th>CVEs</th><th>Live scan</th></tr></thead><tbody></tbody></table></div></div>
<h2>TLS certificates</h2><div class="card"><table id="certs"><thead><tr><th>Host</th><th>Port</th><th>Subject CN</th><th>Issuer</th><th>Expires</th><th>Days left</th><th>Key / Sig</th><th>Trust</th></tr></thead><tbody></tbody></table></div>
<h2>DNS, email &amp; identity posture</h2><div class="card"><table id="dns"><thead><tr><th>Domain</th><th>SPF</th><th>DMARC</th><th>CAA</th><th>DNSSEC</th><th>MTA-STS</th><th>Zone transfer</th><th>M365 tenant</th><th>MX / NS / SPF netblocks</th></tr></thead><tbody></tbody></table></div>
<h2>Related domains (not in scope)</h2><div class="card"><p class="mute" id="relnote"></p><table id="related"><thead><tr><th>Confidence</th><th>Domain</th><th>Resolves</th><th>Evidence</th></tr></thead><tbody></tbody></table></div>
<h2>Asset inventory</h2><div class="card"><div class="controls"><input id="hq" placeholder="Filter hosts..." size="30"></div><table id="hosts"><thead><tr><th>Hostname</th><th>IPv4</th><th>CNAME chain</th><th>Source</th><th>Tags</th></tr></thead><tbody></tbody></table></div>
<h2>Scope, methodology &amp; limitations</h2><div class="card" id="method"></div>
</main>
<script type="application/json" id="data">__REPORT_JSON__</script>
<script>
(function(){
const R=JSON.parse(document.getElementById('data').textContent);const S=R.summary,M=R.meta;
const SEV=['critical','high','medium','low','info'];const COL={critical:'#b42318',high:'#e04f16',medium:'#b88704',low:'#2e62d9',info:'#6b7280'};
const RANK={critical:0,high:1,medium:2,low:3,info:4};
function el(t,a,...kids){const e=document.createElement(t);if(a)for(const k in a){if(k==='class')e.className=a[k];else if(k==='style')e.style.cssText=a[k];else e.setAttribute(k,a[k]);}
 for(const c of kids.flat()){if(c==null||c===false)continue;e.appendChild(typeof c==='string'||typeof c==='number'?document.createTextNode(String(c)):c);}return e;}
const sev=s=>el('span',{class:'sev '+s},s);const pri=p=>el('span',{class:'pri '+p},p);
const tags=arr=>(arr||[]).map(t=>el('span',{class:'tag'},t));
const safeUrl=u=>/^https?:\/\/[^\s"'<>]+$/i.test(u)?u:'#';
const empty=(tb,n,msg)=>tb.appendChild(el('tr',null,el('td',{colspan:n,class:'mute'},msg)));
document.getElementById('org').textContent=M.org;
document.getElementById('sub').textContent=`Scope: ${M.domains.join(', ')||'-'}${M.cidrs.length?' | CIDR: '+M.cidrs.join(', '):''}  |  Scan: ${M.started} → ${M.finished} UTC  |  Mode: ${M.mode}  |  Tool v${M.version}`;
document.getElementById('sub2').textContent=`Engagement: ${M.engagement_id||'n/a'}  |  Approved by: ${M.approved_by||'n/a'}  |  Operator: ${M.operator||'n/a'}${M.baseline?'  |  Baseline: '+M.baseline:''}`;
if(R.errors.length)document.getElementById('errors').appendChild(el('div',{class:'note'},el('b',null,'Coverage warnings: '),R.errors.join(' ')));
const nb=document.getElementById('narr');S.narrative.forEach(t=>nb.appendChild(el('p',null,t)));
const gcol={A:'#16794a',B:'#4d8b31',C:'#b88704',D:'#e04f16',F:'#b42318'}[S.grade];
const k=document.getElementById('kpis');
k.appendChild(el('div',{class:'kpi'},el('div',{class:'v'},el('span',{class:'grade',style:'background:'+gcol},S.grade),S.score),el('div',{class:'l'},'Grade / exposure index (0-100, lower is better)')));
const kp=(v,l,c)=>k.appendChild(el('div',{class:'kpi'},el('div',{class:'v',style:c?'color:'+c:''},v),el('div',{class:'l'},l)));
kp(S.priority.P1,`P1 actions (fix ≤${7} days)`,S.priority.P1?'var(--crit)':'');
kp(S.priority.P2,'P2 actions (≤30 days)',S.priority.P2?'var(--high)':'');
kp(S.kev_findings,'CISA KEV matches',S.kev_findings?'var(--crit)':'');
kp(S.critical_validated+' / '+S.severity.critical,'Critical: validated / total',S.severity.critical?'var(--crit)':'');
kp(S.ot_exposures,'OT / ICS exposures',S.ot_exposures?'var(--crit)':'');
kp(S.edge_count,'VPN / edge / high-value apps');
kp(S.ips+' / '+S.services,'Public IPs / open services');
kp(S.live_hosts+' / '+S.hostnames,'Live / discovered hostnames');
kp(S.certs_expired+' / '+S.certs_expiring_30,'Certs expired / ≤30 days',S.certs_expired?'var(--crit)':'');
if(M.baseline)kp(S.new+' / '+S.fixed.length,'New / fixed since baseline');
kp((S.related_high||0)+' / '+(S.related_total||0),'Related domains: high / total',S.related_high?'var(--med)':'');
document.getElementById('cov').textContent=`Coverage & confidence: ${S.validated} findings directly validated, ${S.needs_validation} inferred (banner/version or unconfirmed) and marked "needs validation". `+
 `Not covered: ${M.shodan?'UDP and non-standard ports Shodan has not recorded':'UDP (IKE, SNMP), ports outside the curated list'}, VPN firmware versions, hosts not in CT/DNS. See limitations below.`;
const tot=SEV.reduce((a,s)=>a+S.severity[s],0)||1;const bar=document.getElementById('sevbar'),leg=document.getElementById('sevleg');
SEV.forEach(s=>{if(S.severity[s])bar.appendChild(el('div',{style:`width:${100*S.severity[s]/tot}%;background:${COL[s]}`,title:s+': '+S.severity[s]}));
 leg.appendChild(el('span',null,el('i',{style:'background:'+COL[s]}),`${s} ${S.severity[s]}`));});
const cb=document.getElementById('catbars');const cmax=Math.max(1,...Object.values(S.categories));
for(const [c,n] of Object.entries(S.categories))cb.appendChild(el('div',{class:'hbar'},el('span',null,c),el('div',{class:'t'},el('div',{style:`width:${100*n/cmax}%`})),el('span',null,n)));
if(M.baseline){const fb=document.getElementById('fixedbox');fb.appendChild(el('b',null,`Fixed since baseline (${S.fixed.length})`));
 const ul=el('ul',{class:'mono'});S.fixed.slice(0,15).forEach(f=>ul.appendChild(el('li',null,`${f.id} ${f.severity} ${f.title} @ ${f.asset}`)));fb.appendChild(ul);
 if(R.not_checked.length){fb.appendChild(el('b',null,`Not checked this run (${R.not_checked.length}), not counted as fixed`));
 const nl=el('ul',{class:'mono'});R.not_checked.slice(0,15).forEach(f=>nl.appendChild(el('li',null,`${f.id} ${f.severity} ${f.title} @ ${f.asset}`)));fb.appendChild(nl);}}
const at=document.querySelector('#actions tbody');
S.actions.forEach(a=>at.appendChild(el('tr',null,el('td',null,pri(a.priority),el('div',null,sev(a.severity))),
 el('td',null,el('b',null,a.title),el('div',null,a.kev?el('span',{class:'badge b-kev'},'CISA KEV'):null,el('span',{class:'badge '+(a.validated?'b-ok':'b-val')},a.validated?'Validated':'Needs validation')),
 el('div',{class:'mute mono'},a.assets.slice(0,3).join(', ')+(a.count>3?' …':''))),el('td',null,a.count),el('td',null,a.sla_days+'d'),el('td',null,a.recommendation))));
if(!S.actions.length)empty(at,5,'No findings.');
const ab=document.querySelector('#assets tbody');
S.assets.forEach(a=>ab.appendChild(el('tr',null,el('td',null,pri(a.priority)),el('td',{class:'mono'},a.asset,el('div',{class:'mute'},(a.hostnames||[]).join(', '))),el('td',null,a.class),
 el('td',null,a.findings,a.kev?el('span',{class:'badge b-kev'},a.kev+' KEV'):null),el('td',null,el('ul',{style:'margin:0;padding-left:18px'},...a.titles.map(t=>el('li',null,t)))))));
if(!S.assets.length)empty(ab,5,'No assets with findings.');
// findings
const fb=document.querySelector('#ftable tbody');let active=new Set(['P1','P2','P3','P4']),sortK='priority_score',sortDir=-1;
const chips=document.getElementById('prichips');['P1','P2','P3','P4'].forEach(p=>{const n=R.findings.filter(f=>f.priority===p).length;const c=el('span',{class:'chip on'},`${p} (${n})`);
 c.onclick=()=>{active.has(p)?active.delete(p):active.add(p);c.classList.toggle('on');renderF();};chips.appendChild(c);});
const cs=document.getElementById('catsel');Object.keys(S.categories).forEach(c=>cs.appendChild(el('option',{value:c},c)));
const vs=document.getElementById('valsel');
function renderF(){const q=document.getElementById('q').value.toLowerCase(),cat=cs.value,v=vs.value;fb.textContent='';
 let rows=R.findings.filter(f=>active.has(f.priority)&&(!cat||f.category===cat)&&(v===''||String(+f.validated)===v)&&(!q||(f.asset+' '+f.title+' '+f.evidence+' '+f.detail+' '+f.id).toLowerCase().includes(q)));
 rows.sort((a,b)=>{let x;if(sortK==='severity')x=RANK[b.severity]-RANK[a.severity];else if(sortK==='priority_score'||sortK==='sla_days')x=(a[sortK]||0)-(b[sortK]||0);else x=String(a[sortK]).localeCompare(String(b[sortK]));return x*sortDir;});
 rows.forEach(f=>{const det=el('details',null,el('summary',null,'details'),el('div',null,f.detail),el('div',{class:'mute'},`Category: ${f.category} | Class: ${f.asset_class} | Confidence: ${f.confidence}`),
   el('div',{class:'mute'},`NIST CSF 2.0: ${f.csf||'-'} | CIS v8: ${f.cis||'-'} | First seen: ${f.first_seen}`),f.epss!=null?el('div',{class:'mute'},`EPSS: ${(f.epss*100).toFixed(1)}%`):null,
   ...f.refs.map(r=>el('div',null,el('a',{href:safeUrl(r),target:'_blank',rel:'noopener noreferrer'},r))));
  fb.appendChild(el('tr',null,el('td',null,pri(f.priority),el('div',{class:'mute'},f.priority_score)),el('td',null,sev(f.severity)),el('td',{class:'mono'},f.id),el('td',{class:'mono'},f.asset),
   el('td',null,el('b',null,f.title),el('div',null,f.kev?el('span',{class:'badge b-kev'},'CISA KEV'):null,el('span',{class:'badge '+(f.validated?'b-ok':'b-val')},f.validated?'Validated':'Needs validation'),
   M.baseline?el('span',{class:'badge b-new'},f.status):null),det),
   el('td',{class:'mono'},f.evidence),el('td',null,f.recommendation),el('td',null,f.sla_days?f.sla_days+'d':'-')));});
 if(!rows.length)empty(fb,8,'No findings match the filters.');
 document.getElementById('fcount').textContent=`${rows.length} of ${R.findings.length}`;}
document.getElementById('q').oninput=renderF;cs.onchange=renderF;vs.onchange=renderF;
document.querySelectorAll('#ftable th[data-k]').forEach(th=>th.onclick=()=>{const key=th.dataset.k;sortDir=(sortK===key)?-sortDir:(key==='priority_score'||key==='severity'?-1:1);sortK=key;renderF();});renderF();
// edge
const eb=document.querySelector('#edge tbody');S.edge.forEach(v=>eb.appendChild(el('tr',null,el('td',null,el('b',null,v.product)),el('td',null,v.kind),el('td',{class:'mono'},v.asset),el('td',{class:'mono'},v.hostnames.join(', ')),el('td',{class:'mono'},v.url),el('td',null,v.evidence))));
if(!S.edge.length)empty(eb,6,'No VPN, edge-appliance or high-value application portals detected on scanned ports.');
// services
const sb=document.querySelector('#svc tbody');function renderS(){const q=document.getElementById('sq').value.toLowerCase();sb.textContent='';
 R.services.slice().sort((a,b)=>RANK[a.risk]-RANK[b.risk]||a.ip.localeCompare(b.ip)||a.port-b.port).filter(s=>!q||JSON.stringify(s).toLowerCase().includes(q)).forEach(s=>
 sb.appendChild(el('tr',null,el('td',null,sev(s.risk)),el('td',{class:'mono'},s.ip),el('td',{class:'mono'},s.port),el('td',null,s.service,s.shared?el('span',{class:'tag'},s.cdn||'shared infra'):null,s.tarpit?el('span',{class:'tag'},'tarpit?'):null,s.via?el('span',{class:'tag'},'found via Shodan'):null),
 el('td',null,s.class),el('td',{class:'mono'},s.products.join(', ')),el('td',{class:'mono'},s.hostnames.slice(0,5).join(', ')+(s.hostnames.length>5?' …':'')),el('td',{class:'mono'},(s.titles.join(' | ')||s.banner)))));
 if(!R.services.length)empty(sb,8,'No open services (or passive mode).');}
document.getElementById('sq').oninput=renderS;renderS();
// shodan
if(M.shodan){document.getElementById('shodanbox').style.display='';const st=document.querySelector('#shodan tbody');
 document.getElementById('shnote').textContent=`Data source: Shodan (www.shodan.io), ${M.shodan.source}. ${M.shodan.checked} IP(s) looked up, ${M.shodan.not_checked} not looked up. Third-party observations: validate before acting.`;
 R.shodan.forEach(x=>st.appendChild(el('tr',null,el('td',{class:'mono'},x.ip),el('td',{class:'mono'},x.port+'/'+x.transport),el('td',null,x.module||'-'),el('td',{class:'mono'},x.product||'-'),el('td',null,x.last_seen||'n/a'),el('td',null,x.vulns),el('td',null,x.status))));
 if(!R.shodan.length)empty(st,7,'Shodan has no services recorded for the IPs looked up.');}
// certs
const cbd=document.querySelector('#certs tbody');S.certs.forEach(c=>{const d=c.days_left;const dc=d==null?'':d<0?'bad':d<=30?'warn':'good';
 cbd.appendChild(el('tr',null,el('td',{class:'mono'},c.host),el('td',null,c.port),el('td',{class:'mono'},c.subject_cn),el('td',null,c.issuer),el('td',null,c.not_after),el('td',{class:dc},d==null?'?':d),el('td',{class:'mono'},c.key+' / '+c.sig_alg),el('td',{class:c.trusted?'good':'bad'},c.trusted?'Trusted':(c.verify_error||'Untrusted'))));});
if(!S.certs.length)empty(cbd,8,'No TLS services observed.');
// dns
const db=document.querySelector('#dns tbody');R.dns.forEach(d=>{const yn=(v)=>el('td',{class:v===null||v===undefined?'mute':(v?'good':'bad')},v===null||v===undefined?'n/a':(v?'Yes':'No'));
 const dm=d.dmarc[0]||'';const pol=((dm.match(/(?:^|;)\s*p\s*=\s*(\w+)/i)||[])[1]||'').toLowerCase();
 db.appendChild(el('tr',null,el('td',{class:'mono'},d.domain),el('td',{class:d.spf.length===1&&/-all/.test(d.spf[0])?'good':d.spf.length?'warn':'bad'},d.spf.length?d.spf.join(' | '):'Missing'),
 el('td',{class:pol==='reject'?'good':pol?'warn':'bad'},dm||'Missing'),yn(d.caa),yn(d.dnssec),yn(d.mta_sts),el('td',{class:d.axfr_open.length?'bad':'good'},d.axfr_open.length?'OPEN: '+d.axfr_open.join(', '):'Refused'),
 el('td',null,d.m365),el('td',{class:'mono'},'MX: '+(d.mx.join(', ')||'none'),el('br'),'NS: '+d.ns.join(', '),d.spf_netblocks.length?el('div',null,'SPF netblocks: '+d.spf_netblocks.join(', ')):null,
 d.dangling.length?el('div',{class:'bad'},'Dangling: '+d.dangling.join(', ')):null,d.wildcard.length?el('div',{class:'warn'},'Wildcard DNS: '+d.wildcard.join(', ')):null)));});
// related
const rb=document.querySelector('#related tbody');const RC={high:'high',medium:'medium',low:'low'};
document.getElementById('relnote').textContent=`Other domains that appear to belong to the organization. They were NOT scanned`+
 ((M.related_scanned||[]).length?` (except ${M.related_scanned.join(', ')}, added with --scan-related)`:'')+
 `. Verify ownership, then add them with --domains-file related_domains.txt.`+(M.m365_tenant?` M365 tenant: ${M.m365_tenant}.`:'')+
 ((M.related_orgs||[]).length?` Certificate organization(s): ${M.related_orgs.join('; ')}.`:'');
(R.related||[]).forEach(r=>rb.appendChild(el('tr',null,el('td',null,el('span',{class:'sev '+RC[r.confidence]},r.confidence),el('div',{class:'mute'},'score '+r.score)),
 el('td',{class:'mono'},r.domain),el('td',{class:r.resolves?'good':'mute'},r.resolves?'Yes':'No'),el('td',null,el('ul',{style:'margin:0;padding-left:18px'},...r.evidence.map(e=>el('li',null,e)))))));
if(!(R.related||[]).length)empty(rb,4,'No related domains found (or discovery disabled).');
// hosts
const hb=document.querySelector('#hosts tbody');function renderH(){const q=document.getElementById('hq').value.toLowerCase();hb.textContent='';
 R.hosts.filter(h=>!q||JSON.stringify(h).toLowerCase().includes(q)).forEach(h=>hb.appendChild(el('tr',null,el('td',{class:'mono'},h.name),el('td',{class:'mono'},h.a.join(', ')),el('td',{class:'mono'},h.cname.join(' → ')),el('td',null,tags(h.sources)),el('td',null,tags(h.tags)))));}
document.getElementById('hq').oninput=renderH;renderH();
// method
const m=document.getElementById('method');
m.appendChild(el('p',null,`Discovery: ${M.discovery}. Ports checked: ${M.ports}. Priority = severity + CISA KEV + confirmed exploitability + asset class (OT, edge, remote admin...) − unvalidated; P1 ≤7d, P2 ≤30d, P3 ≤90d, P4 ≤180d.`));
const fl=el('ul',null,...Object.entries(M.flags||{}).map(([kk,vv])=>el('li',{class:'mono'},`${kk}: ${JSON.stringify(vv)}`)));
m.appendChild(el('details',null,el('summary',null,'Scope & safety settings used for this run'),fl));
m.appendChild(el('b',null,'Limitations'));m.appendChild(el('ul',null,...M.limitations.map(x=>el('li',null,x))));
})();
</script></body></html>
"""

# --------------------------------------------------------------------------- #
# Demo data
# --------------------------------------------------------------------------- #

def demo_observations():
    now = utcnow()
    iso = lambda days: (now + dt.timedelta(days=days)).isoformat()

    def cert(cn, issuer, days, sans=None, self_signed=False, bits=2048, sig="sha256"):
        return {"subject_cn": cn, "issuer": issuer, "not_before": iso(-300), "not_after": iso(days), "sans": sans or [cn],
                "sig_alg": sig, "key": "RSA", "key_bits": bits, "self_signed": self_signed, "serial": "01"}

    def host(name, a, cname=None, sources=("ct",), shared=False, provider="", dangling=False, takeover=None):
        return {"name": name, "a": a, "aaaa": [], "cname_chain": cname or [], "status": "ok" if a else "nxdomain",
                "dangling": dangling, "sources": list(sources), "domain": "acme-demo.test", "shared": shared,
                "provider": provider, "takeover": takeover}

    def http(vh, scheme, status=200, server="", title="", hsts=True, loc="", powered="", default=None, dirlist=False):
        return {"vhost": vh, "scheme": scheme, "status": status, "server": server, "powered_by": powered, "title": title,
                "location": loc, "hsts": hsts, "dir_listing": dirlist, "default_page": default, "cookies": [], "takeover_body": None}

    def svc(ip, port, hosts, **kw):
        base = {"ip": ip, "port": port, "service": PORT_DB.get(port, ("unknown",))[0], "hostnames": hosts, "banner": "",
                "tls": [], "legacy_tls": {}, "http": [], "products": [], "probes": [], "web_paths": [], "vpn": [], "apps": [],
                "ot": None, "tarpit": None, "cdn": None, "shared": False}
        base.update(kw)
        return base

    LE, DG = "Let's Encrypt", "DigiCert Inc"
    hosts = {h["name"]: h for h in [
        host("acme-demo.test", ["203.0.113.10"], sources=("seed",)),
        host("www.acme-demo.test", ["203.0.113.10"], sources=("seed", "ct")),
        host("vpn.acme-demo.test", ["203.0.113.20"], sources=("ct", "brute")),
        host("remote.acme-demo.test", ["203.0.113.21"], sources=("brute",)),
        host("mail.acme-demo.test", ["203.0.113.30"]),
        host("owa.acme-demo.test", ["203.0.113.30"], sources=("brute",)),
        host("dev.acme-demo.test", ["203.0.113.40"]),
        host("jenkins.acme-demo.test", ["203.0.113.41"]),
        host("ftp.acme-demo.test", ["203.0.113.50"]),
        host("db-reports.acme-demo.test", ["203.0.113.51"]),
        host("plant-hmi.acme-demo.test", ["203.0.113.60"], sources=("ct",)),
        host("shop.acme-demo.test", ["198.51.100.5"], cname=["acme.myshopify.com"], shared=True, provider="myshopify.com"),
        host("promo.acme-demo.test", [], cname=["acme-promo-2021.azurewebsites.net"], dangling=True,
             takeover={"provider": "azurewebsites.net", "evidence": "CNAME -> acme-promo-2021.azurewebsites.net does not resolve (NXDOMAIN)", "likely": True}),
        host("old-blog.acme-demo.test", [], cname=["blog.legacyhost.example"], dangling=True,
             takeover={"provider": "blog.legacyhost.example", "evidence": "CNAME target does not resolve", "likely": False}),
        host("staging.acme-demo.test", ["203.0.113.42"], sources=("brute",)),
        host("files.acme-demo.test", ["203.0.113.55"], sources=("ct", "cert-san")),
        host("intranet.acme-demo.test", ["10.10.4.20"], sources=("brute",)),
    ]}
    services = [
        svc("203.0.113.10", 80, ["acme-demo.test", "www.acme-demo.test"], service="HTTP",
            http=[http("www.acme-demo.test", "http", 301, "nginx", "", False, "https://www.acme-demo.test/")]),
        svc("203.0.113.10", 443, ["acme-demo.test", "www.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "www.acme-demo.test", "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
                  "cert": cert("www.acme-demo.test", LE, 61, ["acme-demo.test", "www.acme-demo.test"]), "verify_error": None}],
            http=[http("www.acme-demo.test", "https", 200, "nginx/1.18.0", "Acme Manufacturing")],
            products=[{"product": "nginx", "version": "1.18.0", "evidence": "Server: nginx/1.18.0", "source": "HTTP headers (www)"}]),
        svc("203.0.113.20", 443, ["vpn.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "vpn.acme-demo.test", "protocol": "TLSv1.2", "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
                  "cert": cert("vpn.acme-demo.test", DG, 9), "verify_error": None}],
            legacy_tls={"TLSv1.0": False, "TLSv1.1": True},
            http=[http("vpn.acme-demo.test", "https", 200, "xxxxxxxx-xxxxx", "", False)],
            vpn=[{"product": "Fortinet FortiGate SSL-VPN", "url": "https://vpn.acme-demo.test:443/remote/login",
                  "evidence": "/remote/login -> HTTP 200, marker 'fgt_lang'", "version": None}]),
        svc("203.0.113.20", 10443, ["vpn.acme-demo.test"], service="HTTPS (HTTPS-alt)",
            tls=[{"sni": "vpn.acme-demo.test", "protocol": "TLSv1.2", "cipher": "", "cert": cert("FortiGate", "Fortinet", 400, self_signed=True),
                  "verify_error": "self-signed certificate"}],
            http=[http("vpn.acme-demo.test", "https", 200, "", "FortiGate", False)]),
        svc("203.0.113.21", 3389, ["remote.acme-demo.test"], banner=""),
        svc("203.0.113.21", 443, ["remote.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "remote.acme-demo.test", "protocol": "TLSv1.2", "cipher": "", "cert": cert("remote.acme-demo.test", DG, 200), "verify_error": None}],
            http=[http("remote.acme-demo.test", "https", 200, "Microsoft-IIS/8.5", "RD Web Access", False, powered="ASP.NET")],
            products=[{"product": "Microsoft-IIS", "version": "8.5", "evidence": "Server: Microsoft-IIS/8.5", "source": "HTTP headers (remote)"}],
            vpn=[{"product": "Microsoft RD Web / RD Gateway", "url": "https://remote.acme-demo.test:443/RDWeb/", "evidence": "/RDWeb/ -> HTTP 200, marker 'rdweb'", "version": None}]),
        svc("203.0.113.30", 25, ["mail.acme-demo.test", "owa.acme-demo.test"], banner="220 mail.acme-demo.test Microsoft ESMTP MAIL Service ready"),
        svc("203.0.113.30", 443, ["mail.acme-demo.test", "owa.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "owa.acme-demo.test", "protocol": "TLSv1.2", "cipher": "", "cert": cert("mail.acme-demo.test", DG, 22, ["mail.acme-demo.test"]),
                  "verify_error": "Hostname mismatch, certificate is not valid for 'owa.acme-demo.test'."}],
            http=[http("owa.acme-demo.test", "https", 302, "Microsoft-IIS/10.0", "Outlook", True)],
            products=[{"product": "Microsoft Exchange", "version": "15.1.2507.39", "evidence": "X-OWA-Version: 15.1.2507.39", "source": "OWA (owa)"}],
            web_paths=[{"vhost": "owa.acme-demo.test", "path": "/owa/", "label": "Outlook Web Access exposed", "sev": "info",
                        "url": "https://owa.acme-demo.test/owa/", "evidence": "X-OWA-Version: 15.1.2507.39"}]),
        svc("203.0.113.40", 22, ["dev.acme-demo.test"], banner="SSH-2.0-OpenSSH_8.9p1",
            products=[{"product": "OpenSSH", "version": "8.9p1", "evidence": "SSH-2.0-OpenSSH_8.9p1", "source": "22/tcp banner"}]),
        svc("203.0.113.40", 443, ["dev.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "dev.acme-demo.test", "protocol": "TLSv1.2", "cipher": "", "cert": cert("dev.acme-demo.test", LE, -12), "verify_error": "certificate has expired"}],
            http=[http("dev.acme-demo.test", "https", 200, "Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3", "Index of /", False, dirlist=True)],
            products=[{"product": "Apache httpd", "version": "2.4.49", "evidence": "Server: Apache/2.4.49 (Unix)", "source": "HTTP headers (dev)"},
                      {"product": "OpenSSL", "version": "1.1.1k", "evidence": "OpenSSL/1.1.1k", "source": "HTTP headers (dev)"},
                      {"product": "PHP", "version": "7.4.3", "evidence": "PHP/7.4.3", "source": "HTTP headers (dev)"}],
            web_paths=[{"vhost": "dev.acme-demo.test", "path": "/.git/HEAD", "label": "Exposed .git repository", "sev": "high",
                        "url": "https://dev.acme-demo.test:443/.git/HEAD", "evidence": "HTTP 200, body matched 'ref: refs/'"},
                       {"vhost": "dev.acme-demo.test", "path": "/.env", "label": "Exposed .env file", "sev": "critical",
                        "url": "https://dev.acme-demo.test:443/.env", "evidence": "HTTP 200, body matched 'DB_PASSWORD='"}]),
        svc("203.0.113.41", 8080, ["jenkins.acme-demo.test"], service="HTTP (HTTP-alt)",
            http=[http("jenkins.acme-demo.test", "http", 200, "Jetty(10.0.13)", "Dashboard [Jenkins]", False)],
            products=[{"product": "Jenkins", "version": "2.401.1", "evidence": "X-Jenkins: 2.401.1", "source": "HTTP headers (jenkins)"}]),
        svc("203.0.113.42", 443, ["staging.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "staging.acme-demo.test", "protocol": "TLSv1.2", "cipher": "", "cert": cert("localhost", "localhost", 900, self_signed=True, bits=1024, sig="sha1"),
                  "verify_error": "self-signed certificate"}],
            http=[http("staging.acme-demo.test", "https", 200, "Microsoft-IIS/10.0", "IIS Windows Server", False, default="IIS default page")]),
        svc("203.0.113.42", 6379, ["staging.acme-demo.test"],
            probes=[{"check": "Redis unauthenticated access", "result": "vulnerable", "evidence": "PING -> +PONG"}]),
        svc("203.0.113.50", 21, ["ftp.acme-demo.test"], banner="220 (vsFTPd 3.0.3)",
            products=[{"product": "vsFTPd", "version": "3.0.3", "evidence": "vsFTPd 3.0.3", "source": "21/tcp banner"}],
            probes=[{"check": "Anonymous FTP login", "result": "vulnerable", "evidence": "230 Login successful."}]),
        svc("203.0.113.51", 1433, ["db-reports.acme-demo.test"]),
        svc("203.0.113.51", 445, ["db-reports.acme-demo.test"]),
        svc("203.0.113.60", 502, ["plant-hmi.acme-demo.test"],
            ot={"confirmed": True, "evidence": "Modbus device identification reply Schneider Electric BMX P34 2020"}),
        svc("203.0.113.55", 443, ["files.acme-demo.test"], service="HTTPS",
            tls=[{"sni": "files.acme-demo.test", "protocol": "TLSv1.2", "cipher": "", "cert": cert("files.acme-demo.test", DG, 150), "verify_error": None}],
            http=[dict(http("files.acme-demo.test", "https", 200, "Microsoft-IIS/10.0", "MOVEit Transfer Sign On", True),
                       bigip_internal=["10.20.30.15:443"])],
            apps=[{"product": "Progress MOVEit Transfer", "url": "https://files.acme-demo.test:443/human.aspx",
                   "evidence": "root page marker 'moveit'", "severity": "high", "note": "e.g. CVE-2023-34362 (KEV)"}]),
        svc("203.0.113.60", 5900, ["plant-hmi.acme-demo.test"], banner="RFB 003.008"),
        svc("198.51.100.5", 443, ["shop.acme-demo.test"], service="HTTPS", shared=True,
            tls=[{"sni": "shop.acme-demo.test", "protocol": "TLSv1.3", "cipher": "", "cert": cert("shop.acme-demo.test", LE, 70), "verify_error": None}],
            http=[http("shop.acme-demo.test", "https", 200, "cloudflare", "Acme Store", True)]),
    ]
    domains = {"acme-demo.test": {
        "domain": "acme-demo.test", "mx": ["10 mail.acme-demo.test."], "ns": ["ns1.dnsprovider.example", "ns2.dnsprovider.example"],
        "spf": ["v=spf1 ip4:203.0.113.30 include:spf.protection.outlook.com ~all"], "dmarc": ["v=DMARC1; p=none; rua=mailto:dmarc@acme-demo.test"],
        "caa": [], "mta_sts": [], "dnssec": False, "axfr": {"ns1.dnsprovider.example": False, "ns2.dnsprovider.example": False}, "wildcard": [],
        "spf_netblocks": ["203.0.113.30", "203.0.113.0/26"], "spf_includes": ["spf.protection.outlook.com"], "dangling_targets": []}}
    return {"domains": domains, "hosts": hosts, "services": services,
            "errors": ["DEMO DATA: fictional organization on reserved documentation IP ranges; no real scanning was performed."],
            "ct_source": {"acme-demo.test": "demo"},
            "internal_ips": [{"host": "intranet.acme-demo.test", "ip": "10.10.4.20"}],
            "m365": {"acme-demo.test": {"namespace": "Federated", "brand": "Acme", "federated_idp": "sts.acme-demo.test"}},
            "ip_meta": {},
            "related": [
                {"domain": "acme-industrial.test", "score": 7, "confidence": "high", "resolves": True, "brand_match": True,
                 "sources": ["m365-tenant", "shared-cert"], "evidence": ["m365-tenant: same Microsoft 365 tenant as acme-demo.test (acmedemo)",
                 "shared-cert: on the same certificate as acme-demo.test names (CT log)"]},
                {"domain": "acmeparts.test", "score": 4, "confidence": "high", "resolves": True, "brand_match": True,
                 "sources": ["cname-target", "served-cert-san"], "evidence": ["cname-target: shop.acme-demo.test -> store.acmeparts.test",
                 "served-cert-san: SAN on the certificate served by files.acme-demo.test:443"]},
                {"domain": "acme-demo.example", "score": 1, "confidence": "low", "resolves": False, "brand_match": True,
                 "sources": ["tld-variant"], "evidence": ["tld-variant: same brand name on another TLD (registered)"]}],
            "tried": {"203.0.113.20": set(DEFAULT_PORTS), "203.0.113.60": set(DEFAULT_PORTS)},
            "shodan": {"plan": "demo", "not_checked": [], "checked": ["203.0.113.20", "203.0.113.60"], "ips": {
                "203.0.113.20": {"source": "shodan", "org": "Example ISP", "tags": ["vpn"], "noisy": False, "host_vulns": [], "services": [
                    {"port": 500, "transport": "udp", "module": "ike", "product": "", "last_seen": utcnow().strftime("%Y-%m-%d"), "vulns": [], "verified": []}]},
                "203.0.113.60": {"source": "shodan", "org": "Example ISP", "tags": ["ics"], "noisy": False, "host_vulns": [], "services": [
                    {"port": 8081, "transport": "tcp", "module": "http", "product": "", "last_seen": "2026-01-15", "vulns": [], "verified": []},
                    {"port": 47808, "transport": "udp", "module": "bacnet", "product": "Demo BACnet controller", "last_seen": utcnow().strftime("%Y-%m-%d"), "vulns": [], "verified": []}]}}},
            "related_orgs": ["Acme Manufacturing Inc."], "m365_tenant": "acmedemo", "related_scanned": []}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _operator():
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"


def parse_ports(spec):
    if spec in ("default", "top"):
        return DEFAULT_PORTS
    if spec == "web":
        return WEB_PORTS
    out = set()
    try:
        for part in spec.split(","):
            part = part.strip()
            if "-" in part:
                lo, hi = (int(x) for x in part.split("-", 1))
                if lo > hi:
                    raise ValueError(f"reversed range {part}")
                out.update(range(lo, hi + 1))
            elif part:
                out.add(int(part))
    except ValueError as e:
        raise ValueError(f"invalid --ports '{spec}': {e}")
    bad = [p for p in out if not 0 < p < 65536]
    if bad:
        raise ValueError(f"ports out of range: {bad[:5]}")
    if not out:
        raise ValueError("--ports produced an empty list")
    return sorted(out)


LIMITATIONS = [
    "Point-in-time snapshot from one vantage point; firewalls/geo-blocking may hide or alter services.",
    "Only the curated port list was checked (TCP connect). UDP is never scanned; with --shodan, UDP and non-standard ports that Shodan has recorded are reported.",
    "Subdomain discovery relies on Certificate Transparency and a wordlist; hosts without public certificates or guessable names may be missed.",
    "Vulnerability matches are banner/version based and must be validated: Linux distributions often backport fixes without changing version strings.",
    "VPN/edge appliances rarely disclose firmware versions; verify patch level against vendor advisories and CISA KEV.",
    "Hosts on shared CDN/SaaS infrastructure (CNAME, Cloudflare ranges or CDN reverse DNS) were limited to web checks to avoid scanning third-party tenants.",
    "Non-public addresses found in public DNS are reported but never scanned. IPv6 is scanned only with --ipv6.",
    "Single TCP connect attempt per port; transient loss can cause misses. Hosts answering on >80% of ports are treated as tarpits.",
    "Related domains come from CT co-domains, the M365 tenant, certificate organization, redirects/links, CNAMEs and TLD variants. Reverse-WHOIS (paid) is not used, so domains with no shared certificate, tenant or link may still be missed. Ownership of every candidate must be confirmed before scanning.",
    "Shodan data (--shodan) is a third-party observation that may be out of date. Those findings are capped at P2 and must be validated.",
]


def main(argv=None):
    global QUIET
    ap = argparse.ArgumentParser(description="External exposure mapper -> HTML dashboard (authorized use only).",
                                 formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("-d", "--domain", dest="domains", action="append", default=[], help="Root domain in scope (repeatable)")
    ap.add_argument("--domains-file", help="File with one root domain per line")
    ap.add_argument("--cidr", action="append", default=[], help="Owned IP range to scan, e.g. 203.0.113.0/28 (repeatable)")
    ap.add_argument("--org", default=None, help="Organization name for the report")
    ap.add_argument("--authorized", action="store_true", help="Confirm you own or are authorized to test all targets")
    ap.add_argument("--passive", action="store_true", help="DNS/CT only: no port scans or HTTP/TLS probes")
    ap.add_argument("--ports", default="default", help="default | web | comma list / ranges, e.g. 22,80,443,8000-8100")
    ap.add_argument("--wordlist", help="Extra subdomain words (one per line)")
    ap.add_argument("--no-brute", action="store_true", help="Skip DNS brute force")
    ap.add_argument("--no-ct", action="store_true", help="Skip Certificate Transparency lookups")
    ap.add_argument("--no-web-checks", action="store_true", help="Skip sensitive-path and VPN path checks")
    ap.add_argument("--auth-checks", action="store_true", help="Opt in: attempt anonymous FTP login (may trigger IDS alerts)")
    ap.add_argument("--no-m365", action="store_true", help="Skip Microsoft 365 tenant/federation lookups")
    ap.add_argument("--no-related", action="store_true", help="Skip related-domain discovery")
    ap.add_argument("--scan-related", action="store_true",
                    help="Also scan HIGH-confidence related domains found before the scan (default: report only)")
    ap.add_argument("--max-related", type=int, default=10, help="Cap on related domains added by --scan-related")
    ap.add_argument("--org-name", action="append", default=[],
                    help="Legal org name as it appears on certificates, e.g. 'Sloan Valve Company' (repeatable)")
    ap.add_argument("--no-tld-variants", action="store_true", help="Skip brand-name checks on other TLDs")
    ap.add_argument("--no-feeds", action="store_true", help="Do not download CISA KEV / FIRST EPSS feeds")
    ap.add_argument("--shodan", action="store_true",
                    help="Look up in-scope IPs in Shodan (sends those IPs to Shodan). Key: SHODAN_API_KEY env var; without it, InternetDB")
    ap.add_argument("--shodan-max-ips", type=int, default=256, help="Cap on Shodan lookups (the API allows about 1 per second)")
    ap.add_argument("--baseline", help="Previous exposure_report.json to diff against (new / recurring / fixed)")
    ap.add_argument("--engagement-id", default="", help="Change/approval ticket or engagement reference (recorded in report)")
    ap.add_argument("--approved-by", default="", help="Name of the person who authorized the scan (recorded in report)")
    ap.add_argument("--no-legacy-tls", action="store_true", help="Skip TLS 1.0/1.1 support tests")
    ap.add_argument("--only-owned-ips", action="store_true", help="Port-scan only IPs inside --cidr ranges")
    ap.add_argument("--exclude", action="append", default=[], help="Hostname suffix or IP to exclude (repeatable)")
    ap.add_argument("--ipv6", action="store_true", help="Also scan resolved IPv6 addresses")
    ap.add_argument("--resolver", action="append", default=None, help="DNS resolver IP (repeatable)")
    ap.add_argument("--threads", type=int, default=50, help="Concurrent connections (be gentle with IPS/firewalls)")
    ap.add_argument("--timeout", type=float, default=2.0, help="TCP connect timeout (s)")
    ap.add_argument("--dns-timeout", type=float, default=4.0, help="DNS query timeout (s)")
    ap.add_argument("--max-hosts", type=int, default=2000, help="Cap on hostnames processed")
    ap.add_argument("--max-ips", type=int, default=4096, help="Cap on addresses per CIDR")
    ap.add_argument("--max-vhosts", type=int, default=4, help="Hostnames probed per IP:port")
    ap.add_argument("--service-budget", type=float, default=90, help="Max seconds of deep web checks per service")
    ap.add_argument("-o", "--out", default="reports", help="Output directory")
    ap.add_argument("--demo", action="store_true", help="Generate a sample dashboard from fictional data (no network)")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args(argv)
    QUIET = a.quiet

    started = utcnow()
    if a.baseline:  # validate before any scanning so a bad file can't discard results
        try:
            with open(a.baseline, encoding="utf-8") as fh:
                if not isinstance(json.load(fh).get("findings"), list):
                    raise ValueError("no 'findings' list")
        except (OSError, ValueError, AttributeError) as e:
            ap.error(f"--baseline {a.baseline} is not a readable exposure_report.json ({e})")
    if a.demo:
        obs = demo_observations()
        a.domains, a.org = ["acme-demo.test"], a.org or "Acme Manufacturing (DEMO)"
        mode = "demo"
    else:
        if a.domains_file:
            with open(a.domains_file, encoding="utf-8") as f:
                a.domains += [l.split("#", 1)[0].strip() for l in f if l.split("#", 1)[0].strip()]
        a.domains = sorted({d.lower().strip().rstrip(".") for d in a.domains})
        bad = [d for d in a.domains if not re.fullmatch(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}", d)]
        if bad:
            ap.error(f"invalid domain(s): {bad}")
        for c in a.cidr:
            try:
                ipaddress.ip_network(c, strict=False)
            except ValueError:
                ap.error(f"invalid CIDR: {c}")
        if a.threads < 1 or a.timeout <= 0 or a.dns_timeout <= 0 or a.max_vhosts < 1 or a.service_budget <= 0:
            ap.error("--threads/--max-vhosts must be >= 1; timeouts and --service-budget must be > 0")
        if a.shodan_max_ips < 1:
            ap.error("--shodan-max-ips must be >= 1")
        if a.only_owned_ips and not a.cidr:
            ap.error("--only-owned-ips requires at least one --cidr")
        if not a.domains and not a.cidr:
            ap.error("provide at least one --domain or --cidr (or use --demo)")
        if not a.authorized:
            ap.error("refusing to run without --authorized. Only scan assets you own or have written permission to test.")
        if not HAVE_DNSPY:
            log("dnspython not installed: CNAME/TXT/MX/AXFR checks degraded. pip install dnspython", "!")
        if not HAVE_CRYPTO:
            log("cryptography not installed: certificate key-size/signature checks degraded.", "!")
        try:
            a.port_list = parse_ports(a.ports)
        except ValueError as e:
            ap.error(str(e))
        a.org = a.org or (a.domains[0] if a.domains else a.cidr[0])
        mode = "passive" if a.passive else "active (light)"
        log(f"Scope: domains={a.domains} cidrs={a.cidr} mode={mode}")
        obs = Collector(a).run()

    kev_feed, epss = None, {}
    if not a.demo and not a.no_feeds:
        pre = analyze(obs)
        kev_feed, epss = load_threat_feeds([c for f in pre for c in f["cves"]])
    findings = analyze(obs, kev_feed=kev_feed, epss=epss)
    fixed, not_checked = None, []
    if a.baseline:
        fixed, not_checked = apply_baseline(findings, a.baseline, obs)
        log(f"Baseline diff: {sum(f['status'] == 'new' for f in findings)} new, {len(fixed)} fixed, {len(not_checked)} not checked")
    finished = utcnow()
    meta = {
        "org": a.org, "domains": a.domains, "cidrs": a.cidr, "mode": mode, "version": VERSION,
        "started": started.strftime("%Y-%m-%d %H:%M"), "finished": finished.strftime("%Y-%m-%d %H:%M"),
        "duration_s": round((finished - started).total_seconds(), 1),
        "discovery": "seed domains" + ("" if a.no_ct else ", Certificate Transparency") + ("" if a.no_brute else ", DNS wordlist"),
        "ports": "n/a (passive)" if a.passive else (a.ports if not a.demo else "default"),
        "limitations": LIMITATIONS,
        "engagement_id": a.engagement_id, "approved_by": a.approved_by,
        "operator": _operator() if not a.demo else "demo", "baseline": os.path.basename(a.baseline) if a.baseline else "",
        "flags": {k: v for k, v in vars(a).items() if k not in ("domains", "cidr", "port_list", "org")},
        "threat_feeds": "offline built-in flags" if kev_feed is None else "CISA KEV + FIRST EPSS (live)",
        "related_scanned": obs.get("related_scanned", []), "related_orgs": obs.get("related_orgs", []),
        "m365_tenant": obs.get("m365_tenant"),
    }
    if obs.get("shodan"):
        srcs = sorted({r["source"] for r in obs["shodan"]["ips"].values()})
        meta["shodan"] = {"source": " + ".join(srcs) or "no records found", "checked": len(obs["shodan"]["checked"]),
                          "not_checked": len(obs["shodan"]["not_checked"])}
    report = build_report(obs, findings, meta, fixed=fixed, not_checked=not_checked)
    stamp = started.strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(a.out, f"{re.sub(r'[^A-Za-z0-9._-]+', '_', a.domains[0] if a.domains else 'scan')}_{stamp}")
    path = write_outputs(report, outdir)
    s = report["summary"]
    log(f"Done in {meta['duration_s']}s: {len(findings)} findings "
        f"(C{s['severity']['critical']}/H{s['severity']['high']}/M{s['severity']['medium']}), grade {s['grade']}", "+")
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
