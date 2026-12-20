# 🔵 bec_triage

A workflow for a Microsoft 365 account you think is compromised (BEC, AiTM phishing, token theft, OAuth abuse):

1. **Collect.** `Invoke-BecTriage.ps1` pulls everything relevant about the account into a hashed case folder and flags known BEC indicators.
2. **Analyze.** The `bec-triage` skill ([SKILL.md](SKILL.md)) reads the case folder and returns a verdict, an attack timeline, the scope, and next steps.
3. **Contain** (optional, `-Contain`). The script walks the standard containment order and asks before **every** action, logging each decision.

> ⚠️ **Authorized use only.** Run it only in tenants you administer, as part of an approved investigation.

---

## What it collects

| Source | Data | Why |
|---|---|---|
| Entra sign-ins | Interactive **and non-interactive** (beta endpoint), with IP, **ASN**, country, app, client, **auth protocol**, MFA steps, CA result, risk, device, **session ID** | Token replay from AiTM shows up mostly in non-interactive sign-ins; one session on two networks is the strongest token-theft signal |
| Identity Protection | Risky-user state, risk detections | `anomalousToken`, AiTM and inbox-manipulation detections |
| Directory audit | Events **targeting** and **initiated by** the user | MFA method registration, password resets, consents, role, app and device changes |
| Auth methods / OAuth | Current MFA methods (with creation dates) and delegated app grants | Attacker persistence |
| Exchange Online | Forwarding (with the target resolved), inbox rules including hidden ones (the full raw rule is kept), Full Access / Send As delegates, Inbox/Calendar folder permissions, ActiveSync devices, protocol settings, mailbox audit and audit bypass | Classic BEC hiding, exfiltration and persistence |
| Unified Audit Log | Every operation by the user (`-UalDays`, up to 180 days), with IP, **AADSessionId** and MailAccessType | Rule creation, MailItemsAccessed (Sync = whole folders), deletions, file access, tied back to the stolen session |
| Message trace | Mail sent by the user, in 10-day slices across the window | Outbound phishing or fraud from the account |

The heuristics build a **suspect IP and session set** from the sign-in anomalies, then use it to re-score the audit, mailbox and UAL activity.

**Sign-ins:**
- Successful sign-ins from unexpected countries
- One session seen on several networks or countries
- Legacy-auth, device-code and scripted user-agent successes
- Risky successful sign-ins
- Password spray followed by a success
- MFA fatigue (500121 failures, then a success)

Microsoft's own network (ASN 8075) is never treated as attacker geography.

**Persistence:**
- MFA methods added in the window (High if added from a suspect IP)
- App consents, including apps known to be abused in BEC
- New device registrations and mobile devices

**Mailbox:**
- Inbox rules with strong signals: external forwarding, RSS/Conversation History folders, BEC keywords matched as whole words, meaningless names
- Inbox rules with two or more weak signals
- System rules such as the Junk E-mail rule are ignored
- External forwarding
- Audit bypass
- Mailbox configuration changes
- Mass hard or soft deletes
- Anything done from a suspect IP or session

## Usage

```powershell
# Investigate (read-only)
.\Invoke-BecTriage.ps1 -Upn jdoe@contoso.com -Days 7 -ExpectedCountries US -CaseId IR-2026-021

# Investigate, then contain with per-action confirmation
.\Invoke-BecTriage.ps1 -Upn jdoe@contoso.com -ExpectedCountries US -Contain
```

| Parameter | Default | Purpose |
|---|---|---|
| `-Upn` | *(prompt)* | Suspected account |
| `-Days` | 7 | Sign-in / directory audit window (max 30, the sign-in log retention) |
| `-UalDays` | = `-Days` | Unified Audit Log window (max 180) |
| `-ExpectedCountries` | – | Normal countries; any other country with a success is **High** |
| `-CaseId` | – | Recorded in the manifest and action log |
| `-Contain` | off | Offer containment after collection |
| `-SkipExchange` / `-SkipUal` | off | Skip Exchange entirely / skip the (slow) UAL search |
| `-TenantId`, `-OutputDir` | – | Tenant to sign in to / case folder location |

Exit codes: `0` no High indicators, `3` High indicators, `1` error.

## Containment (`-Contain`)

The order is chosen so the attacker can't get back in partway through, and every action is shown and needs `y`:

1. **Block sign-in** (disable the account). For synced users, it warns you to disable in AD too.
2. **Remove attacker MFA methods.** Every method is listed, and ones created in the window are marked. Otherwise the attacker could use self-service password reset to undo step 3.
3. **Reset the password.** This step is manual, in on-prem AD for synced accounts unless password writeback is on. The script waits for you.
4. **Revoke all sessions and refresh tokens.**
5. **Mark the user confirmed compromised** in Identity Protection (P2).
6. **Remove flagged inbox rules and clear forwarding.** The raw rules are saved first.
7. **Remove new mobile-device partnerships.**
8. **Revoke risky per-user OAuth grants.** Tenant-wide consents are never revoked from here; the script points you to the enterprise app instead.

Re-enable the account yourself once the investigation is closed. The script reminds you if the mailbox isn't on litigation hold before you remove anything.

Write permissions are requested **only** at this point, through a second consent prompt. Every decision, including the ones you decline, goes to `actions.jsonl` with the UTC time, operator and result.

## Output

```
BecTriage\jdoe@contoso.com_20261220_031500Z\
├── summary.md              # start here: indicators, coverage gaps, sign-ins by IP
├── findings.json / .csv    # structured indicators (what the skill reads)
├── signins.csv             # interactive + non-interactive
├── directory_audits.csv
├── auth_methods.json  oauth_grants.csv  risk.json
├── inbox_rules.csv  inbox_rules_raw.json  mailbox_settings.json
├── mailbox_delegates.csv  mobile_devices.csv
├── ual.csv  ual_suspect_activity.csv  ual_raw.jsonl  ual_operation_counts.json
├── message_trace.csv
├── actions.jsonl           # containment log (if -Contain)
├── manifest.json           # case, operator, tenant, window, gaps
└── hashes.csv              # SHA-256 of every file
```

All times are **UTC**. CSV cells that start with a spreadsheet formula character are neutralized, because rule names and subjects are attacker-controlled.

## Requirements

- **PowerShell 7 recommended.** Windows PowerShell 5.1 works, but the Graph and Exchange modules can clash over shared libraries there. The script connects to Exchange first to reduce this.
- `Install-Module Microsoft.Graph.Authentication, ExchangeOnlineManagement -Scope CurrentUser`
- **Collection:** Global Reader + Security Reader + View-Only Audit Logs (for the UAL).
- **Containment:** User Admin, Authentication Admin (Privileged Authentication Admin if the target is an admin), Exchange Admin, Cloud Application Admin (for OAuth grants) and Security Operator (for confirm compromised).
- Entra ID **P1** for sign-in logs and **P2** for risk data. Unavailable sources are listed under **Coverage gaps**; a gap is never a clean result.

## Using the skill

`SKILL.md` is a Claude skill. If you add it to Claude as a skill, point it at a case folder ("analyze this BecTriage folder"). It returns:
- a **verdict** with confidence
- the key evidence rows
- a UTC attack timeline mapped to ATT&CK
- the blast radius, with ready-to-run Sentinel/Defender KQL hunts for other affected users
- the containment steps still open

## Review record

See [REVIEWS.md](REVIEWS.md).
