# 🔵 entra_hygiene

A read-only Microsoft Entra ID hygiene audit, plus an offboarding verifier that proves a departed user is actually cut off.

> ⚠️ **Authorized use only.** Run it only against tenants you administer or are permitted to assess.

---

## Modes

### `-Mode Audit` (default): monthly tenant check

| Area | What it flags |
|---|---|
| Users / guests | Enabled accounts with no sign-in in `-StaleDays` (default 90); guest invites never redeemed |
| MFA | Enabled members with no MFA method registered (**High** if they hold an admin role) |
| Privileged access | Privileged roles held permanently instead of PIM-eligible; too many / too few Global Admins |
| Conditional Access | No enabled MFA policy covering all users **and** all apps with no location/risk carve-outs, with security defaults counted (**High**); no legacy-auth block; no protection on MFA registration; device code flow not blocked; users or groups excluded from enabled policies; report-only policies |
| Break-glass | `-BreakGlassUpn` accounts exist, are enabled, are excluded from every CA policy (directly or through a group), and haven't been used recently |
| App registrations | Expired, soon-expiring (`-SecretExpiryDays`, default 30) and long-lived (>2 years) secrets and certs |
| OAuth consents | Delegated grants with mail/file/directory scopes, flagging third-party apps from unverified publishers; users allowed to consent to any app |
| App permissions | Apps holding high-privilege **application** permissions on Microsoft Graph or Exchange (Mail.ReadWrite, full_access_as_app, RoleManagement.ReadWrite.Directory…); secrets added directly to third-party enterprise apps |

### `-Mode Leaver -Upn <user>`: offboarding verification

Each check returns PASS or a finding:

- Account disabled. For synced users, it reminds you to disable in AD.
- Sessions revoked **after** the disable time. The disable time comes from the directory audit log, and an on-prem disable that arrives through sync is detected too.
- No successful sign-ins (interactive or token use) since the account was disabled.
- No PIM-eligible roles left.
- No MFA methods left registered.
- No directory roles left, including ones held through a group; owned apps and groups reassigned.
- No delegated OAuth consents left.
- Intune devices retired or wiped.
- No mailbox forwarding, and no forwarding inbox rules (Exchange Online), with external targets marked.
- Licenses and mailbox type shown for your retention process.

## Requirements

- PowerShell 7 recommended (Windows PowerShell 5.1 works; for Leaver mode, Exchange is loaded before Graph to avoid a module clash)
- `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`
- `Install-Module ExchangeOnlineManagement -Scope CurrentUser` (Leaver mailbox checks only)
- **Global Reader** is enough for every check. Sign-in is interactive with your own admin account and MFA; nothing is stored, and the Graph session is limited to the PowerShell process.
- Entra ID **P1** for sign-in activity and MFA registration data, and **P2** for the PIM checks. Anything your licensing can't provide shows up under **Coverage gaps** and is never reported as clean.

## Usage

```powershell
# Monthly audit, with your break-glass accounts
.\Invoke-EntraHygiene.ps1 -BreakGlassUpn bg1@contoso.com,bg2@contoso.com

# Stricter staleness, warn 60 days before secrets expire
.\Invoke-EntraHygiene.ps1 -StaleDays 45 -SecretExpiryDays 60

# Verify an offboarding
.\Invoke-EntraHygiene.ps1 -Mode Leaver -Upn jdoe@contoso.com
```

Exit codes: `0` no High findings, `3` High findings present, `1` error.

## Output

```
EntraHygiene\Audit_20261220_031500Z\
├── findings.csv     # sort/filter in Excel (formula-safe)
├── findings.json    # for scripts / the SecMetrics roll-up later
├── summary.md       # counts, coverage gaps, findings table
└── manifest.json    # operator, tenant, scopes granted, parameters, UTC time
```

## Graph permissions requested (delegated, read-only)

`User.Read.All, Directory.Read.All, AuditLog.Read.All, Policy.Read.All, RoleManagement.Read.Directory, Application.Read.All, UserAuthenticationMethod.Read.All`, plus `DeviceManagementManagedDevices.Read.All` in Leaver mode.

## Review record

See [REVIEWS.md](REVIEWS.md).
