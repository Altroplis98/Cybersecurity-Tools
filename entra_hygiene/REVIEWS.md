# Agent review record: entra_hygiene v1.0.0 → v1.1.0

Reviewed together with bec_triage by the Incident Responder and QA Engineer agents (static review; **not yet run against a tenant**).

## Incident Responder
| # | Finding | Change in v1.1.0 |
|---|---|---|
| 12 | Leaver: on-prem disables arrive via sync as `Update user`, not `Disable account`; only interactive sign-ins checked; PIM-eligible and group-inherited roles missed; audit retention 7 days without P1 | Sync disable detected through AccountEnabled→false; non-interactive sign-ins added; PIM-eligible check; `transitiveMemberOf`; retention noted in the gap text; "sessions revoked" downgraded to Medium |
| 13 | Audit: MFA-for-all passed on any `includeUsers=All` policy; break-glass exclusion through a group flagged; missing checks | Now requires all users **and** all apps with no location/risk conditions, and counts security defaults; break-glass group exclusions honoured; new checks for app-only Graph/EXO permissions, secrets on third-party enterprise apps, user-consent policy, MFA-registration protection, device code flow |

## QA Engineer
- **Major:** break-glass reported a false High without P1 (signInActivity select failed). Now falls back to a basic read.
- **Major:** MSAL clash on Windows PowerShell 5.1. Exchange is loaded before Graph; PowerShell 7 recommended.
- **Minor:** null `scope` crash; header-only `findings.csv` when empty; culture-invariant dates; markdown escaping of untrusted names.

## Still open
- Run in a test tenant (Audit + Leaver on a test leaver), PS 7 and 5.1, then re-gate.
- Optional Exchange tenant checks: outbound-spam auto-forwarding mode, remote-domain auto-forward, SMTP AUTH tenant setting.
