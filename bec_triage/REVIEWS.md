# Agent review record: bec_triage v1.0.0 → v1.1.0

Order: Incident Responder (M365/identity) + QA Engineer, run in parallel and independently → fixes → v1.1.0.
Both reviews were static; the script has **not been run against a tenant yet** (see "Still open").

## Incident Responder
Verdict on v1.0.0: sound design (read-only first, coverage gaps, per-action confirmation, hashing), but 3 must-fixes.

| # | Finding | Change in v1.1.0 |
|---|---|---|
| 1 | **Containment order let the attacker back in.** Password reset ran before attacker MFA removal (SSPR re-reset), and disable came last | New order: block sign-in → remove MFA (all methods listed, window ones marked) → reset password → revoke sessions → confirm compromised → mailbox persistence → devices → OAuth |
| 2 | MFA-fatigue heuristic fired on normal interrupts (50074/50158) | Only 500121 counts; High only when a success follows |
| 3 | Token-replay heuristic noisy (dual-stack, carriers, Microsoft ASN 8075); SessionId unused | Session-based detection (one SessionId on more than one ASN/country); ASN 8075 excluded from geography; device-code and scripted-UA flags; beta fields (ASN, authenticationProtocol, authenticationDetails…) |
| 4 | OAuth false positives (`offline_access`, Microsoft apps) | Both removed; known-abused BEC apps list added |
| 5 | Evidence lost when rules are removed | Full `Get-InboxRule` JSON saved before scoring; rules-blob warning in the prompt; litigation-hold reminder |
| 6 | Exchange persistence not collected | Mobile devices, CAS protocols, audit bypass, Inbox/Calendar folder permissions, forwarding recipient resolved |
| 7 | UAL missed session fields; noisy thresholds | AADSessionId / UniqueTokenId / AppId / MailAccessType extracted; suspect IP/session correlation (`ual_suspect_activity.csv`); thresholds limited to Hard/SoftDelete and downloads; `-UalDays` up to 180 |
| 8 | Message trace limited to 10 days | 10-day slices across the window; 5000-row cap recorded as a gap |
| 9 | Keyword substring matching (`ach` in "attachment"); Archive/Junk moves flagged alone | Whole-word matching; weak signals need two together |
| 10 | Directory-audit coverage | SP credentials, app-role assignment, device user add, `Update user` StrongAuthentication changes; SSPR from a suspect IP raised to High; more risk types |
| 11 | SKILL.md: "MFA satisfied" misread, untrusted data, out-of-band confirmation, baseline, ATT&CK, KQL | All addressed |
| 15 | Hybrid reset overstated; roles | Password writeback noted; containment roles listed |

## QA Engineer
Gate 1 (v1.0.0): **PASS WITH FIXES**, 5 majors + 11 minors, all addressed:

- **Majors:** the hidden Junk E-mail / OOF system rules were flagged and offered for removal; OAuth revoke could hit a tenant-wide `AllPrincipals` grant; UAL could be truncated silently; Graph/EXO MSAL clash on 5.1 (Exchange now connects first, PS 7 recommended).
- **Minors:** operator/tenant re-checked after the write reconnect; markdown escaping of untrusted text; culture-invariant `$filter` dates; UAL time from `AuditData.CreationTime`; null-safe counts; `Select-Object -ExpandProperty -Unique` replaced; `ConvertTo-Json -InputObject`; message-trace cap recorded; exit code 3 on High; header-only CSVs when empty.

## Still open
- **Run it** in a test tenant (PS 7 and 5.1) against a seeded test account: inbox rule, forwarding, consent, MFA method. Then re-gate with QA.
- Optional: Defender XDR Advanced Hunting pull (EmailEvents/UrlClickEvents) for the initial phish; today the skill hands these over as KQL.
- Optional: org-wide sweep mode (same IPs / same rule pattern across all mailboxes).
