# Account disable: per-vendor notes

No vendor is required. Map `idp.disable_user` / `idp.enable_user` in `capabilities.yaml`. Names below are
common console/API names; confirm against your version's documentation before automating.

| Product | Disable action | Re-enable | State to verify | Notes |
|---|---|---|---|---|
| Microsoft Entra ID | "Block sign-in" (`accountEnabled=false` via Graph `PATCH /users/{id}`) | `accountEnabled=true` | `accountEnabled=false`; sign-in error 50057 | For synced users the cloud value is overwritten at next sync unless disabled in AD too; pair with "Revoke sessions" |
| Active Directory (on-prem) | Disable account (`Disable-ADAccount`, userAccountControl ACCOUNTDISABLE 0x2) | `Enable-ADAccount` | `Enabled=False`; event 4725 (disabled) / 4722 (enabled) | Kerberos TGTs stay valid until expiry (default 10 h); reset krbtgt is a different, tier D decision. Replication delay across DCs: disable on the PDC emulator / closest DC to the user and force replication |
| Okta | "Suspend" (`POST /users/{id}/lifecycle/suspend`) or "Deactivate" | "Unsuspend" / "Activate" | `SUSPENDED` (reversible, keeps assignments) vs `DEPROVISIONED` (removes app assignments) | Prefer Suspend for incidents; Deactivate can deprovision downstream apps via SCIM |
| Ping Identity (PingOne / PingFederate+directory) | Disable user (`enabled=false`) | Enable | `enabled=false` | PingFederate itself relies on the backing directory: disable there |
| Google Workspace / Cloud Identity | "Suspend user" (`suspended=true`) | "Reactivate" | `suspended=true` | Suspension signs the user out of web sessions over time; also reset sign-in cookies |
| AWS IAM Identity Center | Disable user (Identity Center directory) or disable at external IdP | Enable | user status disabled | Existing role sessions continue until expiry: use `session-revocation-action` (deny on token issue time) |
| AWS IAM user | No "disable": delete login profile + deactivate access keys | Recreate login profile | No console password; keys inactive | Keys → `cloud-key-revocation-action` |
| JumpCloud | "Suspend" user | "Activate" | `suspended=true` | Also locks device logins on bound systems |
| CyberArk / PAM | Disable/suspend vault user; for privileged accounts, "Disable automatic management" is NOT containment | Enable | user `Suspended`/`Disabled` | Check active PSM sessions and terminate them |
| Duo | Set user status "Disabled" | "Active" | status `disabled` | Duo-only disable blocks MFA approval; the primary IdP account remains enabled |
| OneLogin | Set user status "Suspended" | "Active" | status 3 (suspended) | |

## Hybrid / federation caveats
- Source of authority wins. A synced user disabled only in the cloud is re-enabled at the next sync cycle
  (Entra Connect default 30 min) if AD still says enabled.
- Password hash sync vs pass-through vs federated: with PTA/federation, an AD disable takes effect for new
  cloud sign-ins immediately; with PHS it waits for sync.
- Downstream SaaS apps provisioned by SCIM keep local sessions; revoke there or via `session-revocation-action`.

## Service account identification hints
- AD: `servicePrincipalName` populated, `PasswordNeverExpires`, logons type 5 (service) / 4 (batch) in 4624.
- Entra/Okta: no licence/mailbox, only non-interactive or service-principal sign-ins, naming conventions.
- Before disabling: list logon hosts and SPNs for the last 30 days (`references/queries.md` §3).
