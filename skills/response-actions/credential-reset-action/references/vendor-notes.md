# Credential reset: per-vendor notes

No vendor is required. Map `idp.reset_credentials` in `capabilities.yaml` (it may map to several tools: reset
password, delete authentication method, issue temporary credential). Names below are common console/API
names; confirm against your version's documentation.

| Product | Password reset | Remove MFA methods / devices | Bootstrap credential | Notes |
|---|---|---|---|---|
| Microsoft Entra ID | Reset password (admin), "force change at next sign-in" | Authentication methods blade / Graph `DELETE /users/{id}/authentication/{method}Methods/{id}`; "Require re-register MFA"; delete/disable attacker-registered devices | Temporary Access Pass (one-time, lifetime 1 h–30 d; set ≤ 8 h) | Password writeback needed for synced users; also revoke app passwords (legacy per-user MFA) |
| Active Directory | `Set-ADAccountPassword -Reset` + `ChangePasswordAtLogon` | n/a (MFA usually external) | Temporary password by voice | Replication: reset on PDC emulator; cached credentials on laptops still work offline until next online logon |
| Okta | `POST /users/{id}/lifecycle/reset_password` or expire password | "Reset multifactor" (all) or delete specific factor `DELETE /users/{id}/factors/{fid}` | Temporary password / activation link via verified channel | Also "Clear user sessions" with OAuth token revocation |
| Ping (PingOne / PingID) | Admin password reset / force change | Unpair PingID device / delete MFA device | One-time passcode / bypass with expiry | |
| Google Workspace | Reset password, "ask for a password change at next sign-in" | Turn off 2SV enrollment then require re-enroll; revoke backup codes, security keys, app passwords | Backup verification code (temporary), delivered by voice | Also "Reset sign-in cookies" |
| AWS IAM Identity Center | Reset password (send email / generate one-time) | Delete registered MFA devices for the user | One-time password | Sending reset by email is unsafe if mailbox is compromised: generate one-time password and deliver by voice |
| AWS IAM user | Update login profile with `PasswordResetRequired` | Deactivate/delete MFA device | | Keys separately → `cloud-key-revocation-action` |
| Duo | n/a | Delete phones/tokens/WebAuthn for the user; reset remembered devices | Bypass code (single use, short expiry) | |
| JumpCloud | Reset password / force change | Reset TOTP / remove WebAuthn | | |
| CyberArk / PAM | "Change" (CPM rotation) for privileged accounts; reconcile if out of sync | | Vault release with dual control | For break-glass and service accounts, rotate through PAM, never manually |

## Verified out-of-band hand-over (all vendors)
1. Number/channel from the HR record (`user.lookup`) or in person with photo ID; never from the ticket, the
   caller ID or the email signature.
2. Verify identity with something not visible in the compromised mailbox (employee ID + manager confirmation
   for VIP/admin).
3. Deliver the bootstrap credential by voice; user registers new MFA immediately, while on the call.
4. Record channel, verifier and time in the audit record; never the credential.
