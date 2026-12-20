# Session revocation: per-vendor notes

No vendor is required. Map `idp.revoke_sessions` (and `cloud.quarantine_resource` for role-session deny
policies) in `capabilities.yaml`. Names and defaults below are common values; confirm against current docs,
because token lifetimes are configurable per tenant and change between releases.

## Identity providers

| Product | Revoke action | What it invalidates | Residual / caveats |
|---|---|---|---|
| Microsoft Entra ID | "Revoke sessions" (Graph `POST /users/{id}/revokeSignInSessions`; PowerShell `Revoke-MgUserSignInSession`) | Refresh tokens and session cookies issued before now | Access tokens valid until expiry (default ~60–90 min, randomized). CAE-capable services (Exchange Online, SharePoint Online, Teams, Graph) enforce near real time. Attacker-registered device: disable/delete the device object to stop PRT use |
| Microsoft 365 / Exchange | Covered by Entra revoke; check app passwords and legacy auth (blocked by policy?) | | Remove mobile device partnerships (ActiveSync) seen in mailbox |
| Okta | "Clear user sessions" (`DELETE /users/{id}/sessions`, `oauthTokens=true` to also revoke OAuth tokens) | Okta sessions; with flag, OAuth access/refresh tokens issued by Okta | Downstream app sessions (SAML) are not killed: each app keeps its own session |
| Ping (PingOne / PingFederate) | Revoke sessions / revoke grants (OAuth grant management endpoint) | IdP sessions, persistent grants | App sessions remain |
| Google Workspace / Cloud Identity | "Sign out" / "Reset sign-in cookies"; also revoke OAuth tokens per app (`tokens.delete`) and app passwords | Web sessions and cookies | Mobile/desktop sync clients may keep tokens until revoked per app |
| JumpCloud | "Expire sessions" / reset user sessions | JumpCloud user portal sessions | |
| Duo | No session object to revoke; "Reset" remembered devices | Remembered-device bypass | Primary IdP still needs revoke |
| On-prem AD / Kerberos | No direct revoke: TGTs live until expiry (default 10 h); reset password twice is NOT a TGT revoke for the user | | Use logoff on hosts, disable account temporarily, or purge tickets with EDR live response |
| Salesforce, ServiceNow, GitHub, Slack, Atlassian, etc. | App-level "end all sessions" / "sign out everywhere" | App sessions and app-issued tokens | Needed for non-federated or locally cached sessions; record each as its own scope |

## Cloud console / role sessions

| Cloud | Mechanism | Notes |
|---|---|---|
| AWS IAM role | Console "Revoke active sessions" on the role → inline policy `AWSRevokeOlderSessions`: `{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"<T0>"}}}` | Affects **all** principals on that role with sessions issued before T0; remove after max session duration (≤ 12 h) has passed |
| AWS IAM Identity Center | Revoke user's active sessions in Identity Center (portal sessions), plus the deny policy above on the permission-set role in each member account | Credentials already issued to CLI stay valid until expiry without the deny policy |
| AWS IAM user with console password | Delete login profile / deny policy with `aws:TokenIssueTime` on the user | Access keys → `cloud-key-revocation-action` |
| Azure (ARM/portal) | Entra revoke + CAE; for immediate effect remove RBAC role assignment temporarily | ARM honors CAE for supported clients |
| GCP | Workspace/Cloud Identity sign-out and cookie reset; revoke OAuth tokens; remove `iam.serviceAccountTokenCreator` to stop new impersonation tokens | Short-lived SA tokens live up to 1 h (or up to 12 h if extended lifetime is enabled) |

## Order with other actions
Revoke **in the same window** as password reset and attacker MFA/device removal (`credential-reset-action`).
Reset first then revoke within a minute, or revoke first if the attacker is actively using a token; never leave
more than a few minutes between them.
