# Microsoft Graph API reference for Entra ID (blue-team subset)

Sources (checked 2026-12):
- List sign-ins: https://learn.microsoft.com/graph/api/signin-list
- Directory audits: https://learn.microsoft.com/graph/api/directoryaudit-list
- revokeSignInSessions: https://learn.microsoft.com/graph/api/user-revokesigninsessions
- riskyUser confirmCompromised: https://learn.microsoft.com/graph/api/riskyuser-confirmcompromised
- Risky users / risk detections: https://learn.microsoft.com/graph/api/resources/identityprotection-overview
- Role assignments: https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments
- Conditional Access policies: https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies
- Throttling: https://learn.microsoft.com/graph/throttling
- National clouds: https://learn.microsoft.com/graph/deployments

## Authentication
OAuth 2.0 client credentials (app-only):
```
POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
client_id=...&client_secret=...&grant_type=client_credentials&scope=https://graph.microsoft.com/.default
```
Prefer certificate credentials in production (a signed client assertion needs a crypto library; the stdlib
script supports client secrets or a pre-obtained token in `ENTRA_ACCESS_TOKEN`).

| Cloud | Login host | Graph host |
|---|---|---|
| Global | `login.microsoftonline.com` | `graph.microsoft.com` |
| US Gov L4 (GCC High) | `login.microsoftonline.us` | `graph.microsoft.us` |
| US Gov L5 (DoD) | `login.microsoftonline.us` | `dod-graph.microsoft.us` |
| China (21Vianet) | `login.chinacloudapi.cn` | `microsoftgraph.chinacloudapi.cn` |

## Read endpoints (tier R)

| Use | Method + path (v1.0) | Least-privileged permission |
|---|---|---|
| Sign-ins | `GET /auditLogs/signIns` (`$filter`, `$top` ≤ 1000) | `AuditLog.Read.All` (+ `Policy.Read.All` to see applied CA) |
| Directory audits | `GET /auditLogs/directoryAudits` | `AuditLog.Read.All` |
| User | `GET /users/{id or upn}` | `User.Read.All` |
| User groups/roles | `GET /users/{id}/memberOf` | `GroupMember.Read.All` / `Directory.Read.All` |
| Auth methods | `GET /users/{id}/authentication/methods` | `UserAuthenticationMethod.Read.All` |
| Role assignments | `GET /roleManagement/directory/roleAssignments?$expand=principal` | `RoleManagement.Read.Directory` |
| Role definitions | `GET /roleManagement/directory/roleDefinitions` | `RoleManagement.Read.Directory` |
| Risky users | `GET /identityProtection/riskyUsers` | `IdentityRiskyUser.Read.All` (P2) |
| Risk detections | `GET /identityProtection/riskDetections` | `IdentityRiskEvent.Read.All` (P2) |
| CA policies | `GET /identity/conditionalAccess/policies` | `Policy.Read.All` |
| Delegated consents | `GET /oauth2PermissionGrants` | `Directory.Read.All` (`TODO-verify` narrower permission) |
| Service principals | `GET /servicePrincipals` | `Application.Read.All` |

## Response endpoints (tier C: approval required)

| Action | Method + path | Permission |
|---|---|---|
| Revoke sessions | `POST /users/{id}/revokeSignInSessions` | `User.RevokeSessions.All` |
| Disable / enable | `PATCH /users/{id}` `{"accountEnabled": false}` | `User.EnableDisableAccount.All` + `User.Read.All` (`TODO-verify` combo per docs) |
| Confirm compromised | `POST /identityProtection/riskyUsers/confirmCompromised` `{"userIds": [...]}` | `IdentityRiskyUser.ReadWrite.All` (Security Administrator role for delegated) |
| Dismiss risk (rollback) | `POST /identityProtection/riskyUsers/dismiss` `{"userIds": [...]}` | `IdentityRiskyUser.ReadWrite.All` |
| Remove role assignment | `DELETE /roleManagement/directory/roleAssignments/{id}` | `RoleManagement.ReadWrite.Directory` |
| Remove consent grant | `DELETE /oauth2PermissionGrants/{id}` | `DelegatedPermissionGrant.ReadWrite.All` (`TODO-verify`) |

Tier D (never automate): `DELETE /users/{id}`, `DELETE /applications/{id}`, `DELETE /servicePrincipals/{id}`.

## Pagination
Follow `@odata.nextLink` until absent. Sign-ins are returned newest first; always include a
`createdDateTime` range in `$filter` to avoid timeouts.

## Throttling
HTTP 429 (sometimes 503) with `Retry-After` seconds: wait and retry with backoff. Reports (sign-ins/audits)
have stricter per-tenant limits than directory reads.

## curl examples
```bash
TOKEN=$(curl -s -X POST "https://login.microsoftonline.com/$ENTRA_TENANT_ID/oauth2/v2.0/token" \
  --data-urlencode "client_id=$ENTRA_CLIENT_ID" --data-urlencode "client_secret=$ENTRA_CLIENT_SECRET" \
  --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=https://graph.microsoft.com/.default" | jq -r .access_token)

curl -sG "https://graph.microsoft.com/v1.0/auditLogs/signIns" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "\$filter=userPrincipalName eq 'jdoe@contoso.com' and createdDateTime ge 2026-12-19T00:00:00Z" \
  --data-urlencode "\$top=500"

# Tier C (after approval, response app):
curl -s -X POST "https://graph.microsoft.com/v1.0/users/jdoe@contoso.com/revokeSignInSessions" -H "Authorization: Bearer $RESPONSE_TOKEN"
```
