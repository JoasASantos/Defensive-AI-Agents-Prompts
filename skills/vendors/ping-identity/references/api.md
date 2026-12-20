# PingOne / PingFederate API reference (blue-team subset)

Checked 2026-12 against https://developer.pingidentity.com/pingone-api/ (machine index:
https://developer.pingidentity.com/pingone-api/llms.txt). Anything not confirmed is marked `TODO-verify`.

## Auth (PingOne)
- Worker application, OAuth 2.0 **client credentials**:
  `POST https://auth.pingone.<tld>/<envID>/as/token` with HTTP Basic (`client_id:client_secret`) and
  body `grant_type=client_credentials`. Response: `access_token`, `expires_in`.
- Send `Authorization: Bearer <token>` to `https://api.pingone.<tld>/v1/...`. The `/v1` is required.
- Permissions come from the worker app's **admin role assignments** (environment or population scope), not OAuth scopes.

| Region | `<tld>` |
|---|---|
| North America (excl. Canada) | `com` |
| Canada | `ca` |
| European Union | `eu` |
| Australia | `com.au` |
| Singapore | `sg` |
| Asia-Pacific (legacy) | `asia` |

Source: https://developer.pingidentity.com/pingone-api/foundations/conventions/pingone-api-requests.html

## Read endpoints

| Use | Method + path | Permission | Doc |
|---|---|---|---|
| List / search users | `GET /v1/environments/{envID}/users?filter=username eq "x"&limit=` | `dir:read:user` | platform/users/users-1/read-all-users |
| One user | `GET /v1/environments/{envID}/users/{userID}?expand=population` | `dir:read:user` | .../read-one-user |
| Audit activities (sign-ons, admin changes) | `GET /v1/environments/{envID}/activities?filter=...` (or `POST` with filter in body to keep PII out of URLs) | `audit_reporting:read:activity` | platform/audit-activities/get-user-activities |
| User sessions | `GET /v1/environments/{envID}/users/{userID}/sessions` | `authn:read:sessions` | platform/users/user-sessions/read-all-sessions |
| MFA devices | `GET /v1/environments/{envID}/users/{userID}/devices` | Identity Data Admin / Read Only role | mfa/users/mfa-devices/read-all-mfa-user-devices |
| Group memberships | `GET /v1/environments/{envID}/users/{userID}/memberOfGroups?expand=group&limit=100` | `dir:read:groupMembership` | platform/users/group-membership/read-all-group-memberships-for-user |
| Admin role assignments | `GET /v1/environments/{envID}/users/{userID}/roleAssignments` | `permissions:read:userRoleAssignments` | platform/users/user-role-assignments/read-role-assignments |
| Applications | `GET /v1/environments/{envID}/applications` | `TODO-verify` | prefer MCP `list_applications` |
| PingOne Protect risk evaluations | read endpoints `TODO-verify` (create is documented at protect/risk-evaluations) | — | — |

Activities filter rules: a `recordedAt` or `createdAt` range is **mandatory**; `eq` on `correlationid`,
`actors.user.id`, `actors.user.name`, `actors.client.id`, `action.type`, `resources.id`, `resources.type`,
`resources.population.id`, `org.id`, `environment.id`; `gt/lt/ge/le` on dates; `or` only inside one attribute.
Unsupported: `ne`, `co`, `ew`, `in`, `pr`, `sw`, `not`.

## Response endpoints (tier C — approval required, separate worker app)

| Capability | Method + path | Body / content type | Permission |
|---|---|---|---|
| `idp.disable_user` / `idp.enable_user` | `PUT /v1/environments/{envID}/users/{userID}/enabled` | `{"enabled": false}` / `true` | user enabled update (`TODO-verify` ID) |
| `idp.revoke_sessions` | `DELETE /v1/environments/{envID}/users/{userID}/sessions/{sessionID}` (one session, not the caller's current one) | — | session delete (`TODO-verify` ID) |
| `idp.reset_credentials` (force change) | `POST /v1/environments/{envID}/users/{userID}/password` | empty, `Content-Type: application/vnd.pingidentity.password.forceChange` | `dir:forceChange:userPassword` |
| unlock after lockout | `POST .../users/{userID}/password` | `Content-Type: application/vnd.pingidentity.password.unlock` | `dir:unlock:userPassword` |
| `idp.reset_credentials` (remove MFA device) | `DELETE /v1/environments/{envID}/users/{userID}/devices/{deviceID}` | — | Identity Data Admin |
| `idp.remove_role` (admin role) | `DELETE /v1/environments/{envID}/users/{userID}/roleAssignments/{roleAssignmentID}` | — | `permissions:update:userRoleAssignments` |
| `idp.remove_role` (group) | `DELETE /v1/environments/{envID}/users/{userID}/memberOfGroups/{groupID}` | — | `dir:delete:groupMembership` |

Notes: force-change keeps the current password valid until the user changes it and is refused for disabled users.
Revoking all sessions = list sessions, then delete each one (no bulk endpoint confirmed, `TODO-verify`).

## Pagination and rate limits
- Cursor pagination: `limit` query parameter, follow `_links.next.href` until absent; trust the page `size`
  in the response, not the requested limit (users max 200).
  Doc: platform/reference/paging-ordering-collections
- Base rate limits per tenant (platform/rate-limiting/base-rate-limits): Audit API group **10 requests/second**
  (`/environments/*/activities`), Directory data read 100/s. HTTP 429 → back off (`Retry-After`).

## curl examples
```bash
TLD=com
TOKEN=$(curl -s -u "$PINGONE_CLIENT_ID:$PINGONE_CLIENT_SECRET" \
  -d grant_type=client_credentials "https://auth.pingone.$TLD/$PINGONE_ENV_ID/as/token" | jq -r .access_token)
API="https://api.pingone.$TLD/v1/environments/$PINGONE_ENV_ID"

# User by username
curl -s -G -H "Authorization: Bearer $TOKEN" "$API/users" --data-urlencode 'filter=username eq "jdoe"'

# Sign-on / admin activities for a user, last 24 h
curl -s -G -H "Authorization: Bearer $TOKEN" "$API/activities" \
  --data-urlencode 'filter=recordedAt gt "2026-12-19T00:00:00Z" and recordedAt lt "2026-12-20T00:00:00Z" and actors.user.name eq "jdoe"'

# Sessions and MFA devices
curl -s -H "Authorization: Bearer $TOKEN" "$API/users/$USER_ID/sessions"
curl -s -H "Authorization: Bearer $TOKEN" "$API/users/$USER_ID/devices"

# Tier C (after approval, response worker token): disable user
curl -s -X PUT -H "Authorization: Bearer $RESP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled": false}' "$API/users/$USER_ID/enabled"
```

## PingFederate (self-managed)
- Administrative API: interactive docs at `https://<pf_host>:9999/pf-admin-api/api-docs/`, spec at
  `https://<pf_host>:9999/pf-admin-api/v1/swagger.json` (port from `pf.admin.https.port`). Every request needs
  `X-XSRF-Header: PingFederate`; HTTP Basic or OAuth per the admin API access configuration.
  Source: https://docs.pingidentity.com/pingfederate/latest/developers_reference_guide/pf_access_api_interact_documentation.html
- The admin API is for **configuration review** (IdP/SP connections, OAuth clients, adapters). Use the spec to find
  paths; specific paths are `TODO-verify` per version.
- Admin API calls are audited in `admin-api.log`; user sign-on events in `audit.log` (forward both to the SIEM).
- Session revocation / OAuth grant revocation endpoints: `TODO-verify` (not confirmed in this pass).
- No script is provided for PingFederate: endpoints are version-specific and the server is on-premises.
