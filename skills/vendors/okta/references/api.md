# Okta Management API reference (blue-team subset)

Sources (checked 2026-12):
- System Log query: https://developer.okta.com/docs/reference/system-log-query/
- Management API reference: https://developer.okta.com/docs/api/openapi/okta-management/management/
- OpenAPI spec used to confirm paths and scopes: https://github.com/okta/okta-management-openapi-spec (`dist/current/management-minimal.yaml`)
- Rate limits: https://developer.okta.com/docs/reference/rate-limits/

## Authentication
- **OAuth 2.0 (recommended):** API Services app with Private Key JWT client authentication, client credentials
  grant against the org authorization server `https://{org}/oauth2/v1/token`, scopes listed below. Send
  `Authorization: Bearer <access_token>`. Signing the JWT needs a crypto library, so the stdlib script accepts
  a token you obtained elsewhere (`OKTA_ACCESS_TOKEN`).
- **SSWS API token (legacy):** `Authorization: SSWS <token>`. Inherits the creating admin's permissions:
  create it from a dedicated Read-only Administrator account (`OKTA_API_TOKEN`).

Base URL: `https://<org>.okta.com` (also `.oktapreview.com`, `.okta-emea.com`, or a custom domain).

## Read endpoints (tier R)

| Use | Method + path | Scope | Notes |
|---|---|---|---|
| System Log | `GET /api/v1/logs` | `okta.logs.read` | params `since`, `until`, `filter`, `q`, `limit`, `sortOrder`, `after` (from `next` link only) |
| List / search users | `GET /api/v1/users` | `okta.users.read` | `search=profile.login eq "x"`, `filter`, `q` |
| Get user | `GET /api/v1/users/{id}` | `okta.users.read` | id or login |
| User groups | `GET /api/v1/users/{id}/groups` | `okta.users.read` | |
| User factors | `GET /api/v1/users/{userId}/factors` | `okta.users.read` | |
| User admin roles | `GET /api/v1/users/{userId}/roles` | `okta.roles.read` | returns role assignment IDs |
| Users with admin roles | `GET /api/v1/iam/assignees/users` | `okta.roles.read` | `limit`, `after` |
| User risk (ITP) | `GET /api/v1/users/{userId}/risk` | `okta.userRisk.read` | requires Identity Threat Protection |
| OAuth refresh tokens per app | `GET /api/v1/users/{userId}/clients/{clientId}/tokens` | `okta.users.read` | |

## Response endpoints (tier C: approval required)

| Action | Method + path | Scope |
|---|---|---|
| Revoke all sessions | `DELETE /api/v1/users/{userId}/sessions?oauthTokens=true` (optional `forgetDevices`) | `okta.users.manage` |
| Suspend user | `POST /api/v1/users/{id}/lifecycle/suspend` | `okta.users.manage` |
| Unsuspend user | `POST /api/v1/users/{id}/lifecycle/unsuspend` | `okta.users.manage` |
| Reset all factors | `POST /api/v1/users/{id}/lifecycle/reset_factors` | `okta.users.manage` |
| Expire password | `POST /api/v1/users/{id}/lifecycle/expire_password` | `okta.users.manage` |
| Revoke tokens for one app | `DELETE /api/v1/users/{userId}/clients/{clientId}/tokens` | `okta.users.manage` |
| Unassign admin role | `DELETE /api/v1/users/{userId}/roles/{roleAssignmentId}` | `okta.roles.manage` |

Tier D (do not automate): `POST /api/v1/users/{id}/lifecycle/deactivate` and `DELETE /api/v1/users/{id}`.

## Pagination
`Link` response header with `rel="next"`; follow the URL verbatim. System Log polling requests (no `until`)
always return `next`: stop when a page is empty.

## Rate limits
Per-endpoint, per-org buckets. Headers `X-Rate-Limit-Limit`, `X-Rate-Limit-Remaining`, `X-Rate-Limit-Reset`
(epoch seconds). HTTP 429 / `E0000047` → wait until `X-Rate-Limit-Reset`. Values depend on the org's plan.

## curl examples
```bash
# System Log: failed sign-ins in the last day (SSWS token)
curl -sG "$OKTA_ORG_URL/api/v1/logs" -H "Authorization: SSWS $OKTA_API_TOKEN" -H "Accept: application/json" \
  --data-urlencode 'since=2026-12-19T00:00:00Z' \
  --data-urlencode 'filter=eventType eq "user.session.start" and outcome.result eq "FAILURE"' \
  --data-urlencode 'limit=200'

# Users with admin roles (OAuth bearer)
curl -s "$OKTA_ORG_URL/api/v1/iam/assignees/users?limit=200" -H "Authorization: Bearer $OKTA_ACCESS_TOKEN"

# Tier C (after approval): revoke sessions and OAuth tokens
curl -s -X DELETE "$OKTA_ORG_URL/api/v1/users/00u1abcd/sessions?oauthTokens=true" -H "Authorization: Bearer $OKTA_RESPONSE_TOKEN"
```
