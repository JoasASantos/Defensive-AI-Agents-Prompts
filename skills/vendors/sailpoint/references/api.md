# SailPoint Identity Security Cloud REST API (v3) reference

Sources (checked 2026-12): https://developer.sailpoint.com/docs/api/v3/ and the OpenAPI source
https://github.com/sailpoint-oss/api-specs (`idn/sailpoint-api.v3.yaml`, `idn/v3/paths/*.yaml`).
Script: `../scripts/sailpoint_api.py` (standard library only, read-only by default).

## Authentication
- Base URL: `https://{tenant}.api.identitynow.com/v3` (spec `servers`). FedRAMP / sovereign tenants use their
  own documented hostnames (`TODO-verify` for your tenant).
- OAuth 2.0 **client credentials** (API client or Personal Access Token):

```bash
curl -s -X POST "https://${SAIL_TENANT}.api.identitynow.com/oauth/token" \
  -d grant_type=client_credentials \
  -d client_id="${SAIL_CLIENT_ID}" -d client_secret="${SAIL_CLIENT_SECRET}"
# -> {"access_token": "...", "expires_in": 749, ...}
export SAIL_TOKEN=...   # use as: -H "Authorization: Bearer ${SAIL_TOKEN}"
```
- Token URL from the spec security schemes: `https://{tenant}.api.identitynow.com/oauth/token`.
- `userAuth` scopes only work with user tokens (PAT / authorization code); `applicationAuth` works with client
  credentials. Some endpoints (e.g. `/access-request-status`) list **userAuth** only.

## Read endpoints (tiers R)
| Use case | Method + path | Scope | Notes |
|---|---|---|---|
| Search any index | `POST /v3/search` | `sp:search:read` | Body: `indices`, `query.query`, `sort`, `searchAfter`, `queryResultFilter`. Query params `limit` (max 10,000), `offset`, `count` |
| Count | `POST /v3/search/count` | `sp:search:read` | Returns `X-Total-Count` |
| Aggregate | `POST /v3/search/aggregate` | `sp:search:read` | `aggregationType: DSL` + `aggregationsDsl` |
| One search document | `GET /v3/search/{index}/{id}` | `sp:search:read` | Full document |
| List accounts | `GET /v3/accounts` | `idn:accounts:read` | `filters`: `identityId`, `sourceId`, `uncorrelated`, `nativeIdentity`, `name`... ; `limit` ≤ 250 |
| Get account | `GET /v3/accounts/{id}` | `idn:accounts:read` | `disabled`, `locked`, `uncorrelated` |
| Account entitlements | `GET /v3/accounts/{id}/entitlements` | `idn:accounts:read` | |
| Account activities | `GET /v3/account-activities` | see spec | `requested-for`, `requested-by`, `regarding-identity`, `filters`, `sorters` |
| Access request status | `GET /v3/access-request-status` | `idn:access-request-status:read` (userAuth) | `requested-for`, `requested-by`, `regarding-identity`, `request-state` |
| Certifications | `GET /v3/certifications` | `idn:campaign:read` | `filters`: `id`, `campaign.id`, `phase`, `completed`; rate limit 1000 req / 10 s per client |
| Campaigns | `GET /v3/campaigns` | `idn:campaign:read` (userAuth) | 1000 req / 10 s per client |

Search indices (spec `Index` enum): `accessprofiles`, `accountactivities`, `activationhistories`, `connections`,
`entitlements`, `events`, `identities`, `machineidentities`, `resources`, `roles` (and `*`).

```bash
curl -s -X POST "https://${SAIL_TENANT}.api.identitynow.com/v3/search?limit=250" \
  -H "Authorization: Bearer ${SAIL_TOKEN}" -H "Content-Type: application/json" \
  -d '{"indices":["events"],"query":{"query":"target.name:\"jdoe\" AND created:[now-7d TO now]"},"sort":["created","id"]}'

curl -s "https://${SAIL_TENANT}.api.identitynow.com/v3/accounts?limit=250&filters=identityId%20eq%20%222c91808...%22" \
  -H "Authorization: Bearer ${SAIL_TOKEN}"
```

## Response endpoints (tier C — approval required)
| Action | Method + path | Scope | Notes |
|---|---|---|---|
| Disable account | `POST /v3/accounts/{id}/disable` | `idn:accounts-state:manage` | Async: returns a task ID. Body per spec (`externalVerificationId`, `forceProvisioning` optional) |
| Enable account (rollback) | `POST /v3/accounts/{id}/enable` | `idn:accounts-state:manage` | Async |
| Unlock account | `POST /v3/accounts/{id}/unlock` | `idn:accounts-state:manage` | |
| Revoke access | `POST /v3/access-requests` | `idn:access-request:manage` | `requestType: REVOKE_ACCESS`, exactly one identity in `requestedFor`, `requestedItems[{type,id,comment}]` |
| Cancel access request | `POST /v3/access-requests/cancel` | `idn:access-request:manage` | |
| Set lifecycle state | `POST /v3/identities/{identity-id}/set-lifecycle-state` | `idn:identity-lifecycle-state:manage` (userAuth, ORG_ADMIN) | Leaver-style lockout |

```bash
# tier C example (after approval)
curl -s -X POST "https://${SAIL_TENANT}.api.identitynow.com/v3/accounts/${ACCOUNT_ID}/disable" \
  -H "Authorization: Bearer ${SAIL_RESPONSE_TOKEN}" -H "Content-Type: application/json" -d '{}'

curl -s -X POST "https://${SAIL_TENANT}.api.identitynow.com/v3/access-requests" \
  -H "Authorization: Bearer ${SAIL_RESPONSE_TOKEN}" -H "Content-Type: application/json" \
  -d '{"requestType":"REVOKE_ACCESS","requestedFor":["<identityId>"],"requestedItems":[{"type":"ENTITLEMENT","id":"<entId>","comment":"IR-123 containment"}]}'
```

## Pagination
- List endpoints: `limit` (max 250, default 250) + `offset`; `count=true` adds `X-Total-Count`.
- `/v3/search`: `limit` up to 10,000; beyond that use `searchAfter` = the `sort` values of the last hit, with a
  unique tiebreaker in `sort` (for example `["created","id"]`).

## Rate limits
- Per-endpoint limits are declared in the spec as `x-sailpoint-rate-limit` (for example 1000 requests per 10 s per
  client ID on certifications and campaigns). Global tenant limit: `TODO-verify`.
- HTTP 429 → honour `Retry-After`; the script backs off exponentially.
