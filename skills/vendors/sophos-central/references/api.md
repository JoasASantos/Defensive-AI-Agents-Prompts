# Sophos Central API reference for agents (checked 2026-12)

Sources: https://developer.sophos.com/apis, https://developer.sophos.com/getting-started-tenant, the per-API
reference pages `https://developer.sophos.com/reference/<api>-v1/`, and the guides cited per section.
Only paths seen in those pages are listed; request-body details not confirmed are marked `TODO-verify`.

## Auth flow
1. Create an API credential: Central → Global Settings → API Credentials Management (pick a role).
2. Token (OAuth2 client credentials), valid 3600 s:
   ```bash
   curl -s -X POST https://id.sophos.com/api/v2/oauth2/token \
     -H 'Content-Type: application/x-www-form-urlencoded' \
     -d "grant_type=client_credentials&client_id=${SOPHOS_CLIENT_ID}&client_secret=${SOPHOS_CLIENT_SECRET}&scope=token"
   ```
3. Who am I (tenant ID and data region):
   ```bash
   curl -s https://api.central.sophos.com/whoami/v1 -H "Authorization: Bearer ${SOPHOS_TOKEN}"
   # -> {"id": "<tenant-id>", "idType": "tenant", "apiHosts": {"global": "...", "dataRegion": "https://api-eu01.central.sophos.com"}}
   ```
4. Every tenant call: base `apiHosts.dataRegion`, headers `Authorization: Bearer <jwt>` and `X-Tenant-ID: <tenant-id>`.
   Partner / organization credentials (`idType` partner/organization) first list tenants and use each tenant's
   `apiHost` (Partner/Organization APIs; header names `X-Partner-ID` / `X-Organization-ID`: TODO-verify per guide).

Regions (`api-{dataRegion}.central.sophos.com`): eu01, eu02, us01, us03, ca01, au01, jp01, in01, br01, ae01.

## Read endpoints (tier R)
| Use case | Method + path | Notes |
|---|---|---|
| List alerts | `GET /common/v1/alerts` | Filters (`from`, `to`, `severity`, `category`, `product`) TODO-verify; key pagination |
| Search alerts | `POST /common/v1/alerts/search` | Body TODO-verify |
| Get alert | `GET /common/v1/alerts/{alertId}` | |
| Directory users | `GET /common/v1/directory/users[/{userId}]`, `.../{userId}/groups` | |
| Admins, roles | `GET /common/v1/admins`, `GET /common/v1/roles` | Audit who can act |
| List endpoints | `GET /endpoint/v1/endpoints` | Filters such as `hostnameContains`, `isolationStatus`, `view` TODO-verify |
| Get endpoint | `GET /endpoint/v1/endpoints/{endpointId}` | |
| Isolation status | `GET /endpoint/v1/endpoints/{endpointId}/isolation` | |
| Tamper protection | `GET /endpoint/v1/endpoints/{endpointId}/tamper-protection` | Returns password; never print it |
| Blocked / allowed items | `GET /endpoint/v1/settings/blocked-items`, `GET /endpoint/v1/settings/allowed-items` | Audit allow-lists |
| Exclusions | `GET /endpoint/v1/settings/exclusions/scanning`, `.../isolation`, `.../intrusion-prevention` | Attackers add exclusions |
| Exploit detections | `GET /endpoint/v1/settings/exploit-mitigation/detected-exploits` | |
| SIEM events / alerts | `GET /siem/v1/events`, `GET /siem/v1/alerts` | `from_date` (unix, within 24 h), `limit` ≤ 1000, `cursor`; response `items`, `next_cursor`, `has_more` ([guide](https://developer.sophos.com/siem)) |
| Detections | `POST /detections/v1/queries/detections` → `GET .../detections/{runId}` → `GET .../detections/{runId}/results?page=&pageSize=` | Body `{"severity":[..],"from":"ISO","to":"ISO"}` ([guide](https://developer.sophos.com/detections)) |
| Detection counts | `GET /detections/v1/queries/detections/counts` | |
| Detection groups | `POST /detections/v1/queries/detection-groups` (+ run/results) | |
| Cases | `GET /cases/v1/cases`, `GET /cases/v1/cases/{caseId}`, `.../detections`, `.../impacted-entities`, `.../mitre-attack-summary` | |
| Data Lake query | `POST /xdr-query/v1/queries/runs` `{"adHocQuery":{"template":"<SQL>"}}` → `GET .../runs/{runId}` → `GET .../runs/{runId}/results?maxSize=&pageFromKey=` | ≤ 2,000 items/page, `page` 1–250, up to 500,000 rows. Listed as **Legacy API** (Fusion GraphQL Search replaces it) ([guide](https://developer.sophos.com/getting-started-with-xdr-query)) |
| Saved queries | `GET /xdr-query/v1/queries`, `GET /live-discover/v1/queries` | |
| Live Discover | `POST /live-discover/v1/queries/runs` `{"adHocQuery":{"template":"<SQL>","name":".."},"matchEndpoints":{"filters":[{"hostnameContains":".."}]}}` → `GET .../runs/{runId}` → `.../runs/{runId}/results?pageTotal=true&pageSize=1000`, `.../runs/{runId}/endpoints` | 10 runs/min, 500/day per tenant ([guide](https://developer.sophos.com/getting-started-with-live-discover)) |
| Forensic logs | `POST /endpoint/v1/endpoints/{endpointId}/forensic-logs` → `GET .../forensic-logs/{requestId}` | Collection on the device (R, but it acts on the host: tell the analyst) |
| Memory dump | `POST /endpoint/v1/endpoints/{endpointId}/memory-dumps` → `GET .../memory-dumps/{requestId}` | Same |

## Response endpoints (tier C/D: approval required)
| Action | Tier | Method + path | Body |
|---|---|---|---|
| Isolate one or many | C | `POST /endpoint/v1/endpoints/isolation` | `{"enabled": true, "ids": ["<id>"], "comment": ".."}` (TODO-verify field names) |
| Isolate / release one | C | `PATCH /endpoint/v1/endpoints/{endpointId}/isolation` | `{"enabled": false, "comment": ".."}` (TODO-verify) |
| Scan endpoint(s) | C | `POST /endpoint/v1/endpoints/{endpointId}/scans`, `POST /endpoint/v1/endpoints/scans` | `{}` |
| Block SHA-256 | C | `POST /endpoint/v1/settings/blocked-items`; remove: `DELETE /endpoint/v1/settings/blocked-items/{id}` | `{"type":"sha256","properties":{"sha256":".."},"comment":".."}` (TODO-verify) |
| Block IP addresses | C | `POST /endpoint/v1/settings/blocked-addresses/bulk`; remove: `POST .../blocked-addresses/bulk/delete` | TODO-verify |
| Act on alert | R* | `POST /common/v1/alerts/{alertId}/actions` | `{"action":"<one of allowedActions>","message":".."}` (TODO-verify) |
| Create / update case | R* | `POST /cases/v1/cases`, `PATCH /cases/v1/cases/{caseId}` | TODO-verify |
| Delete endpoint | D (deny) | `DELETE /endpoint/v1/endpoints/{endpointId}`, `POST /endpoint/v1/endpoints/delete` | never from agents |
| Tamper protection change | D (deny) | `POST /endpoint/v1/endpoints/{endpointId}/tamper-protection` | never from agents |
| Exclusions / allowed items | D (deny) | `POST /endpoint/v1/settings/exclusions/*`, `POST /endpoint/v1/settings/allowed-items` | never from agents |

Kill process / delete file: **Live Response** in the console; no public REST endpoint confirmed.

## Pagination
- Common / Endpoint / Cases lists: key-based (`pageSize`, `pageFromKey`, response `pages.nextKey`): TODO-verify per route
  (the script follows `pages.nextKey` and stops when absent).
- SIEM: cursor (`next_cursor`, `has_more`).
- Detections results: `page` + `pageSize`.
- XDR / Live Discover results: `pageFromKey` / `pages`.

## Rate limits
- HTTP 429 on excess; back off and retry (the script honours `Retry-After`, else exponential).
- Live Discover: 10 query runs per minute and 500 per day per tenant.
- Global limits: see developer.sophos.com "Rate limits" concept page (numbers TODO-verify).

## Curl examples
```bash
BASE=https://api-eu01.central.sophos.com   # from whoami
H=(-H "Authorization: Bearer ${SOPHOS_TOKEN}" -H "X-Tenant-ID: ${SOPHOS_TENANT_ID}")
curl -s "${H[@]}" "$BASE/common/v1/alerts?pageSize=100"
curl -s "${H[@]}" "$BASE/endpoint/v1/endpoints?hostnameContains=WS-0142"
curl -s "${H[@]}" "$BASE/siem/v1/events?from_date=$(( $(date +%s) - 3600 ))&limit=1000"
curl -s "${H[@]}" -H 'Content-Type: application/json' -X POST "$BASE/xdr-query/v1/queries/runs" \
  -d '{"adHocQuery":{"template":"SELECT meta_hostname, cmd_line FROM xdr_data LIMIT 10"}}'
# Tier C, only after approval, with the response credential:
curl -s "${H[@]}" -H 'Content-Type: application/json' -X POST "$BASE/endpoint/v1/endpoints/isolation" \
  -d '{"enabled":true,"ids":["<endpoint-id>"],"comment":"CASE-123 approved by <name>"}'
```

## Script
`scripts/sophos_central_api.py` covers: `whoami`, `alerts`, `alert`, `endpoints`, `endpoint`, `isolation-status`,
`siem-events`, `siem-alerts`, `detections`, `xdr-query`, `live-discover`, `cases`, `case`; response (dry-run unless
`--execute --confirm <target>`): `isolate`, `release`, `block-sha256`, `ack-alert`. Not tested against a live tenant.
