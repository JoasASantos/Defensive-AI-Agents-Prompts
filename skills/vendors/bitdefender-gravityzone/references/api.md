# Bitdefender GravityZone Public API reference

Sources (checked 2026-12):
- Public API overview: https://www.bitdefender.com/business/support/en/77209-125277-public-api.html
- Incidents API (method/version table): https://www.bitdefender.com/business/support/en/77209-135326-incidents.html
- getIncidentsList: https://www.bitdefender.com/business/support/en/77211-1463999-getincidentslist.html
- createIsolateEndpointTask: https://www.bitdefender.com/business/support/en/77209-135330-createisolateendpointtask.html
- addToBlocklist: https://bitdefender.com/business/support/en/77209-135327-addtoblocklist.html
- Network API: https://www.bitdefender.com/business/support/en/77209-128476-network.html
- getEndpointsList: https://bitdefender.com/business/support/en/77209-128483-getendpointslist.html

## Protocol and auth
- JSON-RPC 2.0, HTTP **POST**, `Content-Type: application/json`, no batch requests or notifications.
- URL: `<CONTROL_CENTER_APIs_ACCESS_URL>/<version>/jsonrpc/<area>`, for example `.../v1.2/jsonrpc/incidents`.
  The access URL is shown in Control Center → My Account → Control Center API (differs per cloud region and for
  on-prem).
- **Personal API key**: HTTP Basic, key as username and empty password: `Authorization: Basic base64("<key>:")`.
- **Service API key** (Accounts → Service API keys): header `X-API-Key: <key>`.
- Keys are limited to the API areas selected at creation. No per-method read/write scoping.

Envelope:
```json
{"id": "<uuid>", "jsonrpc": "2.0", "method": "getIncidentsList", "params": {"page": 1, "perPage": 100}}
```
Errors: HTTP 401 (bad key), 403 (area not enabled on the key), 405 (not POST), 429 (rate limit, `Retry-After`), or
HTTP 200 with a JSON-RPC `error` member.

```bash
curl -s -u "${GZ_API_KEY}:" -H 'Content-Type: application/json' \
  -d '{"id":"1","jsonrpc":"2.0","method":"getIncidentsList","params":{"page":1,"perPage":50,"filters":{"status":["open"]}}}' \
  "${GZ_ACCESS_URL}/v1.2/jsonrpc/incidents"
```

## Read methods (tier R)
| Use case | Area / version | Method | Key params |
|---|---|---|---|
| List incidents | incidents v1.2 | `getIncidentsList` | `page`, `perPage` (10–10000), `filters`: `companyId`, `endpointId`, `status[]` (`open`,`closed`,`in_progress`,`false_positive`,`closed_mdr_reviewed`), `incidentType[]` (`incident`, `extendedIncident`), `mainAction[]`, `priority[]`, `assignedUserId`, `startDate`/`endDate` (on lastUpdated), `processedStartDate`/`processedEndDate`, `changeStartDate`/`changeEndDate`; `options.includeChildCompanies`, `options.sortBy` (filter keys `status`, `priority`, `incidentType`, `mainAction` as arrays; spelling cross-checked with the WYRE-AI server) |
| Get incident | incidents v1.2 | `getIncident`, `getIncidentsByIds` | `id` (24-hex incident ID; as sent by the WYRE-AI server, TODO-verify in the doc) |
| Blocklist | incidents v1.2 | `getBlocklistItems` | `page`, `perPage` |
| Custom detection rules | incidents v1.0 | `getCustomRulesList` | |
| Response action status | incidents v1.0 | `getResponseActionStatus` | |
| Endpoints | network v1.1 | `getEndpointsList` | `parentId`, `isManaged`, `page`, `perPage` (max 1000; v1.0 max 100), `filters.details.name` (≥3 chars), `options.includeScanLogs`, `options.returnProductOutdated` |
| Endpoint details | network v1.0 | `getManagedEndpointDetails` | `endpointId` |
| Groups / inventory | network v1.0 / v1.1 | `getCustomGroupsList`, `getNetworkInventoryItems` | `parentId` |
| Scan tasks | network v1.0 | `getScanTasksList` | |
| Task status | network v1.1 | `getTaskStatus` | |
| Quarantine | quarantine/computers v1.0 | `getQuarantineItemsList` | `endpointId`, `page`, `perPage` |
| Policies | policies v1.0 | `getPoliciesList`, `getPolicyDetails` | `policyId` |
| Reports | reports v1.0 | `getReportsList`, `getDownloadLinks` | `reportId` |
| Investigation | investigation | TODO-verify (area listed in Public API overview; methods not confirmed) | |

Pagination: `page` (from 1), `perPage`; responses carry `page`, `pagesCount`, `perPage`, `total`, `items`
(`hasMoreRecords` on getEndpointsList v1.1).

## Response methods (tier C/D)
| Action | Tier | Area / version | Method | Params |
|---|---|---|---|---|
| Isolate endpoint | C | incidents v1.1 | `createIsolateEndpointTask` | `endpointId` (v1.0/v1.1); newer doc revision lists `endpointIds` array (24-hex IDs, max 1000) |
| Restore from isolation | C | incidents v1.1 | `createRestoreEndpointFromIsolationTask` | `endpointId` |
| Add hash to Blocklist | C | incidents v1.2 | `addToBlocklist` | `hashType` (1=SHA256, 2=MD5), `hashList[]`, `sourceInfo`, optional `companyId` |
| Remove from Blocklist | C | incidents v1.2 | `removeFromBlocklist` | item id (TODO-verify) |
| Incident status / priority / assign / note | R* | incidents v1.0 / v1.1 | `changeIncidentStatus`, `changeIncidentPriority`, `assignIncident`, `updateIncidentNote` | TODO-verify |
| Response action (kill, etc.) | C | incidents v1.0 | `createResponseAction` | TODO-verify action types |
| YARA scan | C | incidents v1.0 | `startYaraScan` | TODO-verify |
| Custom rules | C (delete D) | incidents v1.0 | `createCustomRule`, `updateCustomRule`, `deleteCustomRule` | |
| Scan | C | network v1.0 | `createScanTask` | targets, scan type (quick/full/memory/custom) |
| Quarantine tasks | C/D | quarantine/computers | `createAddFileToQuarantineTask`, `createRestoreQuarantineItemTask`, `createRemoveQuarantineItemTask` (D), `createEmptyQuarantineTask` (D) | TODO-verify |
| Remove endpoint | D | network v1.0 | `deleteEndpoint` | |

```bash
# Tier C example, only after approval, with the response key
curl -s -u "${GZ_RESPONSE_API_KEY}:" -H 'Content-Type: application/json' \
  -d '{"id":"2","jsonrpc":"2.0","method":"createIsolateEndpointTask","params":{"endpointId":"<24-hex-id>"}}' \
  "${GZ_ACCESS_URL}/v1.1/jsonrpc/incidents"
```

## Rate limits
Per API key; HTTP 429 with `Retry-After`. The docs mention more than 10 requests/second triggering limits and give a
100 per 60 s example; limits may vary per method and subscription. Back off and respect `Retry-After`.

## Script
`scripts/bitdefender_gravityzone_api.py` (standard library; not tested against a live tenant). Env: `GZ_ACCESS_URL`,
`GZ_API_KEY`, optional `GZ_KEY_TYPE=service` to send `X-API-Key`. Read subcommands: `incidents`, `incident`,
`endpoints`, `endpoint`, `quarantine`, `blocklist`, `policies`, `rules`, `rpc` (only `get*`/`list*` methods). Gated:
`isolate`, `restore`, `block-hash`.
