# ESET Connect API reference (ESET PROTECT Cloud / ESET Inspect)

Sources (checked 2026-12):
- ESET Connect online help: https://help.eset.com/eset_connect/en-US/
- Authentication: https://help.eset.com/eset_connect/en-US/authenticate_api_user.html
- Automation task actions: https://help.eset.com/eset_connect/en-US/automation.html
- Swagger UI (all services): https://eu.esetconnect.eset.systems/swagger/
- Paths below were read from ESET's published OpenAPI 3.0.1 specs (as mirrored, unmodified, in the community repo
  https://github.com/maciekaz/eset-mcp/tree/main/eset_mcp/openapi). Re-check against Swagger for your region.

## Auth
1. Create an API user (ESET PROTECT Hub / ESET Business Account → Users → **Integrations** enabled). On-prem: the
   built-in Administrator cannot call the API.
2. OAuth 2.0 **password grant** (form-encoded) at the business-account IAM host:
   `POST https://<region>.business-account.iam.eset.systems/oauth/token` with
   `grant_type=password&username=...&password=...`. Response: `access_token`, `refresh_token`, `token_type=Bearer`,
   `expires_in=3600` (JWT valid 60 minutes). `grant_type=refresh_token` is also accepted per the spec.
3. Send `Authorization: Bearer <token>` to every service host.

```bash
TOKEN=$(curl -s -X POST "https://${ESET_REGION}.business-account.iam.eset.systems/oauth/token" \
  --data-urlencode grant_type=password --data-urlencode "username=${ESET_API_USER}" \
  --data-urlencode "password=${ESET_API_PASSWORD}" | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
```

## Base URLs and regions
Regions: `eu`, `de`, `us`, `jpn`, `ca` (ESET help: use the API matching your server location). Each service has its own
host `https://<region>.<service>.eset.systems`. The EU hosts are confirmed in the specs; non-EU prefixes follow the same
pattern (TODO-verify for your region in Swagger).

| Service | EU host |
|---|---|
| OAuth | `https://eu.business-account.iam.eset.systems` |
| Incident management (detections, incidents, EDR rules) | `https://eu.incident-management.eset.systems` |
| Device management | `https://eu.device-management.eset.systems` |
| Automation (device tasks) | `https://eu.automation.eset.systems` |
| Application management (executables) | `https://eu.application-management.eset.systems` |
| Quarantine management | `https://eu.quarantine-management.eset.systems` |
| Vulnerability management | `https://eu.vulnerability-management.eset.systems` |
| Network access protection | `https://eu.network-access-protection.eset.systems` |
| Asset management (groups) | `https://eu.asset-management.eset.systems` |

## Read endpoints (tier R)
| Use case | Method + path (host) | Notes |
|---|---|---|
| List detections | `GET /v2/detections` (incident-management) | `startTime`, `endTime` (RFC 3339), `pageSize`, `pageToken`; v1 also exists |
| Get detection | `GET /v2/detections/{detectionUuid}` | |
| Batch get detections | `POST /v2/detections:batchGet` | read-only despite POST |
| Detection groups | `GET /v2/detection-groups`, `GET /v2/detection-groups/{uuid}`, `POST /v2/detection-groups:search` | `deviceUuid`, `startTime`, `endTime` |
| Incidents | `GET /v2/incidents`, `GET /v2/incidents/{incidentUuid}` | `filter` (AIP-160), `orderBy` |
| Incident comments | `GET /v2/incidents/{incidentUuid}/comments` | |
| EDR rules / exclusions | `GET /v2/edr-rules`, `GET /v2/edr-rules/{ruleUuid}`, `GET /v2/edr-rule-exclusions` | |
| Devices | `GET /v1/devices`, `GET /v1/devices/{deviceUuid}`, `GET /v1/devices:batchGet?devicesUuids=` (device-management) | `displayNames`, `functionalityStatus`, `isMuted` |
| Device groups | `GET /v1/device_groups`, `GET /v1/device_groups/{groupUuid}/devices` | |
| Executables (prevalence) | `GET /v1/executables`, `GET /v1/executables/{executableUuid}` (application-management) | `devicesCount`, hashes, signer, `isBlocked`; list has paging only |
| Quarantine | `GET /v1/quarantined-objects`, `GET /v1/quarantined-objects/count` | `filter.fileName`, `filter.quarantineTime.startTime` ... |
| Vulnerabilities | `GET /v1/device-vulnerabilities`, `GET /v1/vulnerable-devices`, `GET /v1/device-os-vulnerabilities`, `GET /v1/scans/recent` | `deviceUuid`, `deviceGroupUuid` |
| Device tasks / runs | `GET /v1/device_tasks`, `GET /v1/device_tasks/{taskUuid}/runs` (automation) | Verify a response action |
| IP sets | `GET /v1/policies/{policyUuid}/ip-sets` (network-access-protection) | |

## Response endpoints (tier C/D)
| Action | Tier | Method + path | Body |
|---|---|---|---|
| Isolate / end isolation | C | `POST /v1/device_tasks` (automation) | `{"task":{"displayName":"...","action":{"name":"StartNetworkIsolation"},"targets":{"devicesUuids":["<uuid>"]},"triggers":[{"manual":{"expireTime":"<RFC3339>"}}]}}`; `EndNetworkIsolation` to release |
| Kill process | C | same, action `KillProcessByPid` | params: TODO-verify |
| Other task actions | C/D | same | `OnDemandScan`, `ShutdownComputer`, `RunCommand` (D), `LogOffComputerUser`, `InitiateVulnerabilityScan`, `ApplyApplicationPatch`, `SystemUpdate`, `StopManaging` (D), `ThirdPartyAVRemove` |
| Block / unblock executable | C | `POST /v1/executables/{executableUuid}:block` / `:unblock` | |
| Resolve detection | R* | `POST /v2/detections/{uuid}:resolve` | `{"note":"..."}` |
| Close / reopen incident | R* | `POST /v2/incidents/{uuid}:close` / `:reopen` | |
| Comment on incident | R* | `POST /v2/incidents/{uuid}/comments` | |
| Update IP set | C | `POST /v1/policies/{policyUuid}/ip-sets/{ipSetUuid}:update` | |
| EDR rule create/update/enable/disable | C | `POST /v2/edr-rules`, `POST /v2/edr-rules/{uuid}:updateDefinition`, `:enable`, `:disable` | |
| Restore / delete / purge quarantine | C/D | `POST /v1/quarantined-objects:restore`, `:batchDelete`, `:purge` | purge is D |

## Pagination, limits, errors
- `pageSize` default 50, max 1000; follow `nextPageToken` until empty.
- HTTP 202 with `response-id` header means the result was cached because it took too long; retry later.
- Rate limits: not stated in the official pages read; community servers cite ~10 req/s (TODO-verify). Back off on 429.
- Each response carries a `request-id` header; include it in ESET support requests.

## Permissions
No OAuth scopes: access follows the API user's permission sets in ESET PROTECT Hub / ESET Business Account. Use a
read-only API user for the script; a separate response user for tasks and blocking.

## Script
`scripts/eset_protect_api.py` (standard library only; not tested against a live tenant). Subcommands: `detections`,
`detection`, `detection-groups`, `incidents`, `incident`, `devices`, `device`, `executables`, `vulns`, `quarantine`,
`tasks`, `task-runs`, and gated `isolate` / `release`.

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://${ESET_REGION}.incident-management.eset.systems/v2/detections?startTime=2026-12-19T00:00:00Z&pageSize=100"
```
