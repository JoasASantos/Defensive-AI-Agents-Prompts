# Trend Vision One API v3.0: reference for agents

Checked 2026-12. Sources: Automation Center guides (https://automation.trendmicro.com/xdr/Guides/Authentication/,
https://automation.trendmicro.com/xdr/Guides/API-Request-Limits/), the API reference
(https://automation.trendmicro.com/xdr/api-v3, rendered client-side, could not be fetched as text), and Trend Micro's
**official** MCP server source, which calls these endpoints
(https://github.com/trendmicro/vision-one-mcp-server/tree/main/internal/v1client). Request and response body details
beyond what that source shows are `TODO-verify` against the API reference.

Script: `scripts/trend_vision_one_api.py` (stdlib Python, read-only by default).

## Authentication

- Create an API key in the console (Administration > API Keys) bound to a **custom user role**; the role decides
  what the key can do. Keys have an expiry you set at creation (TODO-verify maximum).
- Every request: `Authorization: Bearer ${TREND_VISION_ONE_API_KEY}`.
- Keep two keys: read role (agents) and response role (gated worker only). See the integration README for roles.

## Base URLs (one per region; a key only works in its region)

| Region | Base URL |
|---|---|
| us | `https://api.xdr.trendmicro.com` |
| jp | `https://api.xdr.trendmicro.co.jp` |
| eu, sg, au, in, mea, uk, ca, za, id | `https://api.<region>.xdr.trendmicro.com` |

## Read endpoints (tier R)

| Use case | Request | Notes |
|---|---|---|
| List Workbench alerts | `GET /v3.0/workbench/alerts?startDateTime=&endDateTime=&dateTimeTarget=&orderBy=` + header `TMV1-Filter` | Filter example: `severity eq 'critical'` (syntax TODO-verify per field) |
| Alert detail | `GET /v3.0/workbench/alerts/{alertId}` | Impact scope, indicators, matched rules/filters |
| Alert notes | `GET /v3.0/workbench/alerts/{alertId}/notes` | |
| Insights (correlated incidents) | `GET /v3.0/workbench/insights`, `/{id}`, `/{id}/impactScopeEntities`, `/{id}/indicators`, `/{id}/matchedHighlights` | |
| Observed Attack Techniques | `GET /v3.0/oat/detections?detectedStartDateTime=&detectedEndDateTime=&ingestedStartDateTime=&top=` + `TMV1-Filter` | May return `nextBatchToken` |
| Search activity data | `GET /v3.0/search/{endpointActivities\|networkActivities\|emailActivities\|identityActivities\|cloudActivities\|containerActivities\|mobileActivities\|detections}?startDateTime=&endDateTime=&top=&mode=&select=` + header **`TMV1-Query`** | `top` ∈ 50/100/500/1000/5000; `mode` ∈ default/countOnly/performance; start defaults to 24 h ago |
| Activity / sensor statistics | `GET /v3.0/search/activityStatistics?period=`, `GET /v3.0/search/sensorStatistics?period=` | Data-source health |
| Endpoint inventory | `GET /v3.0/eiqs/endpoints?top=` + `TMV1-Query` (e.g. `endpointName:WS-0142`) | `top` ∈ 50/100/200 |
| Endpoint Security endpoints | `GET /v3.0/endpointSecurity/endpoints` + `TMV1-Filter`; `GET /v3.0/endpointSecurity/endpoints/{agentGuid}` | Sensor and policy state |
| Suspicious Object list | `GET /v3.0/threatintel/suspiciousObjects` + `TMV1-Filter` | Pre-check before blocking |
| Exceptions list | `GET /v3.0/threatintel/suspiciousObjectExceptions` | Check allow-list conflicts |
| Intel feeds and reports | `GET /v3.0/threatintel/feedIndicators`, `/feeds`, `/intelligenceReports`, `/intelligenceReports/{id}` | |
| Response tasks | `GET /v3.0/response/tasks`, `GET /v3.0/response/tasks/{id}` | Verify actions |

## Response endpoints (tier C/D: human approval required)

All take a JSON **array** of items (bulk); each item carries a `description`. Responses are per item (multi-status,
TODO-verify exact shape) and create tasks to poll with `GET /v3.0/response/tasks/{id}`.

| Action | Capability (tier) | Request | Item fields |
|---|---|---|---|
| Isolate endpoint | `edr.isolate_host` (C) | `POST /v3.0/response/endpoints/isolate` | `agentGuid` or `endpointName`, `description` |
| Restore endpoint | `edr.release_host` (C) | `POST /v3.0/response/endpoints/restore` | same |
| Terminate process | `edr.kill_process` (C) | `POST /v3.0/response/endpoints/terminateProcess` | `agentGuid`/`endpointName`, `fileSha1` or `fileName`, optional `processId` |
| Collect file | `edr.collect_artifacts` (R per contract) | `POST /v3.0/response/endpoints/collectFile` | `agentGuid`/`endpointName`, `filePath` |
| Malware scan | (C) | `POST /v3.0/response/endpoints/startMalwareScan` | TODO-verify |
| Run osquery / YARA / script | (C; script = D) | `POST /v3.0/response/endpoints/runOsquery`, `/runYaraRules`, `/runScript` | TODO-verify |
| Block IOC (Suspicious Object) | `edr.add_ioc_block` (C) | `POST /v3.0/response/suspiciousObjects` (or `POST /v3.0/threatintel/suspiciousObjects`) | one of `url`, `domain`, `ip`, `senderMailAddress`, `fileSha1`, `fileSha256`; `description`; scan action / risk level / days to expiration TODO-verify names |
| Remove IOC | rollback | `POST /v3.0/response/suspiciousObjects/delete` | same keys |
| Disable / enable AD account | `idp.disable_user` / `idp.enable_user` (C) | `POST /v3.0/response/domainAccounts/disable`, `/enable` | `accountName`, `description` |
| Force sign-out | `idp.revoke_sessions` (C) | `POST /v3.0/response/domainAccounts/signOut` | `accountName`, `description` |
| Reset password | `idp.reset_credentials` (C) | `POST /v3.0/response/domainAccounts/resetPassword` | `accountName`, `description` |
| Quarantine / restore / delete email | `email.purge` (delete = D; quarantine = C) | `POST /v3.0/response/emails/quarantine`, `/restore`, `/delete` | `messageId` or `uniqueId`, `mailBox`, `description` |
| Isolate / restore / terminate container | (C) | `POST /v3.0/response/containers/isolate`, `/restore`, `/terminate` | TODO-verify |
| Cancel task | rollback | `POST /v3.0/response/tasks/cancel` | TODO-verify |
| Update alert status / notes | `siem.update_alert` (R*) | `PATCH /v3.0/workbench/alerts/{id}` (`status`, `investigationStatus`, `investigationResult`; may need `If-Match` ETag: TODO-verify); `POST /v3.0/workbench/alerts/{id}/notes` (`content`) | |

## Pagination

List and search responses return `items` and, when more data exists, `nextLink` (absolute URL with a skip token).
Follow `nextLink` until absent, re-sending the same `TMV1-Query`/`TMV1-Filter` header (the script does). OAT can also
return `nextBatchToken`.

## Rate limits and limits

- Limits are counted per 60-second window; numbers are not published and "subject to change". Over the limit:
  `429 Too many API requests`; requests are not processed until the rate drops. No `Retry-After` is documented:
  the script backs off exponentially (2, 4, 8... s, max 60).
- Request body ≤ 1 MB (`413`); request timeout 60 s (`504`): narrow time ranges and use `mode=countOnly` first.

## curl examples

```bash
B=https://api.xdr.trendmicro.com
# Critical Workbench alerts in the last day
curl -s -H "Authorization: Bearer ${TREND_VISION_ONE_API_KEY}" -H "TMV1-Filter: severity eq 'critical'" \
  "$B/v3.0/workbench/alerts?startDateTime=2026-12-19T00:00:00Z"

# Endpoint activity: encoded PowerShell on one host
curl -s -H "Authorization: Bearer ${TREND_VISION_ONE_API_KEY}" \
  -H 'TMV1-Query: endpointHostName:"WS-0142" and processCmd:"-enc"' \
  "$B/v3.0/search/endpointActivities?startDateTime=2026-12-19T00:00:00Z&top=500"

# Hash prevalence (count only)
curl -s -H "Authorization: Bearer ${TREND_VISION_ONE_API_KEY}" -H "TMV1-Query: objectFileHashSha256:${SHA256}" \
  "$B/v3.0/search/endpointActivities?startDateTime=2026-11-20T00:00:00Z&mode=countOnly"

# Tier C (only after approval): isolate
curl -s -X POST -H "Authorization: Bearer ${TREND_VISION_ONE_RESPONSE_API_KEY}" -H "Content-Type: application/json" \
  "$B/v3.0/response/endpoints/isolate" -d '[{"endpointName":"WS-0142","description":"INC-123 approved by <approver>"}]'
```
