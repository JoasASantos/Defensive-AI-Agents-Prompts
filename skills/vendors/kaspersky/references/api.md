# Kaspersky API reference (for agents)

Kaspersky products expose separate APIs; most are **self-hosted** (your URL, your certificate). Sources (checked 2026-12):
- KUMA REST API v1: https://support.kaspersky.com/KUMA/3.2/en-US/217973.htm (overview, token), 222297 (`POST /api/v1/events`),
  222254 / 222255 / 222256 (alerts, close alert, assets), 222308 (permissions).
- KSC Open API (KSC 15.2): https://support.kaspersky.com/help/KSC/15.2/KSCAPI/index.html
- KATA / KEDR Expert 7.1: https://support.kaspersky.com/KATA/7.1/en-US/227251.htm (sensors), 181506 (detects),
  227597 (settings), 227448 (enable isolation), 227577 (disable isolation), 227449 (prevention rule), 227588 (delete rule)
- Threat Intelligence Portal: https://tip.kaspersky.com/Help/api/apis/tip-threat-lookup-api
- OpenTIP: https://github.com/KasperskyLab/threat-intelligence/tree/master/opentip-mcp (`opentip.py`) and https://opentip.kaspersky.com

Anything not confirmed there is marked `TODO-verify`.

## Authentication and base URLs

| Product | Base URL | Auth |
|---|---|---|
| KUMA | `https://<kuma-core>:7223` | `Authorization: Bearer <token>`; token created per user in KUMA (menu path `TODO-verify`), rights follow the user's role and tenants |
| KSC Open API | `https://<ksc>:13299/api/v1.0/<Class>.<Method>` (all `POST`, JSON) | `POST Session.StartSession` with header `Authorization: KSCBasic user="<b64 user>", pass="<b64 pass>", internal="1"` → `PxgRetVal` = session ID, then header `X-KSC-Session: <id>`; end with `Session.EndSession`. Virtual servers: `X-KSC-VServer` (base64 name) |
| KATA / KEDR Expert | `https://<central-node>:443/kata/...` | TLS **client certificate** of an external system registered in KATA, plus its UUID (`external_system_id`) in the path |
| Threat Intelligence Portal | `https://tip.kaspersky.com/api/` | `Authorization: Bearer <token>` (per-user token, quota-bound) |
| OpenTIP | `https://opentip.kaspersky.com/api/v1/` | header `x-api-key: <key>` |

## Read endpoints (tiers R/E)

### KUMA (SIEM)
| Use case | Method + path | Notes |
|---|---|---|
| Search alerts | `GET /api/v1/alerts?from=&to=&status=&name=&TenantID=&page=` | RFC 3339 times; `status` repeatable (`new`, `assigned`, `escalated`, `closed`); 250 per page |
| One alert with events | `GET /api/v1/alerts?id=<id>&withEvents&withAffected` | Includes correlated events and affected assets/accounts |
| Event search (SQL) | `POST /api/v1/events` body `{"period":{"from":"...","to":"..."},"sql":"SELECT ... FROM `events` ... LIMIT 1000","ClusterID":"..."}` | `events` is the only table; `LIMIT` required, max 1000; `ClusterID` needed with several storage clusters |
| Assets | `GET /api/v1/assets?name=&fqdn=&ip=&mac=&page=` | 250 per page |
| Active lists, tenants, services | v1/v2 endpoints exist (`TODO-verify` per KUMA version) | |

### KSC Open API (KES management)
| Use case | Method | Notes |
|---|---|---|
| Find hosts | `HostGroup.FindHosts` `{"wstrFilter": "(KLHST_WKS_DN = \"WS-01*\")", "vecFieldsToReturn": [...], "lMaxLifeTime": 300}` → `strAccessor` | Read with `ChunkAccessor.GetItemsCount` / `GetItemsChunk`, then `ChunkAccessor.Release` |
| Host details | `HostGroup.GetHostInfo` `{"strHostName": "<KSC host id>", "pFields2Return": [...]}` | Host ID = `KLHST_WKS_HOSTNAME` (GUID), display name = `KLHST_WKS_DN` |
| Host runtime info | `HostGroup.GetRunTimeInfo` | Protection / real-time state (`TODO-verify` field list) |
| Host events | `EventProcessingFactory.CreateEventProcessingForHost` → `EventProcessing.GetRecordCount` / `GetRecordRange` → `ReleaseIterator` | Product code / version params `TODO-verify` (e.g. `KES`, `11.0.0.0`) |
| Tasks on a host | `Tasks.GetAllTasksOfHost`; task definition `Tasks.GetTask` | Check a task's type before running it |
| Vulnerabilities | `VapmControlApi` | Methods `TODO-verify` |

### KATA / KEDR Expert
| Use case | Method + path | Notes |
|---|---|---|
| Hosts with Endpoint Agent | `GET /kata/response_api/v1/<external_system_id>/sensors?ip=&host=&sensor_id=` | Returns `sensorId`, `hostIp`, `lastAccessTimestamp`, `version`, `osName`, `capabilities`… `host` is case-sensitive |
| Alerts | `GET /kata/scanner/v1/sensors/<external_system_id>/detects?detect_type=&limit=&token=` | `detect_type`: `am`, `sb`, `yara`, `url_reputation`, `ids`, `NDR_Ids`, `NDR_External`; `limit` 1–10000 (default 1000); pass the returned `token` to get only new alerts; 429 when rate-limited |
| Isolation / prevention state | `GET /kata/response_api/v1/<external_system_id>/settings?sensor_id=<id>&settings_type=network_isolation\|prevention` | 404 = host not found |
| Threat Hunting queries, process trees | console only (no public API confirmed, `TODO-verify`) | |

### Threat intelligence (tier E)
| Use case | Method + path |
|---|---|
| TIP lookup | `GET https://tip.kaspersky.com/api/{hash\|ip\|domain\|url}/{value}?sections=Zone,DetectionsInfo,...` |
| OpenTIP lookup | `GET https://opentip.kaspersky.com/api/v1/search/{hash\|ip\|domain\|url}?request=<value>` |
| OpenTIP file analysis (**ask first**) | `POST /api/v1/scan/file` then `GET` full analysis (as used by `opentip.py`; `TODO-verify` params) |

## Response endpoints (tier C/D: human approval required)

| Action | Capability | Tier | Method + path / method |
|---|---|---|---|
| Enable network isolation (KATA/KEDR) | `edr.isolate_host` | C | `POST /kata/response_api/v1/<ext>/settings?sensor_id=<id>&settings_type=network_isolation` body `{"settings":{"autoTurnoffTimeoutInSec":7200}}` (1–9999 hours) |
| Disable network isolation | `edr.release_host` | C | `DELETE` same path; verify with the `GET settings` call (404/empty = not isolated) |
| Isolation exclusion | — | C | `TODO-verify` (KATA 7.1 doc 227499) |
| Prevent execution by hash | `edr.add_ioc_block` | C | `POST /kata/response_api/v1/<ext>/settings?sensor_id=<id or all>&settings_type=prevention` body `{"settings":{"objects":[{"file":{"sha256":"<hash>"}}]}}` (body shape from doc 227449; `TODO-verify` full schema) |
| Delete prevention rule | — | C | `DELETE` (doc 227588; params `TODO-verify`) |
| Run application on host (task) | `edr.collect_artifacts` / `edr.kill_process` | C | KATA run-task requests (docs 227589–227592, `TODO-verify`) |
| Run a KSC task (isolation, scan, IOC scan) | `edr.isolate_host` etc. | C/D by task type | KSC `Tasks.RunTask` `{"strTask": "<id>"}` |
| Close KUMA alert | `siem.update_alert` | R* | `POST /api/v1/alerts/close` body `{"id":"...","reason":"responded\|incorrect data\|incorrect correlation rule"}` |

## Pagination and rate limits
- KUMA: `page` (250 rows per page for alerts/assets); events bounded by the SQL `LIMIT` (≤ 1000). KUMA docs state no
  request-rate limit.
- KSC: accessors/iterators with `nStart`/`nCount`; always release them (server-side resources).
- KATA detects: continuation `token`; HTTP 429 when exceeded.
- TIP: licence quota (timed-out requests count). OpenTIP: HTTP 403 when the quota is exhausted.
- The script backs off on HTTP 429 (respects `Retry-After`).

## curl examples

```bash
# KUMA: open alerts in the last 24 h
curl -s --cacert "$KUMA_CA_FILE" -H "Authorization: Bearer $KUMA_TOKEN" \
  "$KUMA_URL/api/v1/alerts?from=2026-12-19T00:00:00Z&to=2026-12-20T00:00:00Z&status=new"

# KUMA: SQL event search
curl -s --cacert "$KUMA_CA_FILE" -H "Authorization: Bearer $KUMA_TOKEN" -H 'Content-Type: application/json' \
  -X POST "$KUMA_URL/api/v1/events" \
  -d '{"period":{"from":"2026-12-19T00:00:00Z","to":"2026-12-20T00:00:00Z"},"sql":"SELECT Timestamp, SourceAddress, DestinationAddress, Name FROM `events` WHERE SourceAddress = '\''10.0.0.5'\'' ORDER BY Timestamp DESC LIMIT 100"}'

# KATA: hosts and alerts
curl -s --cacert "$KATA_CA_FILE" --cert "$KATA_CERT" --key "$KATA_KEY" \
  "$KATA_URL/kata/response_api/v1/$KATA_EXTERNAL_ID/sensors?host=WS-0142"
curl -s --cacert "$KATA_CA_FILE" --cert "$KATA_CERT" --key "$KATA_KEY" \
  "$KATA_URL/kata/scanner/v1/sensors/$KATA_EXTERNAL_ID/detects?detect_type=am,sb&limit=500"

# Tier C: KATA network isolation for 2 hours (ONLY after approval)
curl -s --cacert "$KATA_CA_FILE" --cert "$KATA_CERT" --key "$KATA_KEY" -H 'Content-Type: application/json' \
  -X POST "$KATA_URL/kata/response_api/v1/$KATA_EXTERNAL_ID/settings?sensor_id=<sensor_id>&settings_type=network_isolation" \
  -d '{"settings":{"autoTurnoffTimeoutInSec":7200}}'

# OpenTIP hash lookup
curl -s -H "x-api-key: $OPENTIP_API_KEY" "https://opentip.kaspersky.com/api/v1/search/hash?request=<sha256>"
```

## Script

`scripts/kaspersky_api.py` (standard library only; not tested against a live server). Read: `kuma-alerts`,
`kuma-alert`, `kuma-events`, `kuma-assets`, `ksc-hosts`, `ksc-host`, `ksc-host-events`, `ksc-host-tasks`,
`kata-sensors`, `kata-detects`, `kata-settings`, `tip`, `opentip`. Gated (`--execute --confirm <target>`):
`kuma-close-alert` (R*), `ksc-run-task`, `kata-isolate`, `kata-release` (C). Prevention rules are not in the script
(schema not fully confirmed): use the curl above after approval.
