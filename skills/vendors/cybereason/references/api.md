# Cybereason Defense Platform API reference (for agents)

Sources (checked 2026-12):
- Official Cybereason API guide: https://api-doc.cybereason.com/en/latest/ — **returned HTTP 404 at check time**.
  The endpoint index (`endpoints.html`), "Build a Query Request", "Apply Operators in Filters", "Query Elements and
  Features", "Update MalOp Status", "Remediate Items" and "Get Details on a Specific AI Hunt Malop" were read from the
  Internet Archive copy (https://web.archive.org/web/2024/https://api-doc.cybereason.com/en/latest/endpoints.html,
  snapshot 2024-09-13).
- Request bodies cross-checked in the open-source Cortex XSOAR integration
  (https://github.com/demisto/content/blob/master/Packs/Cybereason/Integrations/Cybereason/Cybereason.py).
- `mmng/v2/malops` (MalOp management, newer data platform) is **not** in the 2024 official index; it is confirmed
  only from the XSOAR integration (`TODO-verify` against your server version).

All paths are relative to `https://<your server>/rest` unless noted. Anything else is marked `TODO-verify`.

## Authentication: session cookie

```bash
JAR=$(mktemp)
curl -s -c "$JAR" -X POST "$CYBEREASON_URL/login.html" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "username=$CYBEREASON_USER" --data-urlencode "password=$CYBEREASON_PASSWORD" -o /dev/null
# every later call: -b "$JAR" -H "Content-Type: application/json"
```

- Success sets a `JSESSIONID` cookie. A wrong password or an expired session typically still returns HTTP 200 but
  redirects to the login page: check for the cookie and for redirects (the script does).
- SSO/MFA users cannot use this form. The guide documents a separate "Log in with the API with TFA" flow
  (`TODO-verify` details). Use a dedicated local API user.
- Delete the cookie jar when done (`rm -f "$JAR"`); never print it.

## Base URL

One per tenant: `https://<tenant>.cybereason.net` (port 443, or `:8443` on some servers). On-premises servers use
their own host. No shared regional API host.

## Read endpoints (tiers R/E)

| Use case | Method + path | Notes |
|---|---|---|
| All MalOps (EDR + Endpoint Protection) | `POST /rest/detection/inbox` body `{"startTime": <ms>, "endTime": <ms>}` | Recommended way to list all MalOp types |
| Endpoint Protection MalOp details | `POST /rest/detection/details` body `{"malopGuid": "<guid>"}` | Body as used by the XSOAR integration |
| AI Hunt MalOp details / list | `POST /rest/crimes/unified` with `queryPath: [{"requestedType": "MalopProcess" \| "MalopLogonSession", "guidList": [...], "result": true}]`, `templateContext: "OVERVIEW"` or `"MALOP"` | Send once per element type to get all AI Hunt MalOps |
| MalOp management list / one MalOp | `POST /rest/mmng/v2/malops` body `{"search": {}, "range": {"from": <ms>, "to": <ms>}, "pagination": {"pageSize": 50, "offset": 0}, "federation": {"groups": []}, "sort": [{"field": "LastUpdateTime", "order": "desc"}]}`; one MalOp: `"search": {"malop": {"guid": "<guid>"}}` | XSOAR only (`TODO-verify`) |
| MalOp remediation status | `GET /rest/remediate/status/{malopId}` | |
| Investigation query (hunt) | `POST /rest/visualsearch/query/simple` (query JSON, see `queries.md`) | Main telemetry search |
| Sensors | `POST /rest/sensors/query` body `{"limit": 1000, "offset": 0, "filters": [{"fieldName": "machineName", "operator": "Equals", "values": ["WS-0142"]}]}` | `pylumId`, status, isolation, versions |
| Actions on sensors (current/queued) | `GET /rest/sensors/allActions` | |
| Malware list | `POST /rest/malware/query` body `{"filters": [...], "sortingFieldName": "timestamp", "sortDirection": "DESC", "limit": 100, "offset": 0}` | Endpoint Protection detections |
| Custom reputations | `POST /rest/classification/reputations/list`; CSV `GET /rest/classification/download` | |
| Cybereason intel for one item | `GET /rest/classification/classify/{item key}` | tier E |
| Threat intel batches | `POST /rest/classification_v1/file_batch`, `/domain_batch`, `/ip_batch` | tier E; body `TODO-verify` |
| Custom detection rules | `GET /rest/v2/customRules/decisionFeature/live` | |
| File search on endpoints | `POST /rest/sensors/action/fileSearch`, results `GET /rest/sensors/action/fileSearch/{batchId}` | Runs on sensors; body `TODO-verify` |
| Fetch file (collection) | `POST /rest/fetchfile/start` body `{"elementGuids": ["<file guid>"], "initiatorUserName": "<user>"}`; `GET /rest/fetchfile/downloads/progress`; `GET /rest/fetchfile/getfiles/{batchId}`; `GET /rest/fetchfile/close/{batchId}` | Ask first: copies a file off the endpoint |
| Users (admin view) | `GET /rest/users` | Needs user-admin rights: do not grant to agents |

## Response endpoints (tier C/D: human approval required)

| Action | Capability | Tier | Method + path | Body |
|---|---|---|---|---|
| Isolate machine | `edr.isolate_host` | C | `POST /rest/monitor/global/commands/isolate` | `{"pylumIds": ["<pylumId>"]}`; response maps pylumId → `Succeeded` |
| Release isolation | `edr.release_host` | C | `POST /rest/monitor/global/commands/un-isolate` | same |
| Kill process / quarantine / unquarantine / delete registry key / block file | `edr.kill_process`, `edr.quarantine_file`, `edr.remediate_host` | C (D for registry deletion) | `POST /rest/remediate` | `{"malopId": "<guid>", "initiatorUserName": "<user>", "actionsByMachine": {"<machine GUID>": [{"targetId": "<process or file GUID>", "actionType": "KILL_PROCESS"}]}}`; types `KILL_PROCESS`, `QUARANTINE_FILE`, `UNQUARANTINE_FILE`, `DELETE_REGISTRY_KEY`, `BLOCK_FILE` (XSOAR also uses `KILL_PREVENT_UNSUSPEND`, `UNSUSPEND_PROCESS`) |
| Remediation progress / abort | — | R / C | `GET /rest/remediate/progress/{username}/{malopId}/{remediationId}`; `POST /rest/remediate/abort/{malopId}/{remediationId}` | |
| Endpoint Protection MalOp response actions | `edr.*` | C | `POST /rest/detection/remediate-custom-actions` | `TODO-verify` (XSOAR uses `POST /rest/detection/custom-remediation` to list available actions) |
| Blacklist + prevent hash | `edr.add_ioc_block` | C | `POST /rest/classification/update` | `[{"keys": ["<hash>"], "maliciousType": "blacklist", "remove": false, "prevent": true}]` |
| Remove reputation (rollback) | — | C | `POST /rest/classification/update` | `[{"keys": ["<hash>"], "remove": true, "prevent": false}]` |
| MalOp status (AI Hunt, legacy data platform) | `siem.update_alert` | R* | `POST /rest/crimes/status` | `{"<malopGuid>": "TODO" \| "OPEN" \| "UNREAD" \| "CLOSED" \| "FP"}`; check `status: SUCCESS` |
| MalOp investigation status (management) | `siem.update_alert` | R* | `PUT /rest/mmng/v2/malops/{guid}` | `{"investigationStatus": "Pending" \| "ReOpened" \| "UnderInvestigation" \| "OnHold" \| "Closed"}` (XSOAR, `TODO-verify`) |
| MalOp comment | `case.comment` | R* | `POST /rest/crimes/comment/{malopId}` | raw comment text |
| Exclude behaviour from future MalOps | — | C | `POST /rest/detection/exclude` | Changes detection for the fleet: detection-engineering only |
| Scan (full/quick) | — | C | `POST /rest/sensors/action/schedulerScan` | `{"sensorsIds": [...], "argument": "FULL"}` (`TODO-verify` values) |
| Custom detection rule create/update | `siem.deploy_rule` | C | `POST /rest/v2/customRules/decisionFeature/create` / `update` | Review first |

Never give an agent: `sensors/action/delete`, `purgeSensors`, `archive`, `upgrade`, `restart`, `setPreventionMode`,
`setRansomwareMode`, `set-antimalware-status`, `settings/isolation-rule*`, `users*`, `irtools/*`, `forensics/*`.

## Pagination

- `sensors/query`: `limit` (≤ 1000 per page in practice, `TODO-verify` max) + `offset`; response `totalResults`.
- `mmng/v2/malops`: `pagination.pageSize` + `pagination.offset` (`TODO-verify` whether offset is a page index or an
  item offset; the script treats it as a page index).
- `visualsearch/query/simple` and `crimes/unified`: no cursor; bounded by `totalResultLimit`, `perGroupLimit`,
  `perFeatureLimit`. Narrow the query instead of paging.
- `malware/query`: `limit` + `offset`.

## Rate limits

Not documented in the guide (`TODO-verify`). Heavy queries (`ContainsIgnoreCase`, wide time ranges, large
`totalResultLimit`) are the practical limit: they can time out (`TIMEOUT_ERROR`, `QUERY_LIMIT_CROSSED`). The script
retries HTTP 429/5xx with exponential backoff and honours `Retry-After`.

## curl examples

```bash
# MalOps updated in the last 24 h
NOW=$(($(date +%s)*1000)); FROM=$((NOW-86400000))
curl -s -b "$JAR" -X POST "$CYBEREASON_URL/rest/detection/inbox" -H "Content-Type: application/json" \
  -d "{\"startTime\": $FROM, \"endTime\": $NOW}"

# Sensor for one machine
curl -s -b "$JAR" -X POST "$CYBEREASON_URL/rest/sensors/query" -H "Content-Type: application/json" \
  -d '{"limit": 10, "offset": 0, "filters": [{"fieldName": "machineName", "operator": "Equals", "values": ["WS-0142"]}]}'

# Processes named powershell.exe with suspicions
curl -s -b "$JAR" -X POST "$CYBEREASON_URL/rest/visualsearch/query/simple" -H "Content-Type: application/json" -d '{
  "queryPath": [{"requestedType": "Process", "isResult": true, "filters": [
    {"facetName": "elementDisplayName", "values": ["powershell.exe"], "filterType": "Equals"},
    {"facetName": "hasSuspicions", "values": [true], "filterType": "Equals"}]}],
  "totalResultLimit": 100, "perGroupLimit": 100, "perFeatureLimit": 100, "templateContext": "SPECIFIC",
  "queryTimeout": 120000, "customFields": ["elementDisplayName", "commandLine", "creationTime", "ownerMachine", "parentProcess"]}'

# Tier C — isolate (ONLY after approval, response user)
curl -s -b "$JAR" -X POST "$CYBEREASON_URL/rest/monitor/global/commands/isolate" -H "Content-Type: application/json" \
  -d '{"pylumIds": ["<pylumId>"]}'
```

## Script

`scripts/cybereason_api.py` wraps: `malops-inbox`, `malops`, `malop`, `malop-processes`, `sensors`, `query`,
`machine-processes`, `hash` (read), and three gated tier C actions (`isolate`, `unisolate`, `prevent-hash`) that
only run with `--execute --confirm <target>`. Remediation (`/rest/remediate`) is not scripted: use the console or a
reviewed one-off call after approval. Standard library only; not tested against a live tenant.
