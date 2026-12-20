# Carbon Black Cloud API reference (for agents)

Checked 2026-12 against the official docs at https://developer.carbonblack.com. Anything not confirmed there is
marked `TODO-verify`. Script: `../scripts/vmware_carbon_black_api.py`.

## Auth

- API key with Access Level type **Custom** (Settings → API Access). `API`, `LIVE_RESPONSE`, `SIEM` types are deprecated.
- Header: `X-Auth-Token: {API Secret Key}/{API ID}` (secret **first**), plus `Content-Type: application/json`.
- Paths contain `{org_key}` (Settings → API Access, top of page).
- Doc: https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/

```bash
export CBC_URL=https://defense.conferdeploy.net CBC_ORG_KEY=ABCD1234
AUTH="X-Auth-Token: ${CBC_API_SECRET}/${CBC_API_ID}"
```

## Base URLs (regional)

| Environment | Hostname |
|---|---|
| Prod 01 | `https://dashboard.confer.net` |
| Prod 02 | `https://defense.conferdeploy.net` |
| Prod 05 | `https://defense-prod05.conferdeploy.net` |
| Prod 06 (EU) | `https://defense-eu.conferdeploy.net` |
| Prod NRT | `https://defense-prodnrt.conferdeploy.net` |
| Prod Syd | `https://defense-prodsyd.conferdeploy.net` |
| EAP01 | `https://defense-eap01.conferdeploy.net` |

## Read endpoints (tier R)

| Use case | Method + path | Permission | Doc |
|---|---|---|---|
| Search alerts | `POST /api/alerts/v7/orgs/{org_key}/alerts/_search` | `org.alerts` READ | alerts-api |
| Get alert | `GET /api/alerts/v7/orgs/{org_key}/alerts/{id}` | `org.alerts` READ | alerts-api |
| Search devices | `POST /appservices/v6/orgs/{org_key}/devices/_search` | `device` READ | devices-api |
| Get device | `GET /appservices/v6/orgs/{org_key}/devices/{device_id}` | `device` READ | devices-api |
| Start process search | `POST /api/investigate/v2/orgs/{org_key}/processes/search_jobs` | `org.search.events` CREATE | platform-search-api-processes |
| Process search results | `GET /api/investigate/v2/orgs/{org_key}/processes/search_jobs/{job_id}/results` | `org.search.events` READ | same |
| Start process summary/tree | `POST /api/investigate/v2/orgs/{org_key}/processes/summary_jobs` | `org.search.events` CREATE | same |
| Summary/tree results | `GET .../processes/summary_jobs/{job_id}/results?format=summary` or `format=tree` | `org.search.events` READ | same |
| Events of one process | `POST /api/investigate/v2/orgs/{org_key}/events/{process_guid}/_search` | `org.search.events` READ | same |
| Reputation overrides (list) | search under `/appservices/v6/orgs/{org_key}/reputations/overrides` (`TODO-verify` exact `_search` path) | `org.reputations` READ | reputation-override-api |
| Live Response: start session | `POST /appservices/v6/orgs/{org_key}/liveresponse/sessions` body `{"device_id": 123}` | `org.liveresponse.session` CREATE | live-response-api |
| Live Response: command | `POST .../liveresponse/sessions/{session_id}/commands` (`process list`, `get file`, `directory list`, `memdump`, `reg enum key`, `reg query value`) | per command | live-response-api |
| Live Response: close | `DELETE .../liveresponse/sessions/{session_id}` | `org.liveresponse.session` DELETE | live-response-api |
| Watchlists / feeds | `TODO-verify` (watchlist manager API) | | |

Alert search body:
```json
{"time_range": {"range": "-1d"},
 "criteria": {"minimum_severity": 5, "device_os": ["WINDOWS"]},
 "start": 1, "rows": 100,
 "sort": [{"field": "backend_timestamp", "order": "DESC"}]}
```
`time_range` defaults to `{"range": "-2w"}` and filters on `backend_timestamp`; it also accepts `start`/`end` ISO 8601.

Process search body:
```json
{"query": "process_name:powershell.exe AND process_cmdline:\"-enc\"",
 "fields": ["*"], "rows": 100, "start": 0,
 "time_range": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-02T00:00:00Z"}}
```

```bash
curl -s -X POST "$CBC_URL/api/alerts/v7/orgs/$CBC_ORG_KEY/alerts/_search" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"time_range":{"range":"-1d"},"criteria":{"minimum_severity":5},"rows":50}'

JOB=$(curl -s -X POST "$CBC_URL/api/investigate/v2/orgs/$CBC_ORG_KEY/processes/search_jobs" -H "$AUTH" \
  -H 'Content-Type: application/json' -d '{"query":"process_name:rundll32.exe","rows":100}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["job_id"])')
curl -s "$CBC_URL/api/investigate/v2/orgs/$CBC_ORG_KEY/processes/search_jobs/$JOB/results?start=0&rows=100" -H "$AUTH"
```

## Response endpoints (tier C/D: approval required)

| Action | Tier | Method + path | Body | Permission |
|---|---|---|---|---|
| Quarantine (isolate) device | C | `POST /appservices/v6/orgs/{org_key}/device_actions` | `{"action_type":"QUARANTINE","device_id":["123"],"options":{"toggle":"ON"}}` | `device.quarantine` EXECUTE |
| Release device | C | same | `"toggle":"OFF"` | `device.quarantine` EXECUTE |
| Background scan | C | same | `{"action_type":"BACKGROUND_SCAN",...,"options":{"toggle":"ON"}}` (not Linux) | `device.bg-scan` EXECUTE |
| Ban hash | C | `POST /appservices/v6/orgs/{org_key}/reputations/overrides` | `{"override_list":"BLACK_LIST","override_type":"SHA256","sha256_hash":"…","filename":"x.exe","description":"…"}` | `org.reputations` CREATE |
| Remove override (rollback) | C | `DELETE /appservices/v6/orgs/{org_key}/reputations/overrides/{id}` | | `org.reputations` DELETE |
| Dismiss/reopen threat | R* | `POST /appservices/v6/orgs/{org_key}/threat/{threat_id}/workflow` | `{"state":"DISMISSED","comment":"…","remediation_state":"…"}` | `org.alerts.dismiss` EXECUTE |
| Kill process | C | Live Response command `kill` | `TODO-verify` body (`{"name":"kill","object":<pid>}` per SDK) | `org.liveresponse.process` EXECUTE |
| Delete file / put file / create process / registry writes | D | Live Response commands | | deny for agents |

`device_actions` returns **204** with no body; verify with `GET .../devices/{id}` (`quarantined` field).

```bash
# Tier C, only after approval:
curl -s -X POST "$CBC_URL/appservices/v6/orgs/$CBC_ORG_KEY/device_actions" -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"action_type":"QUARANTINE","device_id":["12131"],"options":{"toggle":"ON"}}' -w '%{http_code}\n'
```

## Pagination and limits

- Alerts: `start` is **1-based**; `rows: 0` returns only the count; only the first 10,000 results are reachable (`start + rows < 10000`). `/alerts/_export` (async) returns up to 25,000.
- Devices: `rows` up to 10k (`start` is 0-based); `_scroll` with `search_after` until `num_remaining == 0` beyond that.
- Process search: async; poll `results?start=0&rows=0` until `contacted == completed` (0.5 s + backoff, 3 min timeout); results pages of up to 100 rows.
- Process events: repeat the POST until `processed_segments == total_segments`.
- Rate limits: HTTP 429 on excess; numbers on the vendor's Rate Limiting page (`TODO-verify`). The script backs off exponentially and honours `Retry-After`.

## Doc URLs
- Alerts: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/alerts-api/
- Devices: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/devices-api/
- Process search: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/
- Reputation override: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/reputation-override-api/
- Live Response: https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/live-response-api/
