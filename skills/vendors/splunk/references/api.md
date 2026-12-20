# Splunk / Enterprise Security / SOAR API reference (checked 2026-12)

Docs:
- Splunk REST API reference (search, saved searches, alerts, data): https://docs.splunk.com/Documentation/Splunk/latest/RESTREF/RESTprolog
  (help.splunk.com hosts the current copies)
- ES 7 notable event API: https://help.splunk.com/en/splunk-enterprise-security-7/api-reference/7.3/notable-event-endpoints/notable-event-api-reference
- ES 8 API reference (investigations, findings, notes): https://help.splunk.com/en/splunk-enterprise-security-8/api-reference/8.9/splunk-enterprise-security-api-reference
- SOAR REST: https://help.splunk.com/en/splunk-soar/soar-cloud/rest-api-reference

## Authentication

| Surface | Base URL | Auth |
|---|---|---|
| Splunk Enterprise | `https://<host>:8089` (management port) | `Authorization: Bearer <Splunk authentication token>` (Settings → Tokens), or `Authorization: Splunk <sessionKey>` from `POST /services/auth/login` |
| Splunk Cloud | `https://<stack>.splunkcloud.com:8089` | Same; REST access must be enabled and the source IP allow-listed (Admin Config Service `search-api` feature) |
| MCP server | app-provided URL | Encrypted MCP token (MCP only, **not** valid for REST) |
| Splunk SOAR | `https://<soar-host>` | Automation user token in header `ph-auth-token: <token>` (IP allow-list on the automation user); or basic auth |

Always add `output_mode=json`.

## Read endpoints (tier R)

| Use case | Method + path | Notes |
|---|---|---|
| Who am I / capabilities | `GET /services/authentication/current-context` | Check roles before acting |
| Create search job | `POST /services/search/jobs` form `search=search index=... ` `earliest_time` `latest_time` | Returns `sid`. Query must start with `search` or `|` |
| Job status | `GET /services/search/v2/jobs/{sid}` | `isDone`, `dispatchState`, `resultCount`, `messages` |
| Job results (paged) | `GET /services/search/v2/jobs/{sid}/results?count=1000&offset=0` | |
| Streaming export (small/medium) | `POST /services/search/v2/jobs/export` form `search=...` | Streams results; no paging |
| Cancel job | `POST /services/search/v2/jobs/{sid}/control` form `action=cancel` | |
| Indexes | `GET /services/data/indexes?count=0` | |
| Saved / correlation searches | `GET /servicesNS/-/-/saved/searches?count=0&search=action.correlationsearch.enabled=1` | |
| Fired alerts | `GET /services/alerts/fired_alerts` | |
| ES notables / findings | search `` `notable` `` macro (ES 7/8) | **There is no GET for notables**: read them by search |
| ES risk | search `index=risk` or `| from datamodel:Risk.All_Risk` | |
| ES 8 investigations / findings | `public/v2` investigation and finding endpoints | Paths render client-side in the docs: `TODO-verify`; use MCP `es_*` tools instead |
| SOAR containers | `GET /rest/container?page=0&page_size=100&sort=create_time&order=desc&_filter_status="new"` | `page` is 0-based; `page_size=0` = all (avoid) |
| SOAR container / artifacts | `GET /rest/container/{id}`, `GET /rest/artifact?_filter_container={id}` | Artifact `data` field only on single-object GET |
| SOAR action / playbook run status | `GET /rest/action_run/{id}`, `GET /rest/playbook_run/{id}` | |

```bash
# search job
SID=$(curl -s -H "Authorization: Bearer ${SPLUNK_TOKEN}" "${SPLUNK_URL}/services/search/jobs" \
  --data-urlencode 'search=search index=risk earliest=-24h | stats sum(risk_score) by risk_object' \
  -d output_mode=json | python3 -c 'import sys,json;print(json.load(sys.stdin)["sid"])')
curl -s -H "Authorization: Bearer ${SPLUNK_TOKEN}" "${SPLUNK_URL}/services/search/v2/jobs/${SID}/results?output_mode=json&count=100"

# SOAR
curl -s -H "ph-auth-token: ${SOAR_TOKEN}" "${SOAR_URL}/rest/container?page_size=50&sort=create_time&order=desc"
```

## State-changing endpoints

| Action | Tier | Method + path | Notes |
|---|---|---|---|
| Update notable(s): status, urgency, owner, comment | R* | `POST /services/notable_update` form `ruleUIDs=<event_id>` (repeat for many) or `searchID=<sid>`, plus at least one of `status` (id from `reviewstatuses.conf`), `urgency`, `newOwner`, `comment` | Needs `edit_notable_events` + `ess_analyst`. ES 8 still documents it ("findings") |
| ES 8 update investigation / add note | R* | `public/v2` update investigation, create note | `TODO-verify` path |
| Run SOAR playbook on container | **C** (tier of playbook) | `POST /rest/playbook_run` body `{"container_id": 42, "playbook_id": "local/<name>", "scope": "new", "run": true}` → `playbook_run_id` | Queued, not done: poll `GET /rest/playbook_run/{id}` |
| Run SOAR app action | **C** | `POST /rest/action_run` body `{"action": "...", "container_id": n, "targets": [{"app_id": n, "assets": [n], "parameters": [{...}]}]}` | Prefer reviewed playbooks over raw actions |
| Create SOAR artifact | R* | `POST /rest/artifact` with `container_id`, `run_automation` (default may trigger playbooks: set `false` unless intended) | |
| Modify correlation search | C | `POST /servicesNS/nobody/<app>/saved/searches/<name>` | Use CI / content management instead |
| `| delete` command | D | never | Role must not have `delete_by_keyword` |

## Pagination, limits, retries

- Search results: `count` + `offset` on `/results`; MCP: `splunk_get_query_results` pages.
- Concurrency: role `srchJobsQuota`; over quota → job queued or HTTP 503 → retry with backoff.
- Splunk Cloud may return HTTP 429/503 under load; the script retries with `Retry-After` or exponential backoff.
- SOAR: `page`/`page_size`, response has `count`, `num_pages`, `data`.

## Script

`scripts/splunk_api.py`: `search`, `whoami`, `indexes`, `saved-searches`, `fired-alerts`, `notables`, `risk`,
`soar-containers`, `soar-container`, `soar-artifacts`; gated writes `update-notable` (R*) and
`soar-run-playbook` (C), dry-run unless `--execute --confirm <target>`.
