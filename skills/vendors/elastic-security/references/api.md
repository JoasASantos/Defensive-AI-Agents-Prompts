# Elastic Security API reference (checked: 2026-12)

Sources:
- Kibana API: https://www.elastic.co/docs/api/doc/kibana (Detections, Endpoint management, Cases, Exceptions)
- Detections API group: https://www.elastic.co/docs/api/doc/kibana/group/endpoint-security-detections-api
- Endpoint management API group: https://www.elastic.co/docs/api/doc/kibana/group/endpoint-security-endpoint-management-api
- Cases API group: https://www.elastic.co/docs/api/doc/kibana/group/endpoint-cases
- Agent Builder MCP + API keys: https://www.elastic.co/docs/explore-analyze/ai-features/agent-builder/mcp-server-api-keys
- Elasticsearch ES|QL `POST /_query` and EQL `POST /<index>/_eql/search`: Elasticsearch REST API reference

## Auth and base URLs
- **API key** (recommended): `Authorization: ApiKey <base64 id:api_key>` (the "encoded" value returned by
  `POST /_security/api_key`). Basic auth also works on self-managed.
- Two hosts:
  - **Kibana** (`KIBANA_URL`): detection engine, endpoint, cases, exceptions. Elastic Cloud:
    `https://<deployment>.kb.<region>.<csp>.elastic-cloud.com`; Serverless: the project's Kibana URL.
  - **Elasticsearch** (`ES_URL`): `_query` (ES|QL), `_eql/search`, `_search`. Elastic Cloud: `https://<deployment>.es.<region>…`.
- **Spaces:** prefix Kibana paths with `/s/<space_id>` for a non-default space.
- **Headers:** `Content-Type: application/json`; send `kbn-xsrf: true` on Kibana POST/PUT/PATCH/DELETE (Kibana's
  CSRF protection; harmless when not required).
- **OAuth 2.1** exists only for the Serverless MCP endpoint, not for these REST calls.

## Required privileges (keep separate keys)
| Use | Privileges |
|---|---|
| Read/hunt | index `read`, `view_index_metadata` on `logs-*`, `.alerts-security.alerts-*`; Kibana Security `read` (TODO-verify feature name per version) |
| Triage write-back | Kibana Security `all` (alerts) and Cases `all`, scoped to the space |
| Response | Security sub-features: Host Isolation, Process Operations, File Operations, Execute Operations, Blocklist (*Stack Management → Roles → Security*) |
| MCP | `feature_agentBuilder.read` (mandatory) + `feature_actions.read`, cluster `monitor_inference` |

## Read endpoints (confirmed)

| Use case | Method + path | Notes |
|---|---|---|
| Search detection alerts | `POST /api/detection_engine/signals/search` | Body: Query DSL `query`, `aggs`, `size`, `sort`, `_source`, `fields`, `track_total_hits`. No documented `search_after`: page by narrowing the time range |
| List / find rules | `GET /api/detection_engine/rules/_find` | `page`, `per_page`, `filter` (KQL on `alert.attributes.*`), `sort_field`, `sort_order` |
| Get a rule | `GET /api/detection_engine/rules?id=<id>` or `?rule_id=<rule_id>` | |
| Preview a rule | `POST /api/detection_engine/rules/preview` | Dry run, no state change |
| List endpoints | `GET /api/endpoint/metadata` | `page` (≥1), `pageSize` (≤100), `kuery` (KQL, e.g. `united.endpoint.host.os.name : 'Windows'`), `hostStatuses` (healthy, offline, updating, inactive, unenrolled), `sortField`, `sortDirection` |
| Get endpoint | `GET /api/endpoint/metadata/{id}` | `id` = endpoint/agent ID |
| List response actions | `GET /api/endpoint/action` | Audit of who did what; filter params (`agentIds`, `commands`, `page`, `pageSize`) TODO-verify |
| Action details | `GET /api/endpoint/action/{action_id}` | Poll after any action |
| Action status | `GET /api/endpoint/action_status?agent_ids=<id>` | Pending actions per agent |
| Find cases | `GET /api/cases/_find` | `status`, `severity`, `tags`, `page`, `perPage`, `sortField`, `search` |
| Get case | `GET /api/cases/{caseId}` | |
| Endpoint artifacts (blocklist etc.) | `GET /api/endpoint_list/items/_find` / `GET /api/exception_lists/items/_find?list_id=endpoint_blocklists&namespace_type=agnostic` | Path varies by version (TODO-verify for yours) |
| ES\|QL | `POST {ES_URL}/_query` body `{"query": "FROM … | LIMIT 100"}` | Response `columns` + `values` |
| EQL | `POST {ES_URL}/<index>/_eql/search` body `{"query": "…", "size": 100, "filter": {…}}` | |

## Triage write-back (R*)

| Use case | Method + path | Body |
|---|---|---|
| Set alert status | `POST /api/detection_engine/signals/status` | `{"signal_ids": ["…"], "status": "open|acknowledged|closed"}` (or `query` instead of IDs) |
| Tag alerts | `POST /api/detection_engine/signals/tags` | `{"ids": ["…"], "tags": {"tags_to_add": ["…"], "tags_to_remove": []}}` (TODO-verify body shape) |
| Assign alerts | `POST /api/detection_engine/signals/assignees` | TODO-verify body shape |
| Create case | `POST /api/cases` | `title`, `description`, `tags`, `owner: "securitySolution"`, `connector`, `settings` |
| Update case | `PATCH /api/cases` | `{"cases": [{"id": "…", "version": "…", "status": "in-progress"}]}` |
| Comment / attach alert | `POST /api/cases/{caseId}/comments` | `{"type": "user", "comment": "…", "owner": "securitySolution"}` or `type: "alert"` with `alertId`, `index`, `rule` |

## Response endpoints (tier C/D)

| Action | Tier | Method + path | Body essentials |
|---|---|---|---|
| Isolate host | C | `POST /api/endpoint/action/isolate` | `endpoint_ids` (1–250), `comment`, `case_ids`, `alert_ids`, `agent_type` (`endpoint` default; `sentinel_one`, `crowdstrike`, `microsoft_defender_endpoint`) |
| Release host | C | `POST /api/endpoint/action/unisolate` | same |
| Kill process | C | `POST /api/endpoint/action/kill_process` | `endpoint_ids`, `parameters: {pid}` or `{entity_id}` |
| Suspend process | C | `POST /api/endpoint/action/suspend_process` | same |
| Running processes | R (needs response privileges) | `POST /api/endpoint/action/running_procs` | `endpoint_ids` |
| Get file | R (collection) | `POST /api/endpoint/action/get_file` | `endpoint_ids`, `parameters: {path}` |
| Scan path | C | `POST /api/endpoint/action/scan` | `parameters: {path}` |
| Upload file to host | D | `POST /api/endpoint/action/upload` | multipart |
| Execute command | D | `POST /api/endpoint/action/execute` | `parameters: {command, timeout}` |
| Add blocklist entry | C | `POST /api/endpoint_list/items` or `POST /api/exception_lists/items` with `list_id: endpoint_blocklists`, `namespace_type: agnostic` | `entries` on `file.hash.sha256`; `tags: ["policy:all"]` or `policy:<id>` (TODO-verify per version) |
| Create/patch detection rule | C | `POST` / `PATCH /api/detection_engine/rules` | |
| Delete detection rule | D | `DELETE /api/detection_engine/rules?id=<id>` | |

`parameters` fields for kill/get_file/execute come from the endpoint management API docs; confirm with your version's reference.

## Pagination and limits
- Kibana list APIs: `page`/`perPage` (`per_page` on rules, `pageSize` on endpoint metadata, max 100).
- Alerts search: Query DSL `size` (≤ 10,000) + `sort` on `@timestamp`; for more, slide the time window.
- ES|QL: `LIMIT` (default 1,000, cap 10,000 rows, TODO-verify per version). No cursor: aggregate or slice by time.
- Rate limits: none documented for Kibana APIs. Elasticsearch can return HTTP 429 (`es_rejected_execution_exception`,
  circuit breakers): back off exponentially. The script retries 429 and 503 with `Retry-After` or exponential backoff.

## curl examples
```bash
H=(-H "Authorization: ApiKey ${ELASTIC_API_KEY}" -H "Content-Type: application/json" -H "kbn-xsrf: true")

# Open alerts, last 24h
curl -s "${H[@]}" -X POST "${KIBANA_URL}/api/detection_engine/signals/search" -d '{
  "size": 100, "sort": [{"@timestamp": "desc"}],
  "query": {"bool": {"filter": [
    {"term": {"kibana.alert.workflow_status": "open"}},
    {"range": {"@timestamp": {"gte": "now-24h"}}}]}}}'

# ES|QL hunt
curl -s -H "Authorization: ApiKey ${ELASTIC_API_KEY}" -H "Content-Type: application/json" \
  -X POST "${ES_URL}/_query?format=json" \
  -d '{"query": "FROM logs-endpoint.events.process-* | WHERE process.name == \"certutil.exe\" | LIMIT 50"}'

# Endpoint inventory
curl -s "${H[@]}" "${KIBANA_URL}/api/endpoint/metadata?page=1&pageSize=100&hostStatuses=healthy&hostStatuses=offline"

# TIER C, approval required: isolate
curl -s -H "Authorization: ApiKey ${ELASTIC_RESPONSE_API_KEY}" -H "Content-Type: application/json" -H "kbn-xsrf: true" \
  -X POST "${KIBANA_URL}/api/endpoint/action/isolate" \
  -d '{"endpoint_ids": ["<endpoint_id>"], "comment": "IR-123 approved by <approver>", "case_ids": ["<case_id>"]}'
```
