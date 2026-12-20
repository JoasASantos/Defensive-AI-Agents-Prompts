# Graylog REST API reference (checked 2026-12)

Docs: Search Scripting API https://go2docs.graylog.org/current/making_sense_of_your_log_data/simple_search_scripting_api.htm,
MCP / token auth https://go2docs.graylog.org/current/setting_up_graylog/configure_mcp.htm.
Every Graylog node also serves an interactive API browser at `<GRAYLOG_URL>/api/api-browser`: use it to
confirm endpoints and bodies for your exact version.

## Auth
- Create an API token for a dedicated read-only user (user profile > Edit tokens, or System > Users).
- HTTP Basic with the **token as username and the literal word `token` as password**:
  `Authorization: Basic base64("<token>:token")` (curl: `-u "$GRAYLOG_API_TOKEN:token"`).
- Non-GET requests need `X-Requested-By: <any value>` (CSRF protection).
- Base URL: `https://<graylog-host>[:9000]`; API paths start with `/api/`. Self-managed: no regional clouds.
  Graylog Cloud: use your tenant URL.

## Read endpoints
| Use | Endpoint | Status |
|---|---|---|
| Search messages | `GET` or `POST /api/search/messages` (`query`, `streams`, `fields`, `from`, `size`, `timerange` {relative/absolute/keyword}, `sort`, `sort_order`); `Accept: application/json`, `text/csv` or `text/plain` | Confirmed (Search Scripting API) |
| Aggregate | `GET` or `POST /api/search/aggregate` (`group_by[]` {field, limit, timeunit}, `metrics[]` {function, field}) | Confirmed |
| Export search results as CSV | `POST /api/views/search/messages` | Community-documented; TODO-verify in API browser |
| Events / alerts search | `POST /api/events/search` (`query`, `filter`, `page`, `per_page`, `timerange`, `sort_by`, `sort_direction`) | Community-documented; body TODO-verify |
| Streams | `GET /api/streams` | TODO-verify in API browser (long-standing endpoint) |
| System / node info | `GET /api/system` | TODO-verify in API browser |
| Graylog Security events, investigations, assets | use the MCP tools; REST paths not published in public docs (TODO-verify in API browser) | n/a |

JSON response of the scripting API: `schema` (column definitions), `datarows` (rows), `metadata.effective_timerange`.

## Response endpoints
Graylog has no containment endpoints. State changes (R*) on security events and investigations are
available through the MCP tools `update_security_events`, `create_investigation`, `update_investigation`.
Creating or changing event definitions (`siem.deploy_rule`, tier C): REST path TODO-verify in the API
browser; do it in the UI with approval.

## Pagination
Scripting API: `from` (offset) + `size`. Events search: `page` + `per_page`. Deep paging over large result
sets is expensive: narrow the time range or aggregate first.

## Rate limits
Graylog does not publish API rate limits for self-managed nodes; load limits come from the search
backend (OpenSearch / Data Node). Graylog Cloud limits: TODO-verify. The helper retries on 429/5xx.

## curl examples
```bash
curl -sS -u "${GRAYLOG_API_TOKEN}:token" -H "X-Requested-By: cli" -H "Content-Type: application/json" \
  -H "Accept: application/json" -X POST "${GRAYLOG_URL}/api/search/messages" \
  -d '{"query":"event_code:4625","timerange":{"type":"relative","range":86400},"size":100,"sort":"timestamp","sort_order":"desc"}'

curl -sS -u "${GRAYLOG_API_TOKEN}:token" -H "X-Requested-By: cli" -H "Content-Type: application/json" \
  -X POST "${GRAYLOG_URL}/api/search/aggregate" \
  -d '{"query":"event_code:4625","timerange":{"type":"relative","range":86400},"group_by":[{"field":"source_ip","limit":20}],"metrics":[{"function":"count"}]}'

curl -sS -u "${GRAYLOG_API_TOKEN}:token" -H "X-Requested-By: cli" -H "Content-Type: application/json" \
  -X POST "${GRAYLOG_URL}/api/events/search" \
  -d '{"query":"","page":1,"per_page":50,"timerange":{"type":"relative","range":86400},"sort_by":"timestamp","sort_direction":"desc"}'
```
