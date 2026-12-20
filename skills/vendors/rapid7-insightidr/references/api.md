# Rapid7 InsightIDR API reference (for the agent)

Checked 2026-12. Sources:
- REST API index: https://docs.rapid7.com/insightidr/insightidr-rest-api/
- OpenAPI specs (authoritative for paths below):
  v1 https://help.rapid7.com/insightidr/en-us/api/v1/insightidr-api-v1.json ,
  v2 https://help.rapid7.com/insightidr/en-us/api/v2/insightidr-api-v2.json
- Log Search: https://docs.rapid7.com/insightidr/log-search-api/ and the Rapid7 blog "How to analyze your log data
  using the Log Search API" (2020-01-27); LEQL: https://docs.rapid7.com/insightidr/components-for-building-a-query
- Platform API overview (keys, regions): https://docs.rapid7.com/insight/api-overview/

## Auth
- Header `X-Api-Key: $R7_API_KEY` on every call (no OAuth for REST). Keys: Insight Platform → Administration →
  API Key Management. **User keys** inherit the user's role (use a Read Only user for the agent);
  **Organization keys** carry admin-level reach (avoid for agents). `multi-customer=true` (v2) requires a user key.
- Base URL per region: `https://{region}.api.insight.rapid7.com` with region `us`, `us2`, `us3`, `eu`, `ca`, `au`,
  `ap` (servers listed in both specs). `aps2` / `me1` for IDR: `TODO-verify`. A key works only in its region.
- The hosted MCP Gateway uses OAuth with the platform login instead (see the integration README).

## Read endpoints (confirmed in the v1/v2 specs)
| Use case | Method + path | Notes |
|---|---|---|
| List investigations | `GET /idr/v2/investigations` | `index`, `size` (≤100), `statuses` (`OPEN,INVESTIGATING,CLOSED`), `sources` (`ALERT,MANUAL,HUNT`), `priorities` (`CRITICAL,HIGH,MEDIUM,LOW,UNSPECIFIED`), `assignee.email`, `start_time`/`end_time` (ISO 8601, default last 28 days), `sort` (e.g. `created_time,DESC`), `tags`, `multi-customer` |
| Search investigations | `POST /idr/v2/investigations/_search` | Body `{"search":[{"field":"…","operator":"EQUALS|CONTAINS|IN","value":…}],"sort":[{"field":"…","order":"ASC|DESC"}],"start_time":"…","end_time":"…"}`; `index`, `size` |
| Get investigation | `GET /idr/v2/investigations/{id}` | `{id}` = RRN or ID |
| Alerts in an investigation | `GET /idr/v2/investigations/{identifier}/alerts` | Paged; fields `id`, `title`, `alertType`, `createdTime`, `firstEventTime`, `latestEventTime`, `alertSource`, `detectionRuleRrn` |
| Rapid7 product alerts (Threat Command, etc.) | `GET /idr/v2/investigations/{identifier}/rapid7-product-alerts` | |
| Search users | `POST /idr/v1/users/_search` | Searchable: `first_name`, `last_name`, `name`, `domain` |
| Get user | `GET /idr/v1/users/{rrn}` | |
| Search accounts | `POST /idr/v1/accounts/_search` | Account → `user`, `disabled`, `authentication_service` |
| Get account | `GET /idr/v1/accounts/{rrn}` | |
| Search assets | `POST /idr/v1/assets/_search` | Searchable: `name` |
| Get asset | `GET /idr/v1/assets/{rrn}` | |
| Local accounts on assets | `POST /idr/v1/assets/local-accounts/_search`, `GET /idr/v1/assets/local-accounts/{rrn}` | |
| Comments on a target | `GET /idr/v1/comments?target=<rrn>` | `index`, `size`, `sortDirection` |
| Attachments | `GET /idr/v1/attachments?target=<rrn>`, `GET /idr/v1/attachments/{rrn}` | Download only on request (untrusted content) |
| Health metrics | `GET /idr/v2/health-metrics` | `resourceTypes`, `withEpm`; collector/agent/event-source health |
| Log Search: list logs / log sets | `GET /log_search/management/logs`, `GET /log_search/management/logsets/{id}` | Confirmed in Rapid7 blog |
| Log Search: query one log | `GET /log_search/query/logs/{log_key}` | `query` (LEQL), `time_range` (e.g. `Last 24 hours`) or `from`/`to` (epoch **ms**), `per_page`. `from`/`to`/`per_page` per XSOAR & partner docs: `TODO-verify` in the Log Search spec |
| Log Search: query a log set / several logs | `GET /log_search/query/logsets/{logset_id}`; `/log_search/query/logs` with `log_keys` | `TODO-verify` exact params; logset query used by Cortex XSOAR integration |
| Log Search: poll | follow `links[].href` (`/log_search/query/{query_id}…`) | See pagination |

Alerts API (Alerts experience / MDR, `/idr/at/...`, e.g. search, process trees, evidence): listed on the REST
index but the spec could not be fetched; paths are `TODO-verify` (a third-party connector uses
`/idr/at/alerts/ops/search`). Detection Rules API: `TODO-verify` (https://docs.rapid7.com/insightidr/api/detection-rules).

## State-changing endpoints (not in the script)
| Action | Method + path | Tier |
|---|---|---|
| Set investigation status | `PUT /idr/v2/investigations/{id}/status/{status}` (body may carry `disposition` when closing) | R* (closing needs approval) |
| Set priority / disposition | `PUT /idr/v2/investigations/{id}/priority/{priority}`, `PUT …/disposition/{disposition}` | R* |
| Assign | `PUT /idr/v2/investigations/{id}/assignee` body `{"user_email_address":"…"}` | R* |
| Update fields | `PATCH /idr/v2/investigations/{id}` | R* |
| Create investigation | `POST /idr/v2/investigations` | R* (`case.create`) |
| Comment | `POST /idr/v1/comments` body `{"target":"<investigation rrn>","body":"…"}` | R* (`case.comment`) |
| Remove alert from investigation | `DELETE /idr/v2/investigations/{identifier}/alerts/{alertRrn}` | R*, ask |
| Bulk close | `POST /idr/v2/investigations/bulk_close` (v1 also) | **D-like**: closes many cases at once; deny for the agent |
| Delete comment / attachment | `DELETE /idr/v1/comments/{rrn}`, `DELETE /idr/v1/attachments/{rrn}` | D (evidence loss): deny |
| Community threat indicators | `POST /idr/v1/customthreats`, `POST /idr/v1/customthreats/key/{key}/indicators/add|replace`, `POST …/{key}/delete` | C (changes detections: alerts on matches, does **not** block) |
| Add collector | `POST /idr/v1/collectors` | Admin, out of scope |

Containment (`edr.isolate_host`, `idp.disable_user`, `edr.add_ioc_block`): **no confirmed InsightIDR REST endpoint**.
Use the console (Asset → Quarantine, via Insight Agent) or InsightConnect workflows with an approval step. Tier C.

## Pagination
- REST (v1/v2): `index` (0-based page) + `size` (max 100 for investigations). Response `metadata.index`, `size`,
  `total_pages`, `total_data`. Loop until `index + 1 >= total_pages`.
- Log Search: the query is asynchronous. HTTP **202** (or 200 with `links`) means "in progress / more pages":
  GET the newest `links[].href` (rel `Self` while running, `Next` for the next page) until no link remains. Poll at
  least every 20 s or the query expires (404). Statistical queries (`groupby`, `calculate`) are not paged.

## Rate limits
Not published on the pages checked (`TODO-verify`). The MCP Gateway documents 1,000 req/min and 20,000/h per org.
The script retries HTTP 429 with `Retry-After` or exponential backoff.

## curl examples
```bash
R7="https://${R7_REGION}.api.insight.rapid7.com"
# Open/investigating investigations, last 24h, highest priority first
curl -s -G -H "X-Api-Key: ${R7_API_KEY}" "$R7/idr/v2/investigations" \
  --data-urlencode "statuses=OPEN,INVESTIGATING" --data-urlencode "start_time=2026-12-19T00:00:00Z" \
  --data-urlencode "sort=priority,DESC" --data-urlencode "size=100"
# Alerts behind an investigation
curl -s -H "X-Api-Key: ${R7_API_KEY}" "$R7/idr/v2/investigations/<rrn-or-id>/alerts?size=100"
# User search
curl -s -X POST -H "X-Api-Key: ${R7_API_KEY}" -H "Content-Type: application/json" "$R7/idr/v1/users/_search?size=20" \
  -d '{"search":[{"field":"name","operator":"CONTAINS","value":"jdoe"}]}'
# LEQL on one log (async: follow links[].href while present)
curl -s -G -H "X-Api-Key: ${R7_API_KEY}" "$R7/log_search/query/logs/<log_key>" \
  --data-urlencode 'query=where(result=FAILED_BAD_PASSWORD) groupby(destination_account) calculate(count)' \
  --data-urlencode 'time_range=Last 24 hours'
```

## Script
`scripts/rapid7_insightidr_api.py` (stdlib only, read-only): `investigations`, `search-investigations`,
`investigation`, `alerts`, `users`, `user`, `accounts`, `assets`, `asset`, `comments`, `logs`, `logsets`, `leql`,
`health`. Subcommands on `TODO-verify` endpoints (`leql --logset`, `from`/`to`) say so in their help.
