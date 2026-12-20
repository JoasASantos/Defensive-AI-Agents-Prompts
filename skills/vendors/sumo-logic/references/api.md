# Sumo Logic API reference (Search Job + Cloud SIEM)

Sources (checked 2026-12):
- Endpoints, auth, rate limits: https://www.sumologic.com/help/docs/api/about-apis/getting-started/
- Search Job API: https://www.sumologic.com/help/docs/api/search-job/
- Cloud SIEM API (OpenAPI): https://api.sumologic.com/docs/sec/ (spec at `/spec/sec`; same path per deployment)
- MCP server: https://www.sumologic.com/help/docs/dojo-ai/mcp-server/

## Auth
- HTTP Basic with an **access ID and access key**: `curl -u "$SUMO_ACCESS_ID:$SUMO_ACCESS_KEY"`
  or `Authorization: Basic base64(id:key)`.
- Keys inherit the creating user's role capabilities. Create them under a dedicated service user. For keys with a
  custom scope, include "Run Log Search" for search, and the Cloud SIEM view scopes for `/api/sec`.
- The MCP server uses OAuth 2.0 instead (see the integration README).

## Base URLs per deployment
| Deployment | API base |
|---|---|
| US1 | `https://api.sumologic.com/api/` |
| US2 | `https://api.us2.sumologic.com/api/` |
| EU (Ireland) | `https://api.eu.sumologic.com/api/` |
| DE (Frankfurt) | `https://api.de.sumologic.com/api/` |
| CH (Zurich) | `https://api.ch.sumologic.com/api/` |
| ESC | `https://api.esc.sumologic.com/api/` |
| JP | `https://api.jp.sumologic.com/api/` |
| KR | `https://api.kr.sumologic.com/api/` |
| AU | `https://api.au.sumologic.com/api/` |
| CA | `https://api.ca.sumologic.com/api/` |
| FED | `https://api.fed.sumologic.com/api/` |

Cloud SIEM base: `<api base>sec/v1` (e.g. `https://api.us2.sumologic.com/api/sec/v1`).

## Read endpoints (tier R)

### Log search (Search Job API, legacy paths)
| Step | Method and path | Notes |
|---|---|---|
| Create | `POST /api/v1/search/jobs` body `{"query","from","to","timeZone"}` | Returns `id`; keep the response **cookies** |
| Status | `GET /api/v1/search/jobs/{id}` | `state`: `GATHERING RESULTS`, `DONE GATHERING RESULTS`, `CANCELLED`; `messageCount`, `recordCount` |
| Messages | `GET /api/v1/search/jobs/{id}/messages?offset=0&limit=10000` | Non-aggregate queries |
| Records | `GET /api/v1/search/jobs/{id}/records?offset=0&limit=10000` | Aggregate queries |
| Delete | `DELETE /api/v1/search/jobs/{id}` | Free the job slot |

Optional body fields: `byReceiptTime`, `bySearchableTime`, `autoParsingMode` (`AutoParse`/`Manual`), `requiresRawMessages`.

### Cloud SIEM (`/api/sec/v1`)
| Use case | Method and path | Query params |
|---|---|---|
| Insights (offset paging) | `GET /insights` | `q`, `offset`, `limit`, `sort`, `sortDir`, `recordSummaryFields`, `exclude` |
| Insights (token paging) | `GET /insights/all` | `q`, `nextPageToken` (expires after 1 min), `recordSummaryFields`, `expand` |
| Insight | `GET /insights/{id}` | `recordSummaryFields`, `exclude` |
| Insight history / comments / involved entities / triage | `GET /insights/{id}/history`, `/comments`, `/involved-entities`, `/triage` | |
| Signals | `GET /signals`, `GET /signals/all`, `GET /signals/{id}` | `q`, `offset`, `limit` / `nextPageToken` |
| Entities | `GET /entities`, `GET /entities/all`, `GET /entities/{id}`, `GET /entities/{id}/related-entities` | `q`, `offset`, `limit`, `expand`; related: `start`, `end` |
| Rules | `GET /rules`, `GET /rules/{id}` | `q`, `offset`, `limit`, `sort`, `sortDir`, `expand` |
| Match lists | `GET /match-lists`, `GET /match-lists/{id}`, `GET /match-list-items?listIds=...` | |
| Counts (dashboards) | `GET /insights/counts`, `/signals/counts`, `/records/counts` | `startTimestamp`, `endTimestamp`, `bucketDuration`, `timezone` |
| Enrichments | `GET /insights/{id}/enrichments`, `/signals/{id}/enrichments`, `/entities/{id}/enrichments` | |

Responses wrap results as `{"data": {"objects": [...], "total": n}}` (offset lists) or
`{"data": {"objects": [...], "nextPageToken": "..."}}` (`/all`).

## Response / change endpoints (approval required)
| Action | Method and path | Tier |
|---|---|---|
| Insight status | `PUT /api/sec/v1/insights/{id}/status` body `{"status": "inprogress"|"closed", "resolution": "..."}` | R* |
| Insight assignee | `PUT /api/sec/v1/insights/{id}/assignee` | R* |
| Insight comment | `POST /api/sec/v1/insights/{id}/comments` | R* |
| Insight severity / tags | `PUT /insights/{id}/severity`, `POST /insights/{id}/tags` | R* |
| Add match list items | `POST /api/sec/v1/match-lists/{id}/items` | C |
| Remove match list item | `DELETE /api/sec/v1/match-list-items/{id}` | C (rollback) |
| Suppress entity | `PUT /api/sec/v1/entities/{entityId}/suppressed` | C (hides detections) |
| Entity criticality | `PUT /api/sec/v1/entities/{entityId}/criticality` | C |
| Delete match list | `DELETE /api/sec/v1/match-lists/{id}` | D |

Rule creation endpoints exist in the spec (threshold, match, chain, aggregation...): use MCP `createThresholdRule` /
`createTemplatedMatchRule` or the UI. The bundled script implements **no** change endpoint.

## Pagination and limits
- 4 requests/s (240/min) per user; 10 concurrent requests per endpoint per access key; 200 active search jobs per
  org; HTTP 429 `rate.limit.exceeded` when exceeded: back off.
- Search: max 100K messages for non-aggregate searches; `limit` ≤ 10,000 per messages/records page.
- Cloud SIEM: `offset`/`limit` or `nextPageToken` (1 min lifetime).

## curl examples
```bash
API=https://api.us2.sumologic.com/api
AUTH=(-u "${SUMO_ACCESS_ID}:${SUMO_ACCESS_KEY}")

# Open Insights
curl -s "${AUTH[@]}" -G "$API/sec/v1/insights" --data-urlencode 'q=status:in("new","inprogress")' --data-urlencode limit=50

# Log search job (keep cookies)
JOB=$(curl -s "${AUTH[@]}" -c /tmp/sumo.cookies -H 'Content-Type: application/json' -X POST "$API/v1/search/jobs" \
  -d '{"query":"_sourceCategory=*windows* 4625 | count by _sourceHost","from":"2026-12-19T00:00:00","to":"2026-12-20T00:00:00","timeZone":"UTC"}' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')
curl -s "${AUTH[@]}" -b /tmp/sumo.cookies "$API/v1/search/jobs/$JOB"
curl -s "${AUTH[@]}" -b /tmp/sumo.cookies "$API/v1/search/jobs/$JOB/records?offset=0&limit=1000"
curl -s "${AUTH[@]}" -b /tmp/sumo.cookies -X DELETE "$API/v1/search/jobs/$JOB"
```
