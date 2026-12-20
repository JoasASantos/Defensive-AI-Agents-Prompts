# Panther API reference (checked 2026-12)

Docs: https://docs.panther.com/panther-developer-workflows/api/rest (REST),
https://docs.panther.com/panther-developer-workflows/api/graphql/data-lake-queries (GraphQL data lake).

## Auth and base URLs
- Create an API token in **Settings > Developer Tools > API Tokens**, with only the permissions needed; set
  an expiry and IP allowlist. Header: `X-API-Key: $PANTHER_API_TOKEN`.
- The same page shows the **API URL** (ends with `/public/graphql`): that is the GraphQL endpoint.
- REST base URL: SaaS = the API URL without `/public/graphql`; Cloud Connected / self-hosted = the portion
  shown in the console, **including `/v1`**. Never append `/public/graphql` to REST paths.

## Read endpoints (confirmed)
| Use | Endpoint | Permission |
|---|---|---|
| List alerts | `GET /alerts` (params: `type`, `sub-type`, `cursor`, `limit` ≤ 50, `created-after`, `created-before`, `detection-id`, `sort-dir`, `name-contains`, `log-source`, `log-type`, `resource-type`, `status`, `severity`, `assignee`, `event-count-min`, `event-count-max`, `quality`, `context-tag`) | Read Alerts |
| Get alert | `GET /alerts/{id}` | Read Alerts |
| Alert events | `GET /alerts/{id}/events` (`cursor`, `limit` ≤ 50) | Read Alerts |
| List rules | `GET /rules` (`cursor`, `limit` default 100, `name-contains`, `state`, `log-type`, `severity`, `tag`, `created-by`, `last-modified-by`) | View Rules |
| Get rule | `GET /rules/{id}` | View Rules |
| Saved / scheduled queries | `GET /queries`, `GET /queries/{id}` | Query Data Lake |
| Run data lake SQL | GraphQL mutation `executeDataLakeQuery(input: {sql})` → `id`; then query `dataLakeQuery(id)` → `status` (`running`/`failed`/`succeeded`), `message`, `results { edges { node } pageInfo { endCursor hasNextPage } }` | Query Data Lake |

Other REST entities exist (alert comments, users, roles, policies, data models, globals): see the OpenAPI
spec linked from the REST page (TODO-verify paths before use).

## Response endpoints (state changes)
| Use | Endpoint | Tier | Permission |
|---|---|---|---|
| Update one alert (status, assignee, quality, context tags) | `PATCH /alerts/{id}` | R* | Manage Alerts |
| Update many alerts | `PATCH /alerts` | R* | Manage Alerts |
| Create rule | `POST /rules` (`run-tests-first` default true) | C | Manage Rules |
| Create or update rule | `PUT /rules/{id}` | C | Manage Rules |
| Delete rule | `DELETE /rules/{id}` | D | Manage Rules |
| Create / update / delete saved query | `POST /queries`, `POST /queries/{id}`, `DELETE /queries/{id}` | C | Manage Saved Searches |

PATCH body fields: TODO-verify on the alerts page schema before use. The helper script does not implement
write calls.

## Pagination
REST: pass `cursor` from the previous response's `next` (confirmed for `/queries`; the helper assumes the
same `results` + `next` shape for alerts and rules: TODO-verify). GraphQL: `pageInfo.endCursor` /
`hasNextPage`.

## Rate limits
Not published on the REST page (TODO-verify). The helper backs off exponentially on HTTP 429/5xx.

## curl examples
```bash
REST="${PANTHER_REST_URL:-${PANTHER_API_URL%/public/graphql}}"
curl -sS "$REST/alerts?status=OPEN&severity=HIGH&limit=50" -H "X-API-Key: ${PANTHER_API_TOKEN}"
curl -sS "$REST/alerts/${ALERT_ID}/events?limit=25" -H "X-API-Key: ${PANTHER_API_TOKEN}"
curl -sS "$REST/rules?state=enabled&log-type=AWS.CloudTrail" -H "X-API-Key: ${PANTHER_API_TOKEN}"

curl -sS -X POST "${PANTHER_API_URL}" -H "X-API-Key: ${PANTHER_API_TOKEN}" -H "Content-Type: application/json" \
  -d '{"query":"mutation { executeDataLakeQuery(input: {sql: \"select * from panther_logs.public.aws_alb limit 50\"}) { id } }"}'
curl -sS -X POST "${PANTHER_API_URL}" -H "X-API-Key: ${PANTHER_API_TOKEN}" -H "Content-Type: application/json" \
  -d '{"query":"query { dataLakeQuery(id: \"'"${QUERY_ID}"'\") { status message results { edges { node } pageInfo { endCursor hasNextPage } } } }"}'
```
