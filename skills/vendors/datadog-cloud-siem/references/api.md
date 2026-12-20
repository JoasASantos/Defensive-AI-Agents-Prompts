# Datadog Cloud SIEM REST API reference (checked 2026-12)

Docs: https://docs.datadoghq.com/api/latest/security-monitoring/ and https://docs.datadoghq.com/api/latest/logs/

## Auth
- Headers `DD-API-KEY: $DD_API_KEY` and `DD-APPLICATION-KEY: $DD_APP_KEY`. The application key inherits the
  permissions of its owner (use a service account with a read-only custom role, or a scoped application key).
- OAuth apps: scopes listed per endpoint (for example `security_monitoring_signals_read`, `logs_read_data`).
- The MCP server uses OAuth or `Authorization: Bearer <access token>` instead (see the integration README).

## Base URLs (by site)
`https://api.datadoghq.com` (US1), `https://api.us3.datadoghq.com`, `https://api.us5.datadoghq.com`,
`https://api.datadoghq.eu`, `https://api.ap1.datadoghq.com`, `https://api.ap2.datadoghq.com`,
`https://api.uk1.datadoghq.com`, `https://api.ddog-gov.com`, `https://api.us2.ddog-gov.com`.

## Read endpoints (confirmed in the API reference)
| Use | Method and path | Permission / scope |
|---|---|---|
| Search signals | `POST /api/v2/security_monitoring/signals/search` | `security_monitoring_signals_read` |
| Quick list of signals | `GET /api/v2/security_monitoring/signals` | `security_monitoring_signals_read` |
| Get a signal | `GET /api/v2/security_monitoring/signals/{signal_id}` | `security_monitoring_signals_read` |
| Search logs | `POST /api/v2/logs/events/search` | `logs_read_data` |
| List detection rules | `GET /api/v2/security_monitoring/rules` | rules read (TODO-verify scope string) |
| Get a rule | `GET /api/v2/security_monitoring/rules/{rule_id}` | rules read |
| List suppressions | `GET /api/v2/security_monitoring/configuration/suppressions` | suppressions read |
| Get a suppression | `GET /api/v2/security_monitoring/configuration/suppressions/{suppression_id}` | suppressions read |
| List security findings | `GET /api/v2/security/findings` | findings read |
| Search security findings | `POST /api/v2/security/findings/search` | findings read |
| List posture findings (preview) | `GET /api/v2/posture_management/findings` | findings read |
| Signal notification rules | `GET /api/v2/security/signals/notification_rules` | rules read |

Search body (signals and logs share the shape):
```json
{"filter": {"query": "status:high", "from": "2026-12-19T00:00:00Z", "to": "now"},
 "page": {"limit": 100}, "sort": "-timestamp"}
```
Logs also accept `filter.indexes: ["main"]`.

## Response endpoints (state changes)
| Use | Method and path | Tier |
|---|---|---|
| Change signal triage state | `PATCH /api/v2/security_monitoring/signals/{signal_id}/state` | R* |
| Change signal assignee | `PATCH /api/v2/security_monitoring/signals/{signal_id}/assignee` | R* |
| Update triage state or assignee | `PATCH /api/v2/security_monitoring/signals/{signal_id}/update` | R* |
| Bulk triage state | `PATCH /api/v2/security_monitoring/signals/bulk/state` | R* |
| Add signal to incident | `PATCH /api/v1/security_analytics/signals/{signal_id}/add_to_incident` | R* |
| Create / update / delete detection rule | `POST /api/v2/security_monitoring/rules`, `PUT/DELETE …/rules/{rule_id}` | C / D (TODO-verify methods on the endpoint page) |
| AAP denylist (block IP) | TODO-verify REST endpoint; use MCP `upsert_datadog_security_aap_denylist` | C |

Request bodies for the PATCH endpoints (state values such as `open`, `under_review`, `archived` and
`archive_reason`): TODO-verify on each endpoint page before use. The helper script does not implement them.

## Pagination
Search endpoints: response `meta.page.after` is the cursor; send it as `page.cursor` in the next body
(`links.next` is also returned). Page limit up to 1000. Rules list: `page[size]` / `page[number]`
(TODO-verify maximum page size).

## Rate limits
Per endpoint and per organisation. Responses carry `X-RateLimit-Limit`, `X-RateLimit-Period`,
`X-RateLimit-Remaining`, `X-RateLimit-Reset` (seconds until reset). On HTTP 429 wait for
`X-RateLimit-Reset` and retry. The script does this automatically.

## curl examples
```bash
DD_API_HOST="https://api.${DD_SITE:-datadoghq.com}"
curl -sS -X POST "$DD_API_HOST/api/v2/security_monitoring/signals/search" \
  -H "DD-API-KEY: ${DD_API_KEY}" -H "DD-APPLICATION-KEY: ${DD_APP_KEY}" -H "Content-Type: application/json" \
  -d '{"filter":{"query":"status:(high OR critical)","from":"now-24h","to":"now"},"page":{"limit":50},"sort":"-timestamp"}'

curl -sS "$DD_API_HOST/api/v2/security_monitoring/signals/${SIGNAL_ID}" \
  -H "DD-API-KEY: ${DD_API_KEY}" -H "DD-APPLICATION-KEY: ${DD_APP_KEY}"

curl -sS -X POST "$DD_API_HOST/api/v2/logs/events/search" \
  -H "DD-API-KEY: ${DD_API_KEY}" -H "DD-APPLICATION-KEY: ${DD_APP_KEY}" -H "Content-Type: application/json" \
  -d '{"filter":{"query":"source:cloudtrail @evt.name:ConsoleLogin","from":"now-6h","to":"now"},"page":{"limit":100}}'
```
