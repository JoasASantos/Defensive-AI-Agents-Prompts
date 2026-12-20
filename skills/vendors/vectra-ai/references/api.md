# Vectra AI REST API (RUX / SaaS) reference

Official docs (checked 2026-12): https://apidocs.vectra.ai/ (OpenAPI: https://apidocs.vectra.ai/vectraai-rest-api.yaml,
current version v3.5), changelog https://docs.vectra.ai/configuration/access/api-rux/v34-api-guide-rux.
On-premises QUX uses the v2.x REST guide and token auth: not covered here (`TODO-verify`).

## Auth
OAuth2 client credentials.
```bash
TOKEN=$(curl -s -X POST "$VECTRA_BASE_URL/oauth2/token" \
  -u "$VECTRA_CLIENT_ID:$VECTRA_CLIENT_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' -d 'grant_type=client_credentials' | jq -r .access_token)
curl -s -H "Authorization: Bearer $TOKEN" "$VECTRA_BASE_URL/api/v3.4/detections/?state=active&page_size=50"
```
- Base URL: tenant portal, `https://<id>.<region>.portal.vectra.ai`; API path `/api/v3.4/` (or `/api/v3.5/`).
- The token response carries `expires_in`; refresh before expiry (the MCP server refreshes 60 s early).
- Scope documented in apidocs: `read`. Create API clients under Configuration → Access → API Clients with a role.

## Read endpoints (confirmed in the OpenAPI spec)
| Use case | Method + path | Key parameters |
|---|---|---|
| List detections | `GET /api/v3.4/detections/` | `state`, `detection_category`, `detection_type`, `src_ip`, `entity_id`, `host_id`, `last_timestamp_gte/lte`, `created_timestamp_gte`, `is_triaged`, `certainty_gte`, `ordering`, `page`, `page_size`, `fields` |
| Get detection | `GET /api/v3.4/detections/{id}/` | `include_src_dst_groups` |
| Detection PCAP | `GET /api/v3.4/detections/{id}/pcap/` | binary |
| Entities | `GET /api/v3.4/entities/`, `GET /api/v3.4/entities/{id}/` | `type=host|account`, `is_prioritized`, `last_detection_timestamp_gte`, `name`, `tags`, `state`, `ordering` |
| Hosts / accounts | `GET /api/v3.4/hosts/`, `/hosts/{id}/`, `/accounts/`, `/accounts/{id}/` | |
| Detection events | `GET /api/v3.4/events/detections/` | `from` (checkpoint), `limit`, `event_timestamp_gte/lte`, `detection_id`, `include_triaged` |
| Entity scoring events | `GET /api/v3.4/events/entity_scoring/` | `from`, `limit` |
| Audit events | `GET /api/v3.4/events/audits/` | `from`, `limit` |
| Lockdown list | `GET /api/v3.4/lockdown/` | `type=account|host|traffic` |
| Assignments | `GET /api/v3.4/assignments/`, `/assignments/{id}/` | `resolved`, `page` |
| Notes | `GET /api/v3.4/{hosts|accounts|detections}/{id}/notes/` | |
| Investigations (Pro) | `POST /api/v3.4/investigations/` body `{"query": "<sql>", "version": "1.0"}` → `request_id`; `GET /api/v3.4/investigations/{request_id}/` → `202` running, `200` results | 5 requests/min per user |
| Findings (v3.5) | `GET /api/v3.5/findings/`, `/api/v3.5/hosts/{host_id}/findings/` | newer tenants only |
| Users | `GET /api/v3.4/users/` | |

## State-changing endpoints
| Action | Tier | Method + path | Body |
|---|---|---|---|
| Close detection(s) | R* | `PATCH /api/v3.4/detections/{id}/close/`, `PATCH /api/v3.4/detections/close/` | `{"reason": "remediated|benign"}` (+ `detectionIdList` for bulk, `TODO-verify`) |
| Re-open detection(s) | R* | `PATCH /api/v3.4/detections/{id}/open/`, `/detections/open/` | |
| Close host / account | R* | `PATCH /api/v3.4/hosts/{id}/close/`, `PATCH /api/v3.4/accounts/{id}/close` | `{"reason": "remediated|benign"}` |
| Create / resolve assignment | R* | `POST /api/v3.4/assignments/`, `PUT /api/v3.4/assignments/{id}/resolve/` | `TODO-verify` body |
| Add note | R* | `POST /api/v3.4/{hosts|accounts|detections}/{id}/notes/` | `{"note": "..."}` |
| Tag entity | R* | `PATCH /api/v3.4/tagging/{table}/{entity_id}/` | `{"tags": [...]}` |
| **Lockdown host/account** | **C** | `TODO-verify`: the v3.4 spec documents only `GET /lockdown/`; the v2.x guide lists `/lockdown/account` and `/lockdown/host` GET. Run Lockdown from the UI. | |

## Pagination and limits
- List endpoints: `page` + `page_size`, response `{count, next, previous, results}`; follow `next`. Detections are
  capped at 1000 per page.
- `/events/*`: checkpoint pagination with `from` and `limit`; response has `events`, `next_checkpoint`, `remaining_count`.
- `429 Too many requests` is documented on every endpoint; back off (the script uses `Retry-After` or exponential).
- Investigations: 5 requests/min per user; results only within `searchable_days_allowed`.

## Script
`scripts/vectra_ai_api.py`: `detections`, `detection`, `entities`, `entity`, `host`, `account`, `hosts`,
`detection-events`, `entity-scoring`, `audits`, `lockdown`, `assignments`, `pcap`, `investigate`, and gated
`close-detection`, `close-host`, `close-account` (`--execute --confirm <id>`).
