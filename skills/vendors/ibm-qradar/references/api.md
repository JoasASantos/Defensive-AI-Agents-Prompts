# IBM QRadar REST API reference

Sources (checked 2026-12):
- Getting started / versions: https://www.ibm.com/docs/en/SS42VS_SHR/com.ibm.qradarapi.doc/c_rest_api_getting_started.html
- Paging: https://www.ibm.com/docs/en/SS42VS_SHR/com.ibm.qradarapi.doc/c_rest_api_paging.html
- Filter syntax: https://www.ibm.com/docs/en/SS42VS_SHR/com.ibm.qradarapi.doc/c_rest_api_filtering.html
- `POST /ariel/searches`: https://ibmsecuritydocs.github.io/qradar_api_12.1/12.1--ariel-searches-POST.html
- Endpoint paths also cross-checked against IBM's own MCP server source:
  https://github.com/IBM/qradar-mcp/blob/main/tools/endpoints.py
- Interactive docs on your console: `https://<console>/api_doc`

## Auth
- **Authorized service token** (recommended): header `SEC: <token>`. Created in Admin > User Management >
  Authorized Services, bound to a user role and security profile, with optional expiry.
- HTTP Basic (`Authorization: Basic ...`) is supported but not recommended for automation.
- Always send `Version: <api version>` (e.g. `20.0`; list supported versions at `GET /api/help/versions`)
  and `Accept: application/json`. Without `Version`, the latest is used and fields may change on upgrade.
- Base URL: `https://<console-host>/api/`. QRadar on Cloud uses the tenant console hostname. TLS: supply a CA
  bundle for self-signed consoles; do not disable verification.
- Token-based access applies the security profile: an empty `[]` can mean "no permission" rather than "no data".

## Read endpoints (tier R)

| Use case | Method and path | Notes |
|---|---|---|
| List offenses | `GET /api/siem/offenses?filter=status="OPEN"&sort=-start_time&fields=...` | `Range` header paging |
| Get offense | `GET /api/siem/offenses/{offense_id}` | |
| Offense notes | `GET /api/siem/offenses/{offense_id}/notes` | |
| Offense types / closing reasons | `GET /api/siem/offense_types`, `GET /api/siem/offense_closing_reasons` | |
| Source / local destination addresses | `GET /api/siem/source_addresses`, `GET /api/siem/local_destination_addresses` | Filter by `id in (...)` from the offense |
| Start AQL search | `POST /api/ariel/searches?query_expression=<url-encoded AQL>` | Returns `search_id`; SELECT only. Creating a search is a read |
| Search status | `GET /api/ariel/searches/{search_id}` | `status`: WAIT, EXECUTE, SORTING, COMPLETED, CANCELED, ERROR |
| Search results | `GET /api/ariel/searches/{search_id}/results` | `Range` header; JSON `{"events": [...]}` or `{"flows": [...]}` |
| Cancel/delete a search | `DELETE /api/ariel/searches/{search_id}` | Housekeeping |
| Validate AQL | `ariel/validators/aql` (method `TODO-verify`) | Used by MCP `validate_aql` |
| Saved searches | `GET /api/ariel/saved_searches` | |
| Rules / building blocks | `GET /api/analytics/rules`, `GET /api/analytics/rules/{id}`, `GET /api/analytics/building_blocks` | |
| Assets | `GET /api/asset_model/assets?filter=...`, `GET /api/asset_model/properties` | |
| Log sources | `GET /api/config/event_sources/log_source_management/log_sources` | Health / last event |
| Reference sets | `GET /api/reference_data_collections/sets`, `GET /api/reference_data_collections/set_entries?filter=collection_id=<id>` | Newer API |
| Reference sets (legacy) | `GET /api/reference_data/sets/{name}` | Still widely used; availability by version `TODO-verify` |
| Reference maps / tables | `GET /api/reference_data/maps/{name}`, `GET /api/reference_data/tables/{name}` | |
| QVM | `GET /api/qvm/assets`, `GET /api/qvm/vulns` | Paths from IBM MCP source; parameters `TODO-verify` |
| Forensics cases | `GET /api/forensics/case_management/cases` | |
| Users / roles | `GET /api/config/access/users`, `GET /api/config/access/user_roles` | Admin-level token required |
| System | `GET /api/system/about`, `GET /api/system/servers` | |

## Response / change endpoints (approval required)

| Action | Method and path | Tier |
|---|---|---|
| Add offense note | `POST /api/siem/offenses/{id}/notes?note_text=...` | R* |
| Assign / close / follow-up / protect | `POST /api/siem/offenses/{id}?assigned_to=...` / `?status=CLOSED&closing_reason_id=N` / `?follow_up=true` / `?protected=true` | R* |
| Add to reference set (new API) | `POST /api/reference_data_collections/set_entries` (JSON body; schema `TODO-verify`) | C |
| Remove entry | `DELETE /api/reference_data_collections/set_entries/{entry_id}` | C (rollback) |
| Add to reference set (legacy) | `POST /api/reference_data/sets/{name}?value=<v>` | C, `TODO-verify` per version |
| Reference map/table entries | `POST /api/reference_data/maps/{name}`, `DELETE /api/reference_data/maps/{name}/{key}`, `.../tables/{name}/{outer}/{inner}` | C |
| Delete reference collections | `DELETE /api/reference_data/{sets|maps|tables}/{name}` | D |
| Deploy configuration | `staged_config/deploy_status` (POST) | D, never from an agent |

The bundled script implements **no** change endpoint.

## Pagination, filters, limits
- `Range: items=0-49` (zero-based, inclusive); response `Content-Range: items 0-49/1234`.
- `filter=` uses QRadar filter syntax (`status="OPEN" and severity > 7`, `id in (1,2)`), `fields=` limits columns,
  `sort=-start_time`.
- No published global rate limit; the console can return 429/503 under load, and concurrent Ariel searches are
  limited per user (exact limit `TODO-verify`). Back off and reuse search IDs.
- Times are epoch milliseconds.

## curl examples
```bash
H=(-H "SEC: ${QRADAR_TOKEN}" -H "Version: 20.0" -H "Accept: application/json")

# Open offenses, newest first, first 50
curl -s "${H[@]}" -H "Range: items=0-49" \
  "https://${QRADAR_HOST}/api/siem/offenses?filter=status%3D%22OPEN%22&sort=-start_time"

# AQL: start, poll, fetch
SID=$(curl -s -X POST "${H[@]}" "https://${QRADAR_HOST}/api/ariel/searches" \
  --data-urlencode "query_expression=SELECT sourceip, QIDNAME(qid) FROM events WHERE INOFFENSE(4211) LAST 24 HOURS" -G \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["search_id"])')
curl -s "${H[@]}" "https://${QRADAR_HOST}/api/ariel/searches/${SID}"
curl -s "${H[@]}" -H "Range: items=0-499" "https://${QRADAR_HOST}/api/ariel/searches/${SID}/results"
```
