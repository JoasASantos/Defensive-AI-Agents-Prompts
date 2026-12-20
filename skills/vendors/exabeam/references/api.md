# Exabeam REST API reference (for the agent)

Checked 2026-12. Only endpoints confirmed in official Exabeam docs are listed as confirmed; everything else is
`TODO-verify`. Docs: https://developers.exabeam.com/exabeam/reference and
https://docs.exabeam.com/en/threat-center/all/threat-center-guide/threat-center-apis.html

## Base URLs (regional)
`https://api.<region>.exabeam.cloud` with `<region>` in `us-west`, `us-east`, `ca`, `eu`, `uk`, `sa`, `sg`,
`ch`, `jp`, `au` (listed as servers on the developer reference pages).

## Authentication: OAuth2 client credentials
Create an API key (Settings → API Keys; up to 50 per subscription) with the minimum role. Exchange it for a
bearer token:

```bash
TOKEN=$(curl -sS -X POST "$EXABEAM_BASE_URL/auth/v1/token" \
  -H 'Content-Type: application/json' -H 'Accept: application/json' \
  -d "{\"client_id\":\"$EXABEAM_CLIENT_ID\",\"client_secret\":\"$EXABEAM_CLIENT_SECRET\",\"grant_type\":\"client_credentials\"}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
```
- Token URL `auth/v1/token` is the OAuth2 client-credentials token URL on every reference page. The JSON body
  (`client_id`, `client_secret`, `grant_type`) and `access_token` response field are as shown in the Tines
  Exabeam authentication guide; token lifetime (`expires_in`) `TODO-verify`. The script refreshes on HTTP 401.
- The hosted MCP server uses separate OAuth endpoints (`/oauth/authorize`, `/oauth/token`) for user-delegated
  login; do not mix them with the API-key flow.

Send `Authorization: Bearer $TOKEN` on every call.

## Read endpoints (confirmed)

| Use | Method + path | Doc |
|---|---|---|
| Event search | `POST /search/v2/events` | developers.exabeam.com/exabeam/reference/search-2 |
| Search cases | `POST /threat-center/v1/search/cases` | …/reference/threat-center-search-cases |
| Get case | `GET /threat-center/v1/cases/{caseId}` (UUID) | …/reference/threat-center-get-case-by-id |
| Search alerts | `POST /threat-center/v1/search/alerts` | docs.exabeam.com Threat Center APIs |
| Get alert | `GET /threat-center/v1/alerts/{alertId}` | docs.exabeam.com Threat Center APIs |
| List context tables | `GET /context-management/v1/tables` | …/reference/context-management |
| Context table records | `GET /context-management/v1/tables/{id}/records?limit=&offset=` | …/reference/getcontext-managementv1tablesidrecords |
| Correlation rules, analytics rules, case notes, timelines | `TODO-verify` (functions exist in the MCP server) | |

### Search body (`/search/v2/events`)
| Field | Type | Required | Notes |
|---|---|---|---|
| `filter` | string | yes | Exabeam search syntax |
| `fields` | string[] | yes | `["*"]` for all |
| `startTime`, `endTime` | ISO-8601 | yes | |
| `limit` | int | no | default 3000 |
| `groupBy`, `orderBy` | string[] | no | e.g. `["user"]`, `["app ASC"]` |
| `distinct` | bool | no | default false |

Response: `rows` (array), `totalRows`, `timeStartedMillis`, `timeCompletedMillis`. Errors: `errors[]` with
`code`, `message`.

```bash
curl -sS -X POST "$EXABEAM_BASE_URL/search/v2/events" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"filter":"activity_type:\"authenticate\" AND outcome:\"fail\"","fields":["*"],"startTime":"2026-12-19T00:00:00Z","endTime":"2026-12-20T00:00:00Z","limit":500}'
```

### Case search body (`/threat-center/v1/search/cases`)
`filter` (required, e.g. `NOT stage:"CLOSED"`), `fields` (required, `["*"]` allowed), `startTime`, `endTime`
(required), `limit` (default 3000), `orderBy` (e.g. `["riskScore DESC"]`). Alerts search is documented with the
same shape on the Threat Center page; its body field list is `TODO-verify`.

```bash
curl -sS -X POST "$EXABEAM_BASE_URL/threat-center/v1/search/cases" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"filter":"NOT stage:\"CLOSED\"","fields":["*"],"startTime":"2026-12-13T00:00:00Z","endTime":"2026-12-20T00:00:00Z","limit":100,"orderBy":["riskScore DESC"]}'
curl -sS "$EXABEAM_BASE_URL/threat-center/v1/cases/$CASE_ID" -H "Authorization: Bearer $TOKEN"
```

## Write / response endpoints

| Action | Tier | Method + path | Status |
|---|---|---|---|
| Create case | R* | `POST /threat-center/v1/cases` | confirmed (body `TODO-verify`) |
| Update case (stage, assignee, priority) | R* (closure needs approval) | `POST /threat-center/v1/cases/{caseId}` | confirmed (body `TODO-verify`) |
| Update alert | R* | `POST /threat-center/v1/alerts/{alertId}` | confirmed (body `TODO-verify`) |
| Add records to a context table (watch/block lists consumed by rules) | C | `POST /context-management/v1/tables/{id}/addRecords` | `TODO-verify` (seen only in a third-party connector doc); needs Manage Context |
| Isolate host / disable user / block IOC | C | none in Exabeam | use the sensor's pack |

The bundled script implements **no write calls**.

## Pagination and limits
- Search and case search: no cursor; `limit` caps rows (default 3000). Split by time window for large pulls.
- Context records: `limit` + `offset`.
- Rate limits: not published in the pages checked (`TODO-verify`). Back off on HTTP 429 (honour `Retry-After`).
- Hosted MCP: 150,000 calls/month, 1,000 records per call.

## Required permissions
API key needs a role with Search and Threat Center view access for reads; Threat Center manage for updates;
"Manage Context" for context-table writes (Exabeam Context Management APIs page). Exact role names `TODO-verify`.

## LogRhythm SIEM (self-hosted) — `TODO-verify`
The official LogRhythm REST reference is in the LogRhythm docs portal (login). Paths below are used by the
public Cortex XSOAR LogRhythmRestV2 integration and must be checked against your version before use. Auth is a
bearer token created in the Client Console (Third-Party Applications); base URL is your API gateway
(`https://<platform-manager>:8501/` by default: `TODO-verify`).

| Use | Path |
|---|---|
| Alarms list / get / events / summary | `GET lr-alarm-api/alarms/`, `lr-alarm-api/alarms/{id}`, `/events`, `/summary`, `/history` |
| Alarm comment | `POST lr-alarm-api/alarms/{id}/comment` (R*) |
| Cases | `GET/POST lr-case-api/cases`, `lr-case-api/cases/{id}`, `/evidence`, `/actions/changeStatus/` |
| Search | `POST lr-search-api/actions/search-task`, then `POST lr-search-api/actions/search-result` |
| Hosts, entities, users | `GET lr-admin-api/hosts`, `lr-admin-api/entities`, `lr-admin-api/users` |
| Lists (used for blocking via AIE/SmartResponse) | `GET lr-admin-api/lists`, `lr-admin-api/lists/{id}/items` (writes are tier C) |

The script does not cover LogRhythm because these paths could not be confirmed in public official docs.
