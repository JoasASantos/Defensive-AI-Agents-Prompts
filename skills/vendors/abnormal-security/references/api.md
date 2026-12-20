# Abnormal Security REST API reference (blue-team subset)

Sources (checked 2026-12):
- Official OpenAPI spec v1.4.3: https://app.swaggerhub.com/apis-docs/abnormal-security/abx/1.4.3
  (machine-readable: https://api.swaggerhub.com/apis/abnormal-security/abx/1.4.3). Every path below was confirmed there.
- Portal docs (login required): Abnormal portal → Settings → Integrations → Abnormal REST API.

## Authentication
- `Authorization: Bearer <token>` (spec security scheme `BearerAuth`, HTTP bearer). Generate the token in the portal
  (Settings → Integrations → Abnormal REST API). The token inherits the creating account's role; per-token
  scopes are not documented (`TODO-verify`). Use **two tokens**: read (`ABNORMAL_API_TOKEN`) and response
  (`ABNORMAL_RESPONSE_API_TOKEN`), and keep the response token out of the MCP server config.
- Optional header `Mock-Data: True` returns vendor test data on most endpoints (script flag `--mock`).

## Base URLs
| Region | URL | Source |
|---|---|---|
| US (default) | `https://api.abnormalplatform.com/v1` | OpenAPI `servers` |
| EU | `https://eu.rest.abnormalsecurity.com/v1` | OpenAPI `servers` |
| FedRAMP / US Gov | `https://rest.abnormalsecurity.us/v1` | GregDog MCP README only: `TODO-verify` |

## Read endpoints (tier R)
| Use | Method + path | Key params | Response key |
|---|---|---|---|
| List threats (IDs) | `GET /threats` | `filter=receivedTime gte <iso> lte <iso>` (or `latestTimeRemediated`), `source` (all/attacks/borderline/spam), `sender`, `recipient`, `subject`, `attackType`, `attackVector`, `attackStrategy`, `impersonatedParty`, `pageSize`, `pageNumber` | `threats[].threatId` |
| Threat details (messages) | `GET /threats/{threat_id}` | `pageSize`, `pageNumber` | `messages[]` |
| Threat links / attachments | `GET /threats/{threat_id}/links`, `/attachments` | | |
| Remediation action status | `GET /threats/{threat_id}/actions/{action_id}` | | |
| Threat export | `GET /threats_export/csv` | `filter`, `source` | CSV |
| Search all mail | `POST /search` | query `pageNumber`, `pageSize`; body `{"source":"abnormal"\|"quarantine","filters":{start_time,end_time,subject,sender_email,sender_name,recipient_email,recipient_name,attachment_name,attachment_md5_hash,internet_message_id,body_link,sender_ip,judgement,...}}` | `results[]` |
| Search activity log | `GET /search/activities`, `/search/activities/{id}/status` | | |
| Message remediation history | `GET /messages/{message_id}/remediation_history` | | |
| Message EML / attachment (sensitive) | `GET /messages/{message_id}/download`, `/messages/{id}/attachment/{name}[/download]`, `GET /search/messages/{id}/eml` | | raw content |
| ATO cases | `GET /cases` | `filter=lastModifiedTime gte <iso>` | `cases[]` |
| Case details / analysis | `GET /cases/{case_id}`, `GET /cases/{case_id}/analysis`, `GET /cases/{case_id}/actions/{action_id}` | | |
| AI Security Mailbox campaigns | `GET /abusecampaigns`, `/abusecampaigns/{id}`; `GET /abuse_mailbox/not_analyzed` | `filter=lastReportedTime\|receivedTime gte ...` | `campaigns[]` |
| Vendors / vendor cases | `GET /vendors`, `/vendors/{domain}/details`, `/vendors/{domain}/activity`, `GET /vendor-cases`, `/vendor-cases/{id}` | vendor-cases `filter=firstObservedTime\|lastModifiedTime gte ...` | `vendorCases[]` |
| Employee profile / Genome / logins | `GET /employee/{email}`, `/employee/{email}/identity`, `/employee/{email}/logins` | | logins: last 30 days (CSV per README `TODO-verify`) |
| URL rewrite clicks | `GET /url-rewrite/clicked-events` | `start`, `end` (Unix epoch), `recipient`, `event_type` (Click/Clickthrough), `limit` (max 100), `offset` | `data[]`, `metadata.pagination.nextOffset` |
| Portal audit log | `GET /auditlogs` | `filter=timestamp gte ...`, `action`, `category`, `status`, `sourceIp` (90 days max) | `auditLogs[]` |
| Detection 360 reports | `GET /detection360/reports` | `inquiry_type`, `start`, `end`, `status` | |
| Dashboards | `GET /aggregations/*` (attack_frequency, dashboard_summary, most_impersonated_employee, ...) | `filter`, `source` | |

## Response endpoints (approval required)
| Action | Method + path | Body | Tier |
|---|---|---|---|
| Remediate / unremediate a threat | `POST /threats/{threat_id}` | `{"action":"remediate"}` or `{"action":"unremediate"}` → `action_id`, `status_url` | **D** (`email.purge`; unremediate is the rollback) |
| Remediate messages from search | `POST /search/remediate` | `{"action":"delete"\|"move_to_inbox","source":"abnormal"\|"quarantine","remediation_reason":"false_negative"\|"unsolicited"\|"other"\|"groups_remediation"\|"quarantine_release","messages":[...]}` or `"remediate_all":true,"search_filters":{...}` | **D** (delete; `remediate_all` is bulk: never automate) |
| Case action | `POST /cases/{case_id}` | `{"action":"action_required"\|"acknowledge_resolved"\|"acknowledge_in_progress"\|"acknowledge_not_an_attack"}` | R* (`case.update`) |
| Submit misclassification | `POST /detection360/reports` | see spec | R* |

Not in API v1: sender/domain block list (`email.block_sender` stays manual), disabling the mailbox account (use the IdP).
Remediation is asynchronous: poll `GET /threats/{id}/actions/{action_id}` (or `/cases/{id}/actions/{action_id}`).

## Pagination
- `pageSize` + `pageNumber`; follow `nextPageNumber` until it is absent (threats, cases, campaigns, vendor-cases, auditlogs, search, threat messages).
- `GET /threats` and `GET /cases` **without** `filter` return a fixed top list with no paging: always send `filter`.
- Clicks: `limit`/`offset`, next offset in `metadata.pagination.nextOffset`.

## Rate limits
The spec documents HTTP 429 "Rate limit exceeded, please try again later" but no numeric limits (`TODO-verify`).
The script retries 429/5xx honoring `Retry-After`, else exponential backoff (max 60 s).

## curl examples
```bash
B=${ABNORMAL_BASE_URL:-https://api.abnormalplatform.com/v1}
# Threats received in a window
curl -sG "$B/threats" -H "Authorization: Bearer $ABNORMAL_API_TOKEN" \
  --data-urlencode 'filter=receivedTime gte 2026-12-19T00:00:00Z lte 2026-12-20T00:00:00Z' --data-urlencode 'pageSize=100'
# Messages of one threat
curl -s "$B/threats/184712ab-6d8b-47b3-89d3-a314efef79e2" -H "Authorization: Bearer $ABNORMAL_API_TOKEN"
# Search all mail from a sender
curl -s -X POST "$B/search?pageSize=100&pageNumber=1" -H "Authorization: Bearer $ABNORMAL_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source":"abnormal","filters":{"start_time":"2026-12-13T00:00:00Z","end_time":"2026-12-20T00:00:00Z","sender_email":"billing@vendor-lookalike.example"}}'
# Test data only
curl -s "$B/cases" -H "Authorization: Bearer $ABNORMAL_API_TOKEN" -H "Mock-Data: True"
# Tier D, after approval: remediate a threat (response token), then poll the action
curl -s -X POST "$B/threats/<threatId>" -H "Authorization: Bearer $ABNORMAL_RESPONSE_API_TOKEN" \
  -H "Content-Type: application/json" -d '{"action":"remediate"}'
```
