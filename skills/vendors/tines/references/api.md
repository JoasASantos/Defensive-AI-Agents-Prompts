# Tines REST API reference (blue-team subset)

Source: https://www.tines.com/api/ (pages: authentication, api-rate-limits, cases/search, cases/get,
cases/create, cases/update, cases/activities/list, cases/comments/create, stories/list, events/list,
audit-logs/list). Checked: 2026-12.

## Auth and base URL

- Header `Authorization: Bearer <api_key>` (the authentication page also mentions `X-User-Token`).
- Base URL: `https://<tenant-domain>` (Tines Cloud `https://<tenant>.tines.com`, or self-hosted URL).
- Keys are personal or service keys scoped to teams; audit logs need a tenant-admin key.

## Rate limits

Per minute, per IP and tenant: most APIs 2500; `actions` 100; `admin/users` 500; `audit_logs` 1000;
`records` 400; `records_query` 200. Duration budget: requests > 5 s count their duration against 180 s per
30 s window (separate budgets for case reads, case writes and others). 429 bodies: "Too many requests..." or
"Slow requests detected"; both send `Retry-After`.

## Read endpoints

| Use | Method + path | Pagination |
|---|---|---|
| Search cases (v3, Cloud only) | `POST /api/v3/cases/search` body `{filter, sort, page:{size<=50, token}, include_total, timezone}` | cursor: `next_page_token` → `page.token` |
| List cases (v2, deprecated; self-hosted) | `GET /api/v2/cases?filters[status]=OPEN&per_page=..&page=..` | `meta.next_page_number`, `per_page` max 500 |
| Get case | `GET /api/v2/cases/{case_id}` | nested `*_meta` for activities, records, blocks, linked_cases |
| Case activities | `GET /api/v2/cases/{case_id}/activities` | page-number |
| List stories | `GET /api/v1/stories` (`team_id`, `folder_id`, `search`, `tags`, `filter`, `order`) | page-number, `meta` |
| List events | `GET /api/v1/events` (`since_id`, `until_id`, ...) | page-number |
| List audit logs | `GET /api/v1/audit_logs` | page-number; tenant admin |

v3 filter fields: `search`, `name`, `description`, `status` (IS), `sub_status`, `priority`, `case_id`, `team`,
`created_at`/`updated_at`/`opened_at`/`resolved_at` (BEFORE, AFTER, BETWEEN, IN_THE_LAST), `tag`,
`assignee`, `author`, `sla`, `recorded_sla_status`, `metadata`, `case_field` (with `key`), and nested
`comment.*`, `note.*`, `task.*`, `record.value`. Groups: `{"op":"AND|OR|NOT","nodes":[...]}`, `NESTED` with
`path`. Up to 4 levels / 50 nodes. Value format for date operators: TODO-verify (script sends ISO 8601).

## Write endpoints (R*: case state)

| Use | Method + path | Body |
|---|---|---|
| Create case | `POST /api/v2/cases` | `team_id`, `name`, optional `template_id`, `description`, `priority`, ... |
| Update case | `PUT /api/v2/cases/{case_id}` | `name`, `description`, `priority` (critical/high/medium/low/info), `status` (open/closed), `sub_status_id`, `access_*` |
| Comment | `POST /api/v2/cases/{case_id}/comments` | `value` (markdown, `<@user-ID>` mentions), optional `author_email` |

## Response actions (tier C)

Tines has no generic "isolate host" endpoint: actions run inside **stories** using the downstream product's
API. Agents should trigger them through:
- a **custom MCP server** built in Tines whose tools are approval-gated stories (preferred), or
- a story **Webhook** action URL (POST JSON) that starts the story; the story itself must include a human
  approval step (Tines prompt/page). Webhook URL format and secret handling: TODO-verify in your story.

## curl

```bash
H=(-H "Authorization: Bearer ${TINES_API_KEY}" -H "Content-Type: application/json")

# Open high/critical cases, newest first
curl -s "${H[@]}" -X POST "${TINES_TENANT_URL}/api/v3/cases/search" -d '{
  "filter":{"op":"AND","nodes":[{"field":"status","operator":"IS","value":"open"},
                                {"field":"priority","operator":"IS_ANY_OF","value":["high","critical"]}]},
  "sort":[{"field":"created_at","direction":"DESC"}],"page":{"size":50},"include_total":true}'

# Case and its activity log
curl -s "${H[@]}" "${TINES_TENANT_URL}/api/v2/cases/123"
curl -s "${H[@]}" "${TINES_TENANT_URL}/api/v2/cases/123/activities?per_page=100"

# Comment (R*, after showing the text to the analyst)
curl -s "${H[@]}" -X POST "${TINES_TENANT_URL}/api/v2/cases/123/comments" -d '{"value":"Triage summary ..."}'
```

## Script

`scripts/tines_api.py`: `cases` (v3, cursor), `case`, `activities`, `stories`, `events`, `audit-logs`
(read); `comment` gated with `--execute --confirm <case_id>`.
