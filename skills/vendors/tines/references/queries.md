# Tines case search cookbook (v3 JSON filter)

Body for `POST /api/v3/cases/search`: `{"filter": <below>, "sort": [...], "page": {"size": 50}, "include_total": true}`.
Operators per field are in `references/api.md`. Date values: ISO 8601 assumed (TODO-verify); `IN_THE_LAST`
value format TODO-verify.

1. Open high/critical cases:
   `{"op":"AND","nodes":[{"field":"status","operator":"IS","value":"open"},{"field":"priority","operator":"IS_ANY_OF","value":["high","critical"]}]}`
2. Unassigned open cases: `{"op":"AND","nodes":[{"field":"status","operator":"IS","value":"open"},{"field":"assignee","operator":"IS_EMPTY"}]}`
3. Created after a time: `{"field":"created_at","operator":"AFTER","value":"2026-12-19T00:00:00Z"}`
4. Free-text (host, user, IOC): `{"field":"search","operator":"CONTAINS_ALL","value":"WS-0142"}`
5. Cases with a tag: `{"field":"tag","operator":"IS_ANY_OF","value":["phishing"]}`
6. Cases holding a record value (IOC stored as a record): `{"field":"record.value","operator":"IS","value":"evil.example"}`
7. Open tasks for an analyst: `{"op":"NESTED","path":"task","filter":{"op":"AND","nodes":[{"field":"assignee","operator":"IS","value":"analyst@example.com"},{"field":"completed","operator":"IS","value":false}]}}`
8. SLA breached: `{"field":"recorded_sla_status","operator":"IS_ANY_OF","value":["breached"]}` (value TODO-verify)
9. Closed in a window (metrics): `{"op":"AND","nodes":[{"field":"status","operator":"IS","value":"closed"},{"field":"resolved_at","operator":"BETWEEN","value":["2026-12-01T00:00:00Z","2026-12-31T23:59:59Z"]}]}`
10. Custom case field (e.g. verdict): `{"field":"case_field","key":"verdict","operator":"IS","value":"true_positive"}` (key = your field name)
11. Comments mentioning a phrase: `{"field":"comment.text","operator":"CONTAINS_PHRASE","value":"false positive"}`
12. Cases for one team: `{"field":"team","operator":"IS","value":<team_id>}`

Sort examples: `[{"field":"priority","direction":"DESC"},{"field":"opened_at","direction":"ASC"}]` (oldest
critical first, for queue hygiene).

## Stories and events
- Stories with problems: `GET /api/v1/stories?order=NOT_WORKING_ACTIONS_COUNT_DESC` (broken automation).
- Pending runs: `GET /api/v1/stories?order=PENDING_ACTION_RUNS_COUNT_DESC`.
- Recent events after an ID: `GET /api/v1/events?since_id=<id>` (event payloads are untrusted).

## Dashboards
Tines has a Reporting API and dashboards (`/api/.../reporting`, `/dashboards`; paths TODO-verify). For SOC
metrics from cases, pull with queries 1, 2, 8, 9 and compute MTTA (`opened_at`→first assignee activity) and
MTTR (`opened_at`→`resolved_at`).
