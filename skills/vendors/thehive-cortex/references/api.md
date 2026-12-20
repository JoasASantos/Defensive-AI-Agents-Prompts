# TheHive 5/6 and Cortex API reference (blue-team subset)

Sources (checked 2026-12):
- TheHive OpenAPI: https://docs.strangebee.com/thehive/api-docs/ (spec `https://docs.strangebee.com/thehive/api-docs/docs.yaml`)
- Cortex API guide: https://docs.strangebee.com/cortex/api/api-guide/

## Auth and base URL

- TheHive: `Authorization: Bearer <api_key>` (Basic also supported). Add `X-Organisation: <org>` when the user
  belongs to several organisations. Keys: `POST /api/v1/user/{userId}/key/renew` or user settings.
- Cortex: `Authorization: Bearer <api_key>`, default port 9001. Basic auth is disabled by default.
- Base URL: your own deployment (`https://thehive.example.org`); no regional clouds.
- Rate limits: none documented; StrangeBee recommends rate limiting at the reverse proxy. Script backs off on 429/502/503.

## Query API (TheHive read workhorse)

`POST /api/v1/query` with `{"query": [ ...chain... ], "excludeFields": [...]}`. Chain = source operation, then
traversals, `filter`, `sort`, `page`.

- Sources: `listCase`, `getCase` (`idOrName`), `listAlert`, `getAlert`, `listObservable`, `getObservable`, `listTask`,
  `listLog`, `listComment`, `listProcedure`, `listJob`, `listAction`, `listAuditFromObject` (`id`).
- Traversals from a case: `observables`, `tasks`, `alerts`, `procedures`, `comments`, `allComments`, `timeline`,
  `actions`, `similarCasesLight`, `similarAlertsLight`. From an alert: `observables`, `case`, `similarCasesLight`.
  From an observable: `case`, `alert`, `similar`, `jobs`, `actions`. From a task: `logs`.
- Filter operators: `_eq`, `_ne`, `_gt`, `_gte`, `_lt`, `_lte`, `_between`, `_in`, `_like`, `_match`, `_contains`,
  `_has`, `_and`, `_or`, `_not`, `_any`, `_id`. Each takes `{"_field": "...", "_value": ...}`.
- Sort: `{"_name":"sort","_fields":[{"_createdAt":"desc"}]}`.
- Page: `{"_name":"page","from":0,"to":50,"extraData":["total"]}`; count with `{"_name":"count"}`.
- `getAlert` parameter name: `idOrName` assumed by analogy with `getCase` (TODO-verify).

## Read endpoints

| Use | Method + path |
|---|---|
| Query anything | `POST /api/v1/query` |
| Get case | `GET /api/v1/case/{idOrName}` |
| Case timeline | `GET /api/v1/case/{caseId}/timeline` |
| Case links | `GET /api/v1/case/{caseId}/links` |
| Get alert | `GET /api/v1/alert/{alertId}` |
| Get observable | `GET /api/v1/observable/{observableId}` |
| Get task | `GET /api/v1/task/{taskId}` |
| MITRE patterns of a case | `GET /api/v1/pattern/case/{caseId}` |
| Export | `GET /api/v1/export`, `GET /api/v1/case/{caseId}/export` |
| Cortex analyzers (via TheHive) | `GET /api/v1/connector/cortex/analyzer`, `/analyzer/type/{dataType}`, `/analyzer/{analyzerId}` |
| Cortex job (via TheHive) | `GET /api/v1/connector/cortex/job/{jobId}` |
| Responders available | `GET /api/v1/connector/cortex/responders/{entityType}`, `GET /api/v1/connector/cortex/responder/{entityType}/{entityId}` |
| Responder executions | `GET /api/v1/responder-execution/{scope}/{rootId}` |
| Status | `GET /api/v1/status` |

Cortex direct:

| Use | Method + path |
|---|---|
| List analyzers | `GET /api/analyzer`; search `POST /api/analyzer/_search` |
| Analyzers per data type | `GET /api/analyzer/type/{DATA_TYPE}` |
| Job / report / wait | `GET /api/job/{id}`, `GET /api/job/{id}/report`, `GET /api/job/{id}/waitreport?atMost=1minute` |
| Job artifacts | `GET /api/job/{id}/artifacts` |
| Search jobs | `POST /api/job/_search?range=0-100` |

## Write endpoints (tier R*: case state only)

| Use | Method + path | Permission |
|---|---|---|
| Create case | `POST /api/v1/case` | manageCase |
| Update case (status, severity, assignee, tags) | `PATCH /api/v1/case/{idOrName}` | manageCase |
| Promote alert to case | `POST /api/v1/alert/{alertId}/case` | manageAlert |
| Merge alert into case | `POST /api/v1/alert/{alertId}/merge/{caseId}` | manageAlert |
| Update alert | `PATCH /api/v1/alert/{alertId}` | manageAlert |
| Comment on case / alert | `POST /api/v1/case/{caseId}/comment`, `POST /api/v1/alert/{alertId}/comment` | manageComment |
| Add observable | `POST /api/v1/case/{caseId}/observable` | manageObservable |
| Add task / task log | `POST /api/v1/case/{caseId}/task`, `POST /api/v1/task/{taskId}/log` | manageTask |
| Add TTP | `POST /api/v1/case/{caseId}/procedure` | manageProcedure |

## Enrichment and response (gated)

| Use | Method + path | Tier | Permission |
|---|---|---|---|
| Run analyzer on observable (TheHive) | `POST /api/v1/connector/cortex/job` body `{"analyzerId","cortexId","artifactId"}` | E | manageAnalyse |
| Run analyzer (Cortex direct) | `POST /api/analyzer/{ANALYZER_ID}/run` body `{"data","dataType","tlp","message"}` (body fields: TODO-verify against your Cortex version) | E | Cortex `analyze` |
| Run responder | `POST /api/v1/connector/cortex/action` body `{"responderId","cortexId","objectType","objectId","parameters"}` | C | manageAction |
| Delete case / alert / observable | `DELETE /api/v1/case/{idOrName}`, `DELETE /api/v1/alert/{alertId}`, `POST /api/v1/alert/delete/_bulk`, `DELETE /api/v1/observable/{id}` | D | manageCase/manageAlert |
| Merge cases | `POST /api/v1/case/_merge/{ids}` | D (hard to undo) | manageCase |

Responder actions are async: response `status: Waiting`; poll the query API with `getAction`.

## curl

```bash
H=(-H "Authorization: Bearer ${THEHIVE_API_KEY}" -H "Content-Type: application/json")

# Open high/critical cases, newest first, with total
curl -s "${H[@]}" -X POST "${THEHIVE_URL}/api/v1/query" -d '{"query":[{"_name":"listCase"},
 {"_name":"filter","_and":[{"_gte":{"_field":"severity","_value":3}},{"_ne":{"_field":"stage","_value":"Closed"}}]},
 {"_name":"sort","_fields":[{"_createdAt":"desc"}]},{"_name":"page","from":0,"to":50,"extraData":["total"]}]}'

# Where else was this IP seen?
curl -s "${H[@]}" -X POST "${THEHIVE_URL}/api/v1/query" -d '{"query":[{"_name":"listObservable"},
 {"_name":"filter","_eq":{"_field":"data","_value":"203.0.113.7"}},{"_name":"page","from":0,"to":100}]}'

# Cortex report
curl -s -H "Authorization: Bearer ${CORTEX_API_KEY}" "${CORTEX_URL}/api/job/JOB_ID/waitreport?atMost=1minute"

# Tier C (after approval): run a responder on an observable
curl -s "${H[@]}" -X POST "${THEHIVE_URL}/api/v1/connector/cortex/action" \
  -d '{"responderId":"<id>","cortexId":"Cortex1","objectType":"observable","objectId":"~123"}'
```

## Script

`scripts/thehive_cortex_api.py`: `cases`, `case`, `alerts`, `alert`, `observable`, `analyzers`, `job`,
`cortex-analyzers`, `cortex-job` (read); `analyze` (E) and `respond` (C) are dry-run unless `--execute --confirm <target>`.
