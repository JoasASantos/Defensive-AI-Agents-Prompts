# TheHive query cookbook (`POST /api/v1/query`)

TheHive has no text query language over the API: you send a JSON **chain**. Field names: `title`,
`severity` (1 low, 2 medium, 3 high, 4 critical), `tlp`, `pap`, `stage` (`New`, `InProgress`, `Closed`),
`status` (custom status value), `assignee`, `tags`, `_createdAt`/`_updatedAt` (epoch ms), `data`/`dataType`
on observables, `ioc`, `sighted`. Check custom fields with `GET /api/v1/describe/_all`.

All examples are the value of `"query"`; add `{"_name":"page","from":0,"to":100}` at the end.

1. Open cases by severity (queue view):
   `[{"_name":"listCase"},{"_name":"filter","_and":[{"_ne":{"_field":"stage","_value":"Closed"}},{"_gte":{"_field":"severity","_value":3}}]},{"_name":"sort","_fields":[{"severity":"desc"},{"_createdAt":"asc"}]}]`
2. New alerts in the last 24 h (epoch ms): `[{"_name":"listAlert"},{"_name":"filter","_gte":{"_field":"_createdAt","_value":<now-86400000>}},{"_name":"sort","_fields":[{"_createdAt":"desc"}]}]`
3. Unassigned open cases: `[{"_name":"listCase"},{"_name":"filter","_and":[{"_ne":{"_field":"stage","_value":"Closed"}},{"_not":{"_has":"assignee"}}]}]` (`_has` form TODO-verify)
4. Everything for one case: `[{"_name":"getCase","idOrName":"~1234"},{"_name":"observables"}]`, then `tasks`, `procedures`, `comments`.
5. Where else did an IOC appear: `[{"_name":"listObservable"},{"_name":"filter","_eq":{"_field":"data","_value":"evil.example"}}]` then traverse `case` / `alert`.
6. Similar cases sharing observables: `[{"_name":"getCase","idOrName":"~1234"},{"_name":"similarCasesLight"}]`
7. Alerts from one source (feeder): `[{"_name":"listAlert"},{"_name":"filter","_eq":{"_field":"source","_value":"Splunk"}}]`
8. Observables flagged as IOC this week: `[{"_name":"listObservable"},{"_name":"filter","_and":[{"_eq":{"_field":"ioc","_value":true}},{"_gte":{"_field":"_createdAt","_value":<now-7d>}}]}]`
9. Cases with a tag: `[{"_name":"listCase"},{"_name":"filter","_eq":{"_field":"tags","_value":"ransomware"}}]`
10. Waiting tasks (who is blocked): `[{"_name":"waitingTasks"}]`; my tasks: `[{"_name":"myTasks"}]`
11. Closed cases last 30 d for metrics: `[{"_name":"listCase"},{"_name":"filter","_and":[{"_eq":{"_field":"stage","_value":"Closed"}},{"_gte":{"_field":"_updatedAt","_value":<now-30d>}}]},{"_name":"count"}]`
12. Cortex jobs on an observable: `[{"_name":"getObservable","idOrName":"~555"},{"_name":"jobs"}]` (`getObservable` param name TODO-verify)
13. Responder executions on a case: `[{"_name":"getCase","idOrName":"~1234"},{"_name":"actions"}]`
14. Title search: `[{"_name":"listCase"},{"_name":"filter","_like":{"_field":"title","_value":"*phish*"}}]`

## Dashboards

TheHive dashboards (Dashboards > New) use the same fields: counters (open cases by severity), donut
(cases by `resolutionStatus`), line (alerts per day by `source`), table (oldest open cases). Metrics like
MTTR come from `_createdAt` vs `endDate` on closed cases (`endDate` field name TODO-verify).
