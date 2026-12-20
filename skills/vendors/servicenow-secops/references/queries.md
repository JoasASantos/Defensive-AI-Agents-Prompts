# ServiceNow encoded-query cookbook (Table API `sysparm_query`)

Syntax: `field<op>value` joined by `^` (AND), `^OR` (OR on the next condition), `^NQ` (new query, OR between groups),
dot-walk on references (`cmdb_ci.name`), `ORDERBY<field>` / `ORDERBYDESC<field>`. Values for choice fields
(`state`, `priority`, `severity`) are the stored **values**, not labels: read them from `sys_choice` first
(query 15). `javascript:gs.*` date helpers may be blocked by query-security settings; then use literal
timestamps `'2026-12-19 00:00:00'` (instance time zone: TODO-verify per instance).

Run with MCP `list_records` (table + query), the script
(`servicenow_secops_api.py table <table> --query '<q>'`), or paste into a list view URL
`https://<instance>.service-now.com/<table>_list.do?sysparm_query=<url-encoded q>`.

| # | Question | Table | Encoded query |
|---|---|---|---|
| 1 | Active security incidents opened in the last 24 h | `sn_si_incident` | `active=true^sys_created_on>=javascript:gs.hoursAgoStart(24)^ORDERBYDESCsys_created_on` |
| 2 | Open critical/high SIRs | `sn_si_incident` | `active=true^priorityIN1,2^ORDERBYpriority` |
| 3 | Existing SIR for a host (dedupe) | `sn_si_incident` | `active=true^cmdb_ci.name=WS-0142^ORshort_descriptionLIKEWS-0142` |
| 4 | Existing SIR mentioning an IOC or alert ID | `sn_si_incident` | `sys_created_on>=javascript:gs.daysAgoStart(14)^short_descriptionLIKE203.0.113.10^ORdescriptionLIKE203.0.113.10` |
| 5 | SIRs for an affected user | `sn_si_incident` | `affected_user.user_name=jdoe^ORcaller_id.user_name=jdoe` (field names TODO-verify) |
| 6 | Unassigned active SIRs (queue hygiene) | `sn_si_incident` | `active=true^assigned_toISEMPTY^ORDERBYsys_created_on` |
| 7 | SIRs not updated for 3 days (stale) | `sn_si_incident` | `active=true^sys_updated_on<javascript:gs.daysAgoStart(3)` |
| 8 | Response tasks of one SIR | `sn_si_task` | `parent=<incident sys_id>^ORDERBYnumber` |
| 9 | Work notes and comments of a record | `sys_journal_field` | `element_id=<sys_id>^elementINwork_notes,comments^ORDERBYsys_created_on` |
| 10 | Closed this month (metrics: MTTR input) | `sn_si_incident` | `closed_at>=javascript:gs.beginningOfThisMonth()^active=false` |
| 11 | CI by name or IP | `cmdb_ci` | `name=WS-0142^ORip_address=10.0.0.5^ORfqdnSTARTSWITHws-0142` |
| 12 | Crown-jewel / most-critical production servers | `cmdb_ci_server` | `business_criticality=1 - most critical^environment=Production^operational_status=1` (values TODO-verify) |
| 13 | User context | `sys_user` | `user_name=jdoe^ORemail=jdoe@example.com` |
| 14 | Members of an assignment group | `sys_user_grmember` | `group.name=SOC L2` |
| 15 | Valid state values for SIR | `sys_choice` | `name=sn_si_incident^element=state^inactive=false` |
| 16 | ITSM incidents reported for a host (user-reported symptoms) | `incident` | `cmdb_ci.name=WS-0142^sys_created_on>=javascript:gs.daysAgoStart(7)` |
| 17 | Open vulnerable items on a CI (VR installed) | `sn_vul_vulnerable_item` | `active=true^cmdb_ci.name=WS-0142^ORDERBYDESCrisk_score` (table/fields TODO-verify) |

Tips:
- Build the filter in the UI list view, then right-click the breadcrumb → **Copy query** to get exact field names.
- `LIKE` is a contains match and is slow on large tables; always add a time bound.
- `sysparm_display_value=all` returns `{"value","display_value"}` for references and choices; compare on `value`.
- Counting for dashboards: use the Aggregate API (`/api/now/stats/{table}?sysparm_query=...&sysparm_count=true`,
  TODO-verify) rather than paging every record.
