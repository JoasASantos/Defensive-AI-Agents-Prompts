# ServiceNow Table API reference for SecOps (for the agent)

Docs: Table API https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html ·
TISC API (Threat Intelligence Security Center) https://www.servicenow.com/docs/r/api-reference/rest-apis/tisc-api.html ·
SIR roles https://www.servicenow.com/docs/r/EWrRf5nZrig8aC6lvNhE7Q/acidkT3kqsXKUtHiULXsIA. Checked 2026-12.

Security Incident Response has no separate public "SIR REST API" that we could confirm; SIR records are read and
written through the generic **Table API** on the SIR tables. Table names below are the common defaults: confirm them
in `sys_db_object` on your instance (they vary by plugin version).

## Auth
- Base URL: `https://<instance>.service-now.com` (one URL per instance; no regional API hosts). Env `SN_INSTANCE_URL`.
- **Basic auth** for an integration user (`SN_USERNAME` / `SN_PASSWORD`), ideally marked *Web service access only*.
- **OAuth 2.0**: register an OAuth API endpoint (Application Registry), obtain a token from `POST /oauth_token.do`
  (`grant_type=password` or `client_credentials` where enabled: TODO-verify for your release), send
  `Authorization: Bearer <token>`. The script accepts a pre-obtained token in `SN_ACCESS_TOKEN`; it does not mint tokens.
- Separate writer credential: `SN_RESPONSE_USERNAME` / `SN_RESPONSE_PASSWORD` or `SN_RESPONSE_ACCESS_TOKEN`.
- Headers: `Accept: application/json`, `Content-Type: application/json` on writes.

## Roles (least privilege)
| Use | Role | Status |
|---|---|---|
| Read SIR | `sn_si.read` (security read) | listed in SIR role docs; that it alone suffices for REST read is a community answer: TODO-verify |
| Analyst writes (work notes, state) | `sn_si.analyst` | listed in SIR role docs |
| Table API access | `snc_platform_rest_api_access` where the REST access policy requires it | community answer: TODO-verify |
| CMDB / user read | read ACLs on `cmdb_ci*`, `sys_user` (custom role) | instance-specific |
| TISC observables push | `sn_sec_tisc.api_obs_write_access` | official TISC docs; not used by the agent |
Never give the agent `admin`, `security_admin`, `sn_si.admin` or `sn_mcp_server.admin`.

## Read endpoints (Table API, confirmed)
| Use case | Method + path | Notes |
|---|---|---|
| List / search records | `GET /api/now/table/{table}` | `sysparm_query`, `sysparm_fields`, `sysparm_limit`, `sysparm_offset`, `sysparm_display_value` (`true`/`false`/`all`), `sysparm_exclude_reference_link`, `sysparm_no_count` |
| Get one record | `GET /api/now/table/{table}/{sys_id}` | |
| Security incidents | `{table}` = `sn_si_incident` | SIR numbers `SIR…` |
| Response tasks | `sn_si_task` | `parent=<incident sys_id>` (TODO-verify field on your release) |
| Observables | `sn_ti_observable` and the M2M to incidents | names TODO-verify (SIR / TISC versions differ) |
| ITSM incidents | `incident` | `INC…` |
| Work notes / comments | `sys_journal_field` | `element_id=<record sys_id>`, `element` = `work_notes` / `comments` |
| CMDB | `cmdb_ci` (or a subclass such as `cmdb_ci_computer`, `cmdb_ci_server`) | `name=`, `ip_address=` |
| CI relationships | `cmdb_rel_ci` | `parent=` / `child=` sys_ids |
| Users | `sys_user` | `user_name=`, `email=` |
| Groups | `sys_user_group`, `sys_user_grmember` | assignment group resolution |
| Choice values | `sys_choice` | `name=sn_si_incident^element=state` |
| Vulnerable items (VR) | `sn_vul_vulnerable_item` | only with Vulnerability Response: TODO-verify |
| Aggregates (counts) | `GET /api/now/stats/{table}` | Aggregate API: `sysparm_count=true`, `sysparm_group_by` (TODO-verify for your release) |

## Write endpoints
| Action | Method + path | Tier |
|---|---|---|
| Create security incident | `POST /api/now/table/sn_si_incident` | R* (case write) |
| Update fields / state / add work note | `PATCH /api/now/table/{table}/{sys_id}` body `{"work_notes": "..."}` | R* (closing needs a human) |
| Delete record | `DELETE /api/now/table/{table}/{sys_id}` | **D**: never from the agent |
| Containment (isolate host, block IOC, disable user) | No Table API endpoint: SIR runs these through Flow Designer / IntegrationHub spokes configured in the instance | **C**: TODO-verify per spoke; use the control-plane pack instead |
| Push observables to TISC | `POST /api/sn_sec_tisc/threat_intel_data/add_observables` | not used by the agent; default limit 100 requests/hour |

## Pagination
`sysparm_limit` (page size; keep it ≤ 1000, the server default is 10000) + `sysparm_offset`. Responses carry
`X-Total-Count` and a `Link` header with `rel="next"`. Stop when a page is shorter than the limit or there is no
`next`. Add a stable `ORDERBY` to the query so pages do not shift. Use `sysparm_fields` to keep responses small.

## Rate limits
Configured per instance (System Web Services → REST API Rate Limiting). Exceeding a rule returns **HTTP 429**,
usually with `Retry-After`; the script backs off on 429/502/503. Semaphore exhaustion on busy instances can also
return 429/503. Long queries time out (transaction quota): narrow the time window.

## curl examples
```bash
# Active security incidents created in the last 24 h
curl -s -u "$SN_USERNAME:$SN_PASSWORD" -H "Accept: application/json" -G \
  "$SN_INSTANCE_URL/api/now/table/sn_si_incident" \
  --data-urlencode 'sysparm_query=active=true^sys_created_on>=javascript:gs.hoursAgoStart(24)^ORDERBYDESCsys_created_on' \
  --data-urlencode 'sysparm_fields=sys_id,number,short_description,state,priority,assignment_group,cmdb_ci' \
  --data-urlencode 'sysparm_display_value=all' --data-urlencode 'sysparm_limit=100'

# CMDB lookup
curl -s -H "Authorization: Bearer $SN_ACCESS_TOKEN" -H "Accept: application/json" -G \
  "$SN_INSTANCE_URL/api/now/table/cmdb_ci" --data-urlencode 'sysparm_query=name=WS-0142' \
  --data-urlencode 'sysparm_fields=name,sys_class_name,owned_by,support_group,business_criticality,environment'

# Work note (R*, writer credential, after approval of the text)
curl -s -X PATCH -u "$SN_RESPONSE_USERNAME:$SN_RESPONSE_PASSWORD" -H "Content-Type: application/json" \
  "$SN_INSTANCE_URL/api/now/table/sn_si_incident/<sys_id>" -d '{"work_notes":"Host isolated 2026-12-20T10:02Z"}'
```

## Script
`scripts/servicenow_secops_api.py` (stdlib only, not tested against a live instance): `incidents`, `incident`,
`journal`, `user`, `ci`, `table` (read); `work-note` (R*, dry run unless `--execute --confirm <sys_id>`).
It does not create, close or delete records and triggers no containment.
