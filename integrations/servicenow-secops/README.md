# ServiceNow SecOps integration pack

Products covered: **ServiceNow Security Operations – Security Incident Response (SIR)** (security incidents,
response tasks, observables) and **ITSM** (incident, change, CMDB, users) through the **Table API**. Used as
the case system (`case.*`), CMDB (`asset.lookup`) and HR/user context (`user.lookup`) by core skills.

## MCP servers (checked: 2026-12)

| Name | Type | URL | Transport | Auth | Notes |
|---|---|---|---|---|---|
| ServiceNow MCP Server Console (native, Zurich+) | official | https://www.servicenow.com/docs/r/zurich/intelligent-experiences/enable-ai-experiences/exploring-mcp-server-console.html | remote, stateless; endpoint `https://<instance>.service-now.com/sncapps/mcp-server/mcp/<server-name>` | OAuth inbound integration (client app in your instance) | Admin builds servers in **All > MCP Server Console** (role `sn_mcp_server.admin` or `admin`), choosing tools from a list or creating new ones; a preconfigured **Quickstart Server** has tools to look up and summarize incident and case records. Tool names depend on what you publish: `TODO-verify` with `/mcp`. May require Now Assist / AI entitlement (TODO-verify). |
| servicenow-mcp (echelon-ai-labs) | community | https://github.com/echelon-ai-labs/servicenow-mcp | stdio (`python -m servicenow_mcp.cli`) or SSE (`servicenow-mcp-sse`, :8080) | basic, OAuth, API key | ~307 stars, MIT, Python ≥ 3.11. Incident tools: `create_incident`, `update_incident`, `add_comment`, `resolve_incident`, `list_incidents`. `MCP_TOOL_PACKAGE` selects a tool subset (default `full`). ITSM `incident` table oriented, not SIR. |
| mcp-server-servicenow (jschuller) | community | https://github.com/jschuller/mcp-server-servicenow | stdio (`uvx mcp-server-servicenow`), Streamable HTTP | basic (username/password) | ~33 stars, MIT. Generic table tools: `list_records`, `get_record`, `create_record`, `update_record`, `delete_record`, `aggregate_records`, `list_ci`, `get_ci`, `get_ci_relationships`, `get_table_schema`, `get_current_user`, ... Works with any table incl. `sn_si_incident`. |
| mfa-servicenow-mcp | community | https://pypi.org/project/mfa-servicenow-mcp/ | TODO-verify | browser SSO/MFA or API key | not reviewed |

> **Community server warning:** review the code, pin a version (`uvx mcp-server-servicenow==<ver>`, or a git
> commit), run with a read-only integration user. `delete_record`, `create_record`, `update_record` work on
> **any table** the user can write: the ACLs of the integration user are the real guardrail.

**Recommended:** native MCP Server Console with a read-only server for analysts; or `mcp-server-servicenow`
with a read-only integration user; or the bundled stdlib script.

## Setup

```
SN_INSTANCE_URL=https://<instance>.service-now.com
SN_USERNAME / SN_PASSWORD     # read-only integration user (or SN_ACCESS_TOKEN for OAuth)
SN_RESPONSE_USERNAME / SN_RESPONSE_PASSWORD   # separate writer (work notes, state)
```

### Claude Code

```bash
# Native MCP Server Console (OAuth)
claude mcp add --transport http servicenow https://<instance>.service-now.com/sncapps/mcp-server/mcp/<server-name>
# Community (generic tables), pinned
claude mcp add servicenow-tables --env SERVICENOW_INSTANCE_URL=${SN_INSTANCE_URL} \
  --env SERVICENOW_USERNAME=${SN_USERNAME} --env SERVICENOW_PASSWORD=${SN_PASSWORD} -- uvx mcp-server-servicenow==<version>
```

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "servicenow": { "type": "remote", "url": "https://<instance>.service-now.com/sncapps/mcp-server/mcp/<server-name>", "enabled": true },
    "servicenow-tables": {
      "type": "local",
      "command": ["uvx", "mcp-server-servicenow==<version>"],
      "environment": { "SERVICENOW_INSTANCE_URL": "{env:SN_INSTANCE_URL}", "SERVICENOW_USERNAME": "{env:SN_USERNAME}", "SERVICENOW_PASSWORD": "{env:SN_PASSWORD}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.servicenow-tables]
command = "uvx"
args = ["mcp-server-servicenow==<version>"]
env = { SERVICENOW_INSTANCE_URL = "https://<instance>.service-now.com", SERVICENOW_USERNAME = "${SN_USERNAME}", SERVICENOW_PASSWORD = "${SN_PASSWORD}" }
```

## Least privilege

| Credential | Roles | Use |
|---|---|---|
| Read integration user (R) | SIR read role (`sn_si.read`, TODO-verify name in your release), `itil` read-only equivalent or custom role with read ACLs on `sn_si_incident`, `sn_si_task`, `incident`, `cmdb_ci`, `sys_user`, `sys_journal_field`; **web service access only** | search/read |
| Writer (R*) | `sn_si.analyst` (TODO-verify) limited to SIR tables | work notes, state, assignment |
| MCP Server admin | `sn_mcp_server.admin` | build servers only; not for the agent |

Restrict `sys_user` fields (no PII beyond need), and consider a separate user with `snc_read_only` role
for read-only accounts (role availability TODO-verify).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `case.search` | R | `list_records` (jschuller) / `list_incidents` (echelon, ITSM) / `GET /api/now/table/sn_si_incident` | encoded query |
| `case.get` | R | `get_record` / `GET /api/now/table/sn_si_incident/{sys_id}` + `sys_journal_field` | |
| `case.create` | R* | `create_record` / `create_incident` / `POST /api/now/table/sn_si_incident` | |
| `case.update`, `case.comment` | R* | `update_record` / `update_incident`, `add_comment` / `PATCH /api/now/table/{table}/{sys_id}` (`work_notes`) | |
| `asset.lookup` | R | `list_ci`, `get_ci` / `GET /api/now/table/cmdb_ci` | owner, criticality, support group |
| `user.lookup` | R | `get_record` on `sys_user` / `GET /api/now/table/sys_user` | HR context: department, manager, VIP |
| `vuln.findings` | R | `GET /api/now/table/sn_vul_vulnerable_item` (Vulnerability Response, TODO-verify) | only if VR is installed |
| `notify.send` | R* | manual / Flow Designer | |
| tier C actions (isolate, block, disable) | C | SIR response actions run by **Flow Designer / IntegrationHub spokes** in the instance: manual or a custom MCP tool you publish | TODO-verify per spoke |

## Tier C/D actions to gate or deny

- Community: `delete_record` (D), `create_record`/`update_record` on non-case tables, `create_ci`/`update_ci`,
  update-set tools (`create_update_set`, `set_current_update_set`): deny for SOC agents.
- echelon: `resolve_incident` (closes), plus any change/catalog/workflow tools in `MCP_TOOL_PACKAGE=full`.
  Choose a narrower package.
- Native: whatever tools you publish; keep write tools in a separate server.
- API: `DELETE /api/now/table/...` (D), PATCH on `cmdb_ci`, `sys_user` (account changes are IdP work, use the IdP pack).

## Gotchas

- Table names differ by plugin and release; confirm `sn_si_incident` etc. in `sys_db_object` on your instance.
- `sysparm_limit` default is 10000: always page (`sysparm_offset`, `Link` header rel=next, `X-Total-Count`).
- `sysparm_display_value=all` returns `{value, display_value}` pairs; references otherwise come as sys_ids.
- Rate limiting is configured per instance (REST API rate limit rules); 429 when exceeded. Script backs off.
- Work notes/comments live in `sys_journal_field` (`element_id` = record sys_id).
- Encoded queries with `javascript:gs.daysAgoStart(n)` may be blocked by query-security settings: use explicit timestamps then.

Docs: Table API https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html (checked: 2026-12)
