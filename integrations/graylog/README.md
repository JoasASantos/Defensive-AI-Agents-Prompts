# Graylog: integration pack

Status: `mcp-official` (built into Graylog 7.0+, marked **experimental** by Graylog). Checked: 2026-12.

## Products covered
- **Graylog Open / Enterprise** 7.x: log search, streams, index sets, inputs, fields, aggregations.
- **Graylog Security**: security events, investigations, assets, vulnerabilities, event procedures, MITRE
  ATT&CK coverage, Illuminate content packs.
- Earlier versions (5.x/6.x) have no built-in MCP server: use the REST API (script) or a community server.

## MCP servers
| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Graylog built-in MCP server (`<graylog>/api/mcp`) | official | https://go2docs.graylog.org/current/setting_up_graylog/graylog_mcp.htm, setup https://go2docs.graylog.org/current/setting_up_graylog/configure_mcp.htm, tools https://go2docs.graylog.org/current/setting_up_graylog/model_context_protocol__mcp__tools.htm | Streamable HTTP (remote, served by your Graylog node) | HTTP Basic with a Graylog API token: `base64("<api token>:token")`; permissions follow the token owner's roles and the license tier | 2026-12 |
| `jperelli/graylog-mcp` (npm `@jperelli/graylog-mcp`) | community (maintainer jperelli, 2 stars, no releases) | https://github.com/jperelli/graylog-mcp | stdio | `GRAYLOG_BASE_URL_INSTANCE_N`, `GRAYLOG_API_TOKEN_INSTANCE_N` | 2026-12 |
| `n0madic/graylog-mcp` (Go) | community (maintainer n0madic, 2 stars, no releases) | https://github.com/n0madic/graylog-mcp | stdio or HTTP | `GRAYLOG_URL` + `GRAYLOG_TOKEN` (or username/password) | 2026-12 |

Community servers: review the code, pin a commit, run with a read-only token. Prefer the built-in server on
Graylog 7+. Graylog warns: **connect only one Graylog instance per client** to avoid querying the wrong system.

Built-in tools (from the Graylog tools page):
`get_system_status`, `get_formatted_system_status`, `get_current_time`, `get_mitre_threat_coverage`,
`list_illuminate_content_packs`, `list_resource`, `describe_resource`, `list_streams`, `list_index_sets`,
`list_indices`, `list_inputs`, `search_messages`, `aggregate_messages`, `list_fields`,
`list_new_security_events`, `describe_security_events`, `list_security_events_by_asset`,
`update_security_events`, `describe_event_procedures`, `list_investigations`, `create_investigation`,
`update_investigation`, `get_possible_investigation_values`, `list_assets`, `describe_asset`,
`list_vulnerabilities`. Security-event, investigation and asset tools need a Graylog Security license.

Community tool names: jperelli: `list_streams`, `list_fields`, `search`, `analyze`, `get_message`;
n0madic: `search_logs`, `list_streams`, `list_fields`, `aggregate_logs`, `get_log_context`.

## Setup (built-in server)
1. Graylog: **System > Configurations > MCP** → Enable MCP → Save (admin).
2. Create a dedicated user with a read-only role; create an API token for it.
3. `export GRAYLOG_MCP_BASIC=$(printf '%s' "${GRAYLOG_API_TOKEN}:token" | base64)`

Claude Code:
```bash
claude mcp add --transport http graylog "https://graylog.example.com/api/mcp" \
  --header "Authorization: Basic ${GRAYLOG_MCP_BASIC}"
claude mcp list
```

OpenCode (`opencode.json`):
```json
{
  "mcp": {
    "graylog": {
      "type": "remote",
      "url": "https://graylog.example.com/api/mcp",
      "enabled": true,
      "headers": { "Authorization": "Basic {env:GRAYLOG_MCP_BASIC}" }
    }
  }
}
```

Codex (`~/.codex/config.toml`):
```toml
[mcp_servers.graylog]
url = "https://graylog.example.com/api/mcp"
env_http_headers = { "Authorization" = "GRAYLOG_MCP_AUTH_HEADER" }   # env var holding "Basic <base64>"; TODO-verify key name for your Codex version
```
Clients without custom headers can use Graylog's documented proxy:
`uvx fastmcp run http://<api token>:token@localhost:9000/api/mcp` (keeps the token in the process args: avoid
on shared hosts).

## Least privilege
| Use | Graylog permissions | Notes |
|---|---|---|
| Read (R) | Role **Reader** plus stream read on the streams the SOC needs (share streams with the agent's user or team) | Default agent identity |
| Security read | Graylog Security analyst read permissions (TODO-verify role names in your edition) | Events, investigations, assets |
| Alert/case state (R*) | Permission to edit security events / investigations | `update_security_events`, `create_investigation`, `update_investigation` |
| Admin | never for the agent | MCP enable switch is admin-only |

Use one token for read and a separate user/token for event/investigation updates; Graylog has no
containment actions, so there is no tier C credential to manage here.

## Capability map
| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `search_messages`, `aggregate_messages`, `list_fields`, `list_streams` | API `POST /api/search/messages`, `POST /api/search/aggregate` |
| `siem.get_alert` | R | `describe_security_events`, `list_new_security_events`, `list_security_events_by_asset` | API events search `POST /api/events/search` (community-documented; TODO-verify in API browser) |
| `siem.update_alert` | R* | `update_security_events` | status, owner, notes |
| `siem.list_rules` | R | `get_mitre_threat_coverage`, `list_illuminate_content_packs`, `list_resource` (event definitions, TODO-verify resource type) | API browser `/api/api-browser` |
| `siem.deploy_rule` | C | manual (Alerts > Event Definitions) | |
| `case.search` / `case.get` | R | `list_investigations`, `get_possible_investigation_values` | |
| `case.create` / `case.update` | R* | `create_investigation`, `update_investigation` | |
| `asset.lookup` | R | `list_assets`, `describe_asset` | Graylog Security asset inventory |
| `vuln.findings` | R | `list_vulnerabilities` | per asset |
| `edr.*`, `idp.*`, `fw.*` actions | n/a | manual | Graylog has no response connectors via MCP |

## Write actions exposed by the MCP server (gate)
R* (state of alerts and cases only): `update_security_events`, `create_investigation`, `update_investigation`.
No tier C/D tools are exposed. Gate the R* tools if your process requires human sign-off on closures.

## Gotchas
- MCP is experimental in Graylog 7; tool names can change between minor releases. Re-check with `/mcp`.
- Searches are bounded by index retention (index set rotation/retention): report older windows as gaps.
- Large `search_messages` results are truncated by the client; prefer `aggregate_messages` first, then
  sample.
- REST calls that are not GET need the header `X-Requested-By: <anything>` (CSRF protection).
- Self-signed TLS on Graylog nodes is common; fix trust instead of disabling verification.
