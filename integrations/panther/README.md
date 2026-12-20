# Panther: integration pack

Status: `mcp-official`. Checked: 2026-12.

## Products covered
- **Panther SIEM** (SaaS, Cloud Connected and self-hosted): alerts, detections as code (Python/YAML rules,
  scheduled rules, policies, correlation rules), data lake (Snowflake / Databricks SQL, PantherFlow), log
  sources and schemas, Panther AI alert triage.

## MCP servers
| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `mcp-panther` (panther-labs) | official (vendor GitHub org, Apache-2.0, ~50 stars) | https://github.com/panther-labs/mcp-panther, docs https://docs.panther.com/ai/mcp/mcp-server | stdio (default) or streamable HTTP (`MCP_TRANSPORT=streamable-http`, plain HTTP at `/mcp`) | Panther API token (`PANTHER_API_TOKEN`) + instance URL (`PANTHER_INSTANCE_URL`) | 2026-12 |

Distribution: PyPI `mcp-panther` (run with `uvx`) or container `ghcr.io/panther-labs/mcp-panther`. Pin a
version (`mcp-panther==2.2.0`, image tag `v2.2.0` were the pinning examples in the README; check the latest).
No vendor-hosted remote MCP endpoint was found (docs describe local install only).

Tool names below are copied from the README "Available Tools" section. Confirm with `/mcp` (Claude Code) after
connecting; tools the token is not allowed to use return 403.

## Setup

Claude Code:
```bash
claude mcp add-json panther '{"command":"uvx","args":["mcp-panther==2.2.0"],"env":{"PANTHER_INSTANCE_URL":"${PANTHER_INSTANCE_URL}","PANTHER_API_TOKEN":"${PANTHER_API_TOKEN}"}}'
claude mcp list
```
or copy `mcp.json` into `.mcp.json`. Docker alternative:
`docker run -i --rm -e PANTHER_INSTANCE_URL -e PANTHER_API_TOKEN ghcr.io/panther-labs/mcp-panther:v2.2.0`.

OpenCode (`opencode.json`):
```json
{
  "mcp": {
    "panther": {
      "type": "local",
      "command": ["uvx", "mcp-panther==2.2.0"],
      "enabled": true,
      "environment": {
        "PANTHER_INSTANCE_URL": "{env:PANTHER_INSTANCE_URL}",
        "PANTHER_API_TOKEN": "{env:PANTHER_API_TOKEN}"
      }
    }
  }
}
```

Codex (`~/.codex/config.toml`):
```toml
[mcp_servers.panther]
command = "uvx"
args = ["mcp-panther==2.2.0"]
env = { "PANTHER_INSTANCE_URL" = "https://<your-instance>.runpanther.net/", "PANTHER_API_TOKEN" = "<set-from-secret-store>" }
```
(Codex expands no env vars in `env`: inject the token from your secret manager, never commit it.)

Optional env: `MCP_LOG_FILE`, `MCP_MAX_RESULT_SIZE_CHARS` (Claude Code inline result size, up to 500000).

## Least privilege (API token permissions)
| Use | Panther permissions | Notes |
|---|---|---|
| Read (tiers R/E), minimum recommended by Panther | Read Alerts, View Rules, View Policies, Query Data Lake, View Log Sources, View Overview, Read User Info, Read API Token Info | Default agent token |
| Alert state (R*) | Manage Alerts | Status, assignee, comments |
| Detection changes (tier C) | Manage Rules and/or Manage Policies | Separate token, used only for approved changes |
| AI triage | Run Panther AI | Sends alert data to Panther AI (in-platform) |

Keep two tokens (two MCP server entries, e.g. `panther` and `panther-write`) and connect the write one only
when needed. Panther API tokens can carry an IP allowlist and expiry: use both.

## Capability map
| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `query_data_lake` (SQL); helpers `list_databases`, `list_database_tables`, `get_table_schema` | API: GraphQL `executeDataLakeQuery` + `dataLakeQuery` |
| `siem.get_alert` | R | `get_alert`, `get_alert_events`, `list_alert_comments` | REST `GET /alerts/{id}`, `GET /alerts/{id}/events` |
| `siem.update_alert` | R* | `update_alert_status`, `update_alert_assignee`, `add_alert_comment`, `bulk_update_alerts` | REST `PATCH /alerts/{id}` |
| `siem.list_rules` | R | `list_detections`, `get_detection`, `list_scheduled_queries`, `get_scheduled_query`, `list_global_helpers`, `list_data_models` | REST `GET /rules` |
| `siem.deploy_rule` | C | `disable_detection` (MCP); create/update via REST `POST/PUT /rules` or `panther_analysis_tool` in CI | Prefer detections-as-code PRs |
| `case.search` | R | `list_alerts` (filters: status, severity, time, detection) | |
| `ti.lookup` | E | manual (Panther enrichment providers / lookup tables appear inside alert events) | |
| `asset.lookup`, `user.lookup` | R | `list_users`, `get_user` are **Panther** users, not your org's directory | Use IdP skill |
| metrics | R | `get_rule_alert_metrics`, `get_severity_alert_metrics`, `get_bytes_processed_metrics` | SOC dashboards / noise reports |
| `edr.*`, `idp.*` actions | n/a | manual | Panther has no containment actions |

## Tier C/D actions exposed by the MCP server (gate or deny)
- R* (alert-only state): `update_alert_status`, `update_alert_assignee`, `bulk_update_alerts`,
  `add_alert_comment`.
- Tier C: `disable_detection` (turns off detection coverage: needs approval and a re-enable plan).
- Cost/data-handling: `start_ai_alert_triage` (runs Panther AI on alert data; allowed only if policy permits).
- `query_data_lake` is read-only but can be expensive on large tables: always set a time filter.

Claude Code deny example: `"deny": ["mcp__panther__disable_detection"]`.

## Gotchas
- `PANTHER_INSTANCE_URL` must include `https://`.
- Data lake queries are asynchronous; large scans cost warehouse credits. Always filter on `p_event_time`
  and select needed columns.
- `get_alert_event_stats` works on Snowflake-backed instances only.
- REST list endpoints: `limit` max 50 for alerts; cursor pagination via `cursor` / `next`.
- Rate limits are not published in the REST docs (TODO-verify); the helper script backs off on HTTP 429.
- Data retention in the data lake depends on your contract (default hot retention: TODO-verify).
