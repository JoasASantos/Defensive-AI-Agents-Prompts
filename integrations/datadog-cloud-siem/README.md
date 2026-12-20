# Datadog Cloud SIEM: integration pack

Status: `mcp-official`. Checked: 2026-12.

## Products covered
- **Datadog Cloud SIEM**: log-based detection rules, security signals, suppressions, IoC Explorer.
- **Datadog Log Management**: log search (the data behind Cloud SIEM).
- **Datadog security findings** (CSM / Cloud Security, vulnerabilities, misconfigurations) as far as the
  `security` toolset exposes them.
- **App & API Protection (AAP, formerly ASM)**: WAF denylist, passlist and custom rules (used for `waf.*`).

## MCP servers
| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Datadog MCP Server (remote), `security` toolset | official | https://docs.datadoghq.com/mcp_server/setup/ and https://docs.datadoghq.com/security/mcp_server/ | Streamable HTTP (remote, hosted by Datadog) | OAuth 2.0 (recommended), or `Authorization: Bearer <personal/service access token>`; legacy `dd-api-key` + `dd-application-key` headers still accepted but not recommended | 2026-12 |
| Community servers (for example `brukhabtu/datadog-mcp` listed on glama.ai) | community | various | stdio | API + app key | 2026-12, not reviewed; prefer the official server |

Important:
- The security tools are **off by default**. The endpoint must carry `?toolsets=core,security` (or add
  `security` to the `X-Datadog-MCP-Toolsets` header in Codex). Without it the server connects but exposes no
  security tools.
- Use `omit_tools=<tool1>,<tool2>` on the URL to hide write tools from a read-only agent.
- Datadog states the security tool list is "under significant development and subject to change": confirm with
  `/mcp` (Claude Code) or a `tools/list` call after connecting.
- Not supported on the US1-FED / US2-FED (ddog-gov) sites.

### Endpoints by site
| Site | MCP endpoint | REST API host |
|---|---|---|
| US1 | `https://mcp.datadoghq.com/v1/mcp` | `api.datadoghq.com` |
| US3 | `https://mcp.us3.datadoghq.com/v1/mcp` | `api.us3.datadoghq.com` |
| US5 | `https://mcp.us5.datadoghq.com/v1/mcp` | `api.us5.datadoghq.com` |
| EU1 | `https://mcp.datadoghq.eu/v1/mcp` | `api.datadoghq.eu` |
| AP1 | `https://mcp.ap1.datadoghq.com/v1/mcp` | `api.ap1.datadoghq.com` |
| AP2 | `https://mcp.ap2.datadoghq.com/v1/mcp` | `api.ap2.datadoghq.com` |
| UK1 | `https://mcp.uk1.datadoghq.com/v1/mcp` | `api.uk1.datadoghq.com` |
| US1-FED / US2-FED | not supported | `api.ddog-gov.com` / `api.us2.ddog-gov.com` |

## Setup

Claude Code (OAuth flow runs on first use):
```bash
claude mcp add --transport http datadog-mcp "https://mcp.datadoghq.com/v1/mcp?toolsets=core,security"
# token instead of OAuth (service account token recommended for automation):
claude mcp add --transport http datadog-mcp "https://mcp.datadoghq.com/v1/mcp?toolsets=core,security" \
  --header "Authorization: Bearer ${DD_ACCESS_TOKEN}"
```
Or copy `mcp.json` into the project's `.mcp.json`.

OpenCode (`opencode.json`):
```json
{
  "mcp": {
    "datadog": {
      "type": "remote",
      "url": "https://mcp.datadoghq.com/v1/mcp?toolsets=core,security",
      "enabled": true
    }
  }
}
```

Codex (`~/.codex/config.toml`):
```toml
[mcp_servers.datadog]
url = "https://mcp.datadoghq.com/v1/mcp"
http_headers = { "X-Datadog-MCP-Toolsets" = "core,security" }
```
Then `codex mcp login datadog`.

Replace the host for your site (table above).

## Least privilege
Keep two identities: a **read** identity for the agent's default work and a separate **response** identity
that is only connected when a human approves an action.

| Use | Datadog permissions (role) | Notes |
|---|---|---|
| MCP access | `mcp_read` (read tools), `mcp_write` (write tools); org settings "MCP Access" / "MCP Write Access" | Standard role has both by default: build a custom role instead |
| Read (tiers R/E) | Security Signals Read, Security Monitoring Rules Read, Security Monitoring Suppressions Read, Security Monitoring Findings Read, Logs Read Data, Timeseries; Application Security Management Protect Read | REST scopes: `security_monitoring_signals_read`, `logs_read_data` (confirmed); `security_monitoring_rules_read` (TODO-verify exact string) |
| Alert state (R*) | Security Signals Write | Triage state / assignee only |
| Response (tier C) | Application Security Management Protect Write (denylist), Security Monitoring Rules Write, Security Monitoring Suppressions Write | Separate service account; connect only for approved changes |

For a read-only agent, do not grant `mcp_write`, or use `omit_tools=` to remove write tools.

## Capability map
| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `search_datadog_security_signals`, `analyze_datadog_security_signals`; logs via REST `POST /api/v2/logs/events/search` | Log search tool in the `core` toolset: TODO-verify name with `/mcp` |
| `siem.get_alert` | R | `get_datadog_security_signal` | Call `get_datadog_security_signals_schema` first for field names |
| `siem.update_alert` | R* | `update_datadog_security_signals_triage` | Bulk, up to 500 signals |
| `siem.list_rules` | R | `get_datadog_security_detection_rules`, `get_datadog_security_suppressions` | |
| `siem.deploy_rule` | C | `create_datadog_security_detection_rule`, `update_datadog_security_detection_rule`, `create_datadog_security_suppression` | Suppressions hide detections: treat as rule changes |
| `ti.lookup` | E/R | `search_datadog_security_ioc_indicators`, `get_datadog_security_ioc_indicator` | Internal IoC Explorer (no data leaves Datadog) |
| `cspm.findings` / `vuln.findings` | R | `search_datadog_security_findings`, `analyze_datadog_security_findings` | `analyze` covers last 24 h |
| `case.create` | R* | `create_datadog_security_findings_ticket` | Datadog Case, Jira, Linear or ServiceNow |
| `waf.rules` | R | `get_datadog_security_aap_custom_rules`, `get_datadog_security_trace_passlist`, `get_datadog_security_aap_blocking_config` | |
| `waf.block` | C | `upsert_datadog_security_aap_denylist` (rollback: `unblock_datadog_security_aap_denylist`) | Set an expiration |
| `waf.change_rule` | C | `upsert_datadog_security_aap_custom_rule`, `upsert_datadog_security_trace_passlist` | Passlist = WAF exclusion: weakens protection |
| `edr.*`, `idp.*` | n/a | manual | Datadog is not an EDR/IdP; pivot to logs from those sources with `siem.search` |

## Tier C/D actions exposed by the MCP server (gate or deny)
Tier C: `update_datadog_security_signals_triage` (R*), `update_datadog_security_ioc_indicator_triage` (R*),
`create_datadog_security_detection_rule`, `update_datadog_security_detection_rule`,
`propose_datadog_security_detection_rule`, `create_datadog_security_suppression`,
`update_datadog_security_suppression`, `upsert_datadog_security_aap_denylist`,
`unblock_datadog_security_aap_denylist`, `upsert_datadog_security_aap_custom_rule`,
`upsert_datadog_security_trace_passlist`, `mute_datadog_security_findings`,
`override_datadog_security_findings_severity`, `assign_datadog_security_findings`,
`create_datadog_security_findings_automation_rule`, `update_datadog_security_findings_automation_rule`,
`reorder_datadog_security_findings_automation_rules`, `create_datadog_security_iac_custom_rule`,
`update_datadog_security_iac_custom_rule`, `publish_datadog_security_iac_custom_rule`.

Tier D (deletions, hard to reverse): `delete_datadog_security_detection_rules`,
`delete_datadog_security_suppression`, `delete_datadog_security_aap_custom_rule`,
`delete_datadog_security_trace_passlist`, `delete_datadog_security_findings_automation_rule`,
`delete_datadog_security_iac_custom_rule`.

Claude Code example deny list (`.claude/settings.json`):
```json
{ "permissions": { "deny": [
  "mcp__datadog-mcp__delete_datadog_security_detection_rules",
  "mcp__datadog-mcp__delete_datadog_security_suppression",
  "mcp__datadog-mcp__delete_datadog_security_aap_custom_rule",
  "mcp__datadog-mcp__delete_datadog_security_trace_passlist"
] } }
```

## Gotchas
- `?toolsets=core,security` is mandatory; the default is `core` only.
- Retention is limited: signal retention depends on your plan (TODO-verify for your contract) and log
  retention depends on your index and Flex tiers. Queries beyond retention return empty results, not errors: report it as a gap.
- REST rate limits are per endpoint and per org; on HTTP 429 read `X-RateLimit-Reset` (seconds) and back off.
- `analyze_datadog_security_findings` only covers the last 24 hours.
- Log search only reaches indexed logs; logs routed only to archives need a rehydration (manual).
- Always use the API host for your site; a US1 key fails with 403 on EU1.
