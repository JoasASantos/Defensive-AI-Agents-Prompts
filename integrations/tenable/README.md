# Tenable integration pack (Tenable Vulnerability Management, Tenable One, Nessus)

Status: `mcp-official` (hosted Tenable Hexa AI MCP server) plus `mcp-community` options. Checked: 2026-12.

Vendor operating skill: `skills/vendors/tenable/SKILL.md`. API reference and CLI:
`skills/vendors/tenable/references/api.md`, `skills/vendors/tenable/scripts/tenable_api.py`.

## Products covered
| Product | Covered here | Notes |
|---|---|---|
| Tenable Vulnerability Management (Tenable.io, `cloud.tenable.com`) | yes | Assets, findings, exports, scans, tags, plugins |
| Tenable One (Exposure Management) | yes (via MCP) | `tenable_one_search_findings`, `tenable_one_search_assets` in the official MCP |
| Nessus Professional / Expert (standalone scanner) | partial | Scan results usually land in Tenable VM; standalone Nessus has its own local API (`https://<host>:8834`, TODO-verify per version). Not scripted here |
| Tenable Security Center (Tenable.sc, on-prem) | no | Different API (`/rest/...`). Community MCP servers exist on Tenable Exchange; not reviewed here |
| Tenable Cloud Security (CNAPP) | no | See the separate `tenable-cloud-security` pack |

## MCP servers
| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Tenable Hexa AI MCP server | official (Tenable-hosted) | https://docs.tenable.com/vulnerability-management/Content/getting-started/hexa-AI-MCP.htm (endpoint `https://cloud.tenable.com/mcp/`) | Streamable HTTP | OAuth sign-in, or `X-ApiKeys: accessKey=...;secretKey=...` header | 2026-12 |
| tenable-mcp-server (tarhou) | community ("Contributed" on Tenable Exchange, 3 stars) | https://github.com/tarhou/tenable-mcp-server | stdio only | env `TENABLE_ACCESS_KEY`, `TENABLE_SECRET_KEY`, `TENABLE_URL` | 2026-12 |
| pytenable-mcp (polarpoint-io) | community (1 star) | https://github.com/polarpoint-io/tenable-mcp | stdio or HTTP/SSE | env `TIO_ACCESS_KEY`, `TIO_SECRET_KEY`, `TIO_URL` | 2026-12 |

Official server requirements (from Tenable docs): Tenable One Foundation or Advanced license; not supported in
Tenable FedRAMP Moderate; admin toggle **Enable Hexa AI MCP** (on by default); roles Scan Operator, Standard,
Scan Manager, Administrator or an equivalent custom role. Available tools depend on the role and licensed features.

Official tools documented by Tenable: `plugins_search_plugins`, `tenable_one_search_findings`,
`tenable_one_search_assets`, `tagging_create_tag`, `tagging_add_tags_assets`, `dashboard_list_dashboard_templates`,
`dashboard_create_dashboard_from_template`, `vm_explorer_list_vulnerabilities`,
`vm_explorer_list_assets_with_vulnerabilities`, `scan_create`, `scan_launch`. Run `/mcp` (Claude Code) or a
`tools/list` call to see the exact set your role exposes.

> **Community servers:** review the code before use, pin a commit or version, run them with a read-only API user,
> and keep one process per trust boundary. They are not supported by Tenable.

## Setup

Create a dedicated API user (see least privilege below) and export its keys:
```bash
export TENABLE_ACCESS_KEY=...   # never commit
export TENABLE_SECRET_KEY=...
```

**Claude Code** (official, OAuth sign-in, then run `/mcp` and sign in):
```bash
claude mcp add --transport http tenable https://cloud.tenable.com/mcp/
```
Official with API keys:
```bash
claude mcp add --transport http tenable https://cloud.tenable.com/mcp/ \
  --header "X-ApiKeys: accessKey=${TENABLE_ACCESS_KEY};secretKey=${TENABLE_SECRET_KEY}"
```
Or merge `integrations/tenable/mcp.json` into `.mcp.json` (Claude Code expands `${VAR}` in `.mcp.json`).

**OpenCode** (`opencode.json`):
```json
{
  "mcp": {
    "tenable": {
      "type": "remote",
      "url": "https://cloud.tenable.com/mcp/",
      "headers": { "X-ApiKeys": "accessKey={env:TENABLE_ACCESS_KEY};secretKey={env:TENABLE_SECRET_KEY}" },
      "enabled": true
    }
  }
}
```

**Codex** (`~/.codex/config.toml`; Codex supports streamable HTTP servers, header support depends on version: TODO-verify `env_http_headers` in your Codex release):
```toml
[mcp_servers.tenable]
url = "https://cloud.tenable.com/mcp/"
# Option A: OAuth -> run `codex mcp login tenable` (TODO-verify that Tenable's OAuth flow works with Codex)
# Option B: header from an env var holding the full value "accessKey=...;secretKey=..."
env_http_headers = { "X-ApiKeys" = "TENABLE_X_APIKEYS" }
```

Community stdio server (example, tarhou):
```json
{ "mcpServers": { "tenable-community": { "command": "tenable-mcp",
  "env": { "TENABLE_ACCESS_KEY": "${TENABLE_ACCESS_KEY}", "TENABLE_SECRET_KEY": "${TENABLE_SECRET_KEY}", "TENABLE_URL": "https://cloud.tenable.com" } } } }
```

## Least privilege
| Use | Credential | Role / permission |
|---|---|---|
| Tier R (findings, assets, plugins, exports) | `tenable-agent-read` API user | Basic or Standard role with **Can View** on the relevant access groups / asset permissions only. Exports return only assets the user can see |
| Write operations (tags, scan launch) | separate `tenable-agent-ops` API user | Scan Operator (launch) or a custom role with tagging permission; scope to the needed access groups |
| Never | — | Administrator keys for an agent |

Tenable allows **one valid API key pair per user**: create a distinct user per integration so rate limits and audit
trails are attributable.

## Capability map
| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `vuln.findings` | R | `vm_explorer_list_vulnerabilities`, `vm_explorer_list_assets_with_vulnerabilities`, `tenable_one_search_findings`; API `POST /vulns/export` | Script: `tenable_api.py vulns` |
| `asset.lookup` | R | `tenable_one_search_assets`; API `GET /assets/{asset_uuid}`, `GET /assets` | Tenable assets carry ACR/AES, tags, sources; not a CMDB owner of record |
| `vuln.intel` | E | `plugins_search_plugins`; API plugin details (TODO-verify path) | VPR, CVSS, exploitability from plugin attributes. Pair with EPSS/KEV from `vulnerability-prioritization` |
| `cloud.inventory` | R | manual / `tenable-cloud-security` pack | Cloud assets appear in Tenable VM via connectors (sources `AWS`, ...) |
| `case.create` | R* | manual | Tenable VM has no case object; use the ticketing pack |
| tag assets (no contract name) | R* / gated | `tagging_create_tag`, `tagging_add_tags_assets`; API `POST /tags/assets/assignments` | Changes dynamic groups and scan targets: require approval |
| scan create / launch (no contract name) | gated (treat as C) | `scan_create`, `scan_launch`; API `POST /scans/{scan_id}/launch` | Can load production systems: approval, maintenance window |

## Write / state-changing tools to gate or deny
- Official MCP: `scan_create`, `scan_launch`, `tagging_create_tag`, `tagging_add_tags_assets`,
  `dashboard_create_dashboard_from_template`.
- Community tarhou: `tenable_launch_scan`, `tenable_stop_scan`, `tenable_create_tag_value`, `tenable_assign_tags`,
  `tenable_unassign_tags`. Community polarpoint: `launch_scan`.

Claude Code example (`.claude/settings.json`): deny `mcp__tenable__scan_launch` and `mcp__tenable__scan_create`
unless the ops credential is in use; leave tagging on "ask".

## Gotchas
- **Rate limiting** is per user (API key) and load-based; 429 responses carry `retry-after` (seconds). Do not
  multi-thread. Use the export endpoints instead of workbench endpoints for bulk data.
- **Vulnerability exports** default to the last 30 days and states OPEN + REOPENED when no time filter is given; FIXED
  must be requested explicitly. Exports are asynchronous (`QUEUED` → `PROCESSING` → `FINISHED`) and concurrency
  limited: reuse finished exports and cancel abandoned ones.
- **Asset export v2** is `POST /assets/v2/export` with `chunk_size` 100–10000 and no `tag.<category>` filter.
- **Regions:** commercial `https://cloud.tenable.com`; FedRAMP tenant hosts differ and the MCP server is not available
  in FedRAMP Moderate (TODO-verify the FedRAMP API host for your tenant).
- **OAuth MCP sessions** require sign-in again after 30 days.
- Data visibility follows access groups/permissions: an empty result can mean "no permission", not "no findings".
