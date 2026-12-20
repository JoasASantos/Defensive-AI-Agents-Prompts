# SentinelOne Singularity integration

Status: `mcp-official` (Purple AI MCP, read-only) plus the `api` mapping (Unified Alerts GraphQL, Data Lake PowerQuery, asset inventory,
classic REST v2.1).

## Products covered

| Product | Notes |
|---|---|
| **Singularity Endpoint / XDR** (EDR, Storyline) | Unified Alerts, asset inventory, telemetry in Singularity Data Lake (SDL) |
| **Singularity Data Lake / AI SIEM** | PowerQuery (pipe syntax over S1QL v2 filters) |
| **Purple AI** | Natural-language hunting (MCP tool `purple_ai`) |
| **Singularity Cloud / CNAPP (XSPM)** | Vulnerabilities and misconfigurations via MCP |
| **Ranger** (network discovery) | Unmanaged and rogue devices appear in the asset inventory surface `NETWORK_DISCOVERY` |
| **Singularity Identity** | Identity surface in the asset inventory; identity alerts flow into Unified Alerts |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `purple-mcp` (Purple AI MCP Server) | official (SentinelOne GitHub org; the README says it is community-maintained, not a formal product) | https://github.com/Sentinel-One/purple-mcp | stdio, streamable-http, sse | `PURPLEMCP_CONSOLE_TOKEN` + `PURPLEMCP_CONSOLE_BASE_URL` | 2026-12 (MIT, ~108 stars, last commit 2026-10-28) |
| `sentinelone-mcp` (jamescash1976) | community (0 stars, 1 commit) | https://github.com/jamescash1976/sentinelone-mcp | stdio (`npx -y sentinelone-mcp`) | `S1_API_TOKEN`, `S1_BASE_URL` | 2026-12 |
| `mcp-hyperautomation` (s1community, SentinelOne staff author) | community | https://github.com/s1community/mcp-hyperautomation | stdio | BigQuery-backed bridge to HyperAutomation workflows | 2026-12 (not mapped: tool names not documented) |

**purple-mcp tools** (copied from its README). The README states "Purple AI MCP is a read-only service":
- Purple AI: `purple_ai`
- Data Lake: `powerquery`
- Alerts: `get_alert`, `list_alerts`, `search_alerts`, `get_alert_notes`, `get_alert_history`
- Vulnerabilities: `get_vulnerability`, `list_vulnerabilities`, `search_vulnerabilities`, `get_vulnerability_notes`, `get_vulnerability_history`
- Misconfigurations: `get_misconfiguration`, `list_misconfigurations`, `search_misconfigurations`, `get_misconfiguration_notes`, `get_misconfiguration_history`
- Asset inventory: `get_inventory_item`, `list_inventory_items`, `search_inventory_items`
- External CVE: `cve_search_by_id`, `cve_search_by_vendor`, `cve_database_status`
- External VirusTotal (needs `PURPLEMCP_VT_API_KEY`): `threat_intel_by_hash`, `threat_intel_by_url`, `threat_intel_by_domain`, `threat_intel_by_ip`, `threat_intel_get_file_relationships`, `threat_intel_search`, `threat_intel_get_file_behavior`

Notes:
- One server instance supports **one Account or Site** token (not Global). Run one instance per account or site.
- The server has **no built-in authentication** in HTTP modes. Keep it on stdio, or put it behind an authenticating reverse proxy.
- **Pin a commit** (`git+https://github.com/Sentinel-One/purple-mcp.git@<commit>`), as its README recommends.
- The VirusTotal tools send indicators to a third party (tier E). Leave `PURPLEMCP_VT_API_KEY` unset if policy forbids it.
- No server checked exposes response actions (isolate, mitigate, blocklist), so response goes through the console or a reviewed SOAR action.

**Community server warning:** review the code, pin a version, and use a Viewer token. `sentinelone-mcp`'s `s1_api_call` (raw GET) stays disabled unless `S1_ENABLE_RAW_API=true`.

## Setup (purple-mcp)

**Claude Code:**
```bash
claude mcp add --transport stdio purple \
  --env PURPLEMCP_CONSOLE_TOKEN="$S1_API_TOKEN" --env PURPLEMCP_CONSOLE_BASE_URL="$S1_CONSOLE_URL" \
  -- uvx --from git+https://github.com/Sentinel-One/purple-mcp.git@<commit> purple-mcp --mode stdio
```
or `.mcp.json` as in `mcp.json` in this folder.

**OpenCode** (`opencode.json`):
```json
{
  "mcp": {
    "purple": {
      "type": "local",
      "command": ["uvx", "--from", "git+https://github.com/Sentinel-One/purple-mcp.git@<commit>", "purple-mcp", "--mode", "stdio"],
      "environment": {
        "PURPLEMCP_CONSOLE_TOKEN": "{env:S1_API_TOKEN}",
        "PURPLEMCP_CONSOLE_BASE_URL": "{env:S1_CONSOLE_URL}"
      },
      "enabled": true
    }
  }
}
```

**Codex** (`~/.codex/config.toml`):
```toml
[mcp_servers.purple]
command = "uvx"
args = ["--from", "git+https://github.com/Sentinel-One/purple-mcp.git@<commit>", "purple-mcp", "--mode", "stdio"]
env_vars = ["PURPLEMCP_CONSOLE_TOKEN", "PURPLEMCP_CONSOLE_BASE_URL"]
```
(The purple-mcp README also shows `codex mcp add purple-mcp --env ... -- uvx ...`.)

Optional variables: `PURPLEMCP_SDL_BASE_URL`, `PURPLEMCP_SDL_CONSOLE_ACCOUNT_IDS`, `PURPLEMCP_SDL_CONSOLE_SITE_IDS`,
`PURPLEMCP_PURPLE_AI_CONSOLE_ACCOUNT_ID`, `PURPLEMCP_VT_API_KEY`, `PURPLEMCP_TRANSPORT_MODE`.

## Least privilege

Create tokens as **Service Users** (Policy & Settings → User Management → Service Users), scoped to an Account or Site,
with an expiration date.

| Credential | Role | Used for |
|---|---|---|
| `s1-read` (MCP, script) | **Viewer** at Account/Site scope (`TODO-verify` that Viewer covers Purple AI, SDL and XSPM in your tenant; some need extra permissions) | Tiers R/E |
| `s1-respond` (separate service user, not given to the MCP server) | Custom role with only the response permissions you allow (for example Endpoints → Disconnect From Network, Threats → Mitigation actions, Blocklist). Permission names: `TODO-verify` in the console | Tier C, human-approved |

## Capability map

Server name assumed: `purple` → tools `mcp__purple__<tool>`.

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert`, `siem.get_alert` | R | `get_alert`, `search_alerts`, `list_alerts`, `get_alert_history`, `get_alert_notes` | Unified Alerts (UAM) |
| `siem.search`, `edr.search_telemetry` | R | `powerquery` | PowerQuery over SDL; `purple_ai` drafts queries in natural language |
| `edr.process_tree` | R | `powerquery` on `src.process.storyline.id` | Console: Storyline / Process graph |
| `edr.file_prevalence` | R | `powerquery` (`estimate_distinct(endpoint.name)` by hash) | |
| `edr.host_info`, `asset.lookup` | R | `get_inventory_item`, `search_inventory_items`, `list_inventory_items` | Surfaces: ENDPOINT, CLOUD, IDENTITY, NETWORK_DISCOVERY (Ranger) |
| `vuln.findings` | R | `search_vulnerabilities`, `get_vulnerability` | |
| `cspm.findings` | R | `search_misconfigurations`, `get_misconfiguration` | |
| `vuln.intel` | E | `cve_search_by_id` | External CVE source |
| `ti.lookup` | E | `threat_intel_by_hash`, `_by_ip`, `_by_domain`, `_by_url` | VirusTotal: public IOCs only |
| `siem.update_alert` | R* | manual / API `TODO-verify` (UAM GraphQL mutations not in purple-mcp) | |
| `edr.collect_artifacts` | R | manual (RemoteOps / Remote Shell / Fetch File in the console) | |
| `edr.isolate_host` / `edr.release_host` | C | manual or API `POST /web/api/v2.1/agents/actions/disconnect` / `connect` (`TODO-verify`) | Network quarantine |
| `edr.kill_process`, `edr.quarantine_file` | C | manual or API `POST /web/api/v2.1/threats/mitigate/{kill\|quarantine}` (`TODO-verify`) | |
| `edr.add_ioc_block` | C | manual or API `POST /web/api/v2.1/restrictions` (blocklist, `TODO-verify`) | |
| `edr.remediate_host` | D | manual (`threats/mitigate/remediate` and `rollback-remediation`, `TODO-verify`) | Rollback uses VSS and is destructive to newer files |

## Tier C/D actions to gate or deny
purple-mcp exposes **none**. If you add another server or a SOAR action, gate: disconnect/reconnect from network,
threat mitigation (kill, quarantine, remediate, rollback), blocklist and exclusion changes, agent uninstall or
decommission, policy changes, RemoteOps script execution, Remote Shell. Treat exclusions, policy downgrades, agent
uninstall and disabling the agent as **deny for agents** (they weaken protection).

## Gotchas
- **Console URL is per tenant/region** (`https://<name>.sentinelone.net`). SDL may have its own URL (`PURPLEMCP_SDL_BASE_URL`).
- **Token scope:** Account or Site tokens only for purple-mcp. A Global token is rejected. Multi-site needs one instance per site.
- **Token expiry:** console API tokens expire (default lifetime `TODO-verify`). Service-user tokens have a set expiration.
- **Data retention** of SDL/Deep Visibility depends on the license (often 14–365 days). An empty PowerQuery may mean the window is outside retention.
- **Rate limits:** SDL PowerQuery has per-user limits (LOW priority queries get more generous limits). Classic REST limits are documented in `/api-doc` (`TODO-verify`). The script backs off on 429.
- Deep Visibility `dv/*` query APIs are being replaced by SDL PowerQuery. Prefer PowerQuery.

## Sources (checked 2026-12)
- purple-mcp README and source (endpoints in `src/purple_mcp/config.py`, `libs/sdl/sdl_query_client.py`, `libs/inventory/client.py`, `libs/alerts/client.py`): https://github.com/Sentinel-One/purple-mcp
- Classic REST API reference: inside the console at `https://<console>/api-doc/` (login required). Paths marked `TODO-verify` were seen only in third-party connector docs (Elastic, ThreatQ, Fortinet).
- Community servers: URLs in the table.
