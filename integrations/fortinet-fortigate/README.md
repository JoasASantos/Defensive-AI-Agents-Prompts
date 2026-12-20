# Fortinet FortiGate integration pack (FortiOS, FortiManager, FortiAnalyzer)

Status label: `mcp-community` (no official Fortinet MCP server found; checked: 2026-12).
Vendor operating skill: `skills/vendors/fortinet-fortigate/SKILL.md`.

## Products covered
- **FortiGate / FortiOS** NGFW: policies, objects, sessions, local logs (memory/disk), UTM profiles, SSL-VPN, IPsec.
- **FortiAnalyzer (FAZ)**: central log search (traffic, event, attack/IPS, virus, webfilter, app-ctrl, dns, ssl ...),
  FortiView, event handlers/alerts, incidents, IOC rescan, PCAPs, UEBA.
- **FortiManager (FMG)**: central policy packages and objects (JSON-RPC). Changes here are pushed to many FortiGates: treat as tier C.

FortiEDR, FortiSIEM, FortiSOAR and FortiMail are not covered by this pack.

## MCP servers

| Name | Type | URL | Transport | Auth | Notes | Checked |
|---|---|---|---|---|---|---|
| fortigate-mcp-server (alpadalar) | community | https://github.com/alpadalar/fortigate-mcp-server | stdio or streamable HTTP (`/fortigate-mcp`, port 8814) | FortiOS REST API token (or user/password) in a JSON config file (`FORTIGATE_MCP_CONFIG`) | MIT, ~46 stars, active. **Read-only by default**: write tools are rejected unless `server.allow_writes: true` or `FORTIGATE_MCP_ALLOW_WRITES=1`. No log-query tool | 2026-12 |
| fortianalyzer-mcp (rstierli) | community | https://github.com/rstierli/fortianalyzer-mcp | stdio or HTTP (Docker) | `FORTIANALYZER_HOST` + `FORTIANALYZER_API_TOKEN` (FAZ 7.2.2+) or user/password | MIT, ~23 stars, active. Log search, alerts, incidents, PCAP, UEBA; not affiliated with Fortinet | 2026-12 |
| fortimanager-mcp (rstierli) | community | https://github.com/rstierli/fortimanager-mcp | stdio / HTTP | FMG API token (TODO-verify env names) | MIT, ~12 stars. Can create/modify/delete FMG config: tool names TODO-verify, not mapped | 2026-12 |
| fortinet-mcp-server (paoloamato2) | community | https://github.com/paoloamato2/fortinet-mcp-server | stdio or HTTP | REST API admin token | Exposes the whole FortiOS 7.6 REST API (~1,500 endpoints) as tools: very broad write surface. Tool names TODO-verify; not mapped | 2026-12 |

> **Community server warning.** Review the code, pin a commit, run with least privilege. Keep `allow_writes`
> off and bind any HTTP transport to `127.0.0.1` (HTTP auth is off by default in both servers).
> The alpadalar server keeps credentials in a JSON config file: store it outside the repo, mode 0600.

Tool names below were copied from each server's README (checked 2026-12). List them yourself with `/mcp` in Claude
Code or a `tools/list` call.

## Setup

### Claude Code
```bash
# FortiGate (stdio, from a reviewed clone pinned to a commit)
git clone https://github.com/alpadalar/fortigate-mcp-server "$FORTIGATE_MCP_DIR" && cd "$FORTIGATE_MCP_DIR" && git checkout <commit-sha> && uv sync --locked
claude mcp add fortigate -e FORTIGATE_MCP_CONFIG="$HOME/.config/fortigate-mcp/config.json" \
  -- uv run --directory "$FORTIGATE_MCP_DIR" python -m src.fortigate_mcp.server

# FortiAnalyzer (stdio, venv install from a reviewed clone)
claude mcp add fortianalyzer -e FORTIANALYZER_HOST="$FORTIANALYZER_HOST" \
  -e FORTIANALYZER_API_TOKEN="$FORTIANALYZER_API_TOKEN" -e FORTIANALYZER_VERIFY_SSL=true -e DEFAULT_ADOM=root \
  -- "$FAZ_MCP_DIR/.venv/bin/fortianalyzer-mcp"
```
Or merge `integrations/fortinet-fortigate/mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "fortigate": {
      "type": "local",
      "command": ["uv", "run", "--directory", "/opt/mcp/fortigate-mcp-server", "python", "-m", "src.fortigate_mcp.server"],
      "environment": { "FORTIGATE_MCP_CONFIG": "{env:FORTIGATE_MCP_CONFIG}" }
    },
    "fortianalyzer": {
      "type": "local",
      "command": ["/opt/mcp/fortianalyzer-mcp/.venv/bin/fortianalyzer-mcp"],
      "environment": { "FORTIANALYZER_HOST": "{env:FORTIANALYZER_HOST}", "FORTIANALYZER_API_TOKEN": "{env:FORTIANALYZER_API_TOKEN}",
                       "FORTIANALYZER_VERIFY_SSL": "true", "DEFAULT_ADOM": "root" }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.fortigate]
command = "uv"
args = ["run", "--directory", "/opt/mcp/fortigate-mcp-server", "python", "-m", "src.fortigate_mcp.server"]
env = { FORTIGATE_MCP_CONFIG = "/home/analyst/.config/fortigate-mcp/config.json" }

[mcp_servers.fortianalyzer]
command = "/opt/mcp/fortianalyzer-mcp/.venv/bin/fortianalyzer-mcp"
env = { FORTIANALYZER_HOST = "faz.example.internal", FORTIANALYZER_VERIFY_SSL = "true", DEFAULT_ADOM = "root" }
env_vars = ["FORTIANALYZER_API_TOKEN"]   # forward the secret from your shell (option name TODO-verify for your Codex version)
```

## Least privilege

| Credential | Use | Role |
|---|---|---|
| FortiGate **REST API admin** (read) | Tier R: policies, objects, sessions, logs | System → Administrators → *REST API Admin* with an **admin profile** (`accprofile`) set to *Read* on Firewall, Log & Report, System, Network, Security Profiles, VPN, User; **Trusted Hosts** limited to the agent host; per-VDOM scope where possible. API token sent as `Authorization: Bearer` |
| FortiGate REST API admin (response) | Tier C: add address object + group membership (block) | Separate REST API admin, profile *Read-Write* on **Firewall → Address** only (custom permissions), read elsewhere; different token |
| FortiAnalyzer API user (read) | Tier R: log search, FortiView, alerts, incidents | API user with an admin profile of *Read-Only* on Log View, FortiView, Incidents & Events, Reports; ADOM-scoped; JSON API access *Read* |
| FortiAnalyzer (case updates) | `siem.update_alert` (ack/comment) | Read-Write on Incidents & Events only |
| FortiManager | Policy package changes | Human change process; not for agents by default |

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `query_logs`, `fetch_more_logs` (FAZ) · FAZ JSON-RPC `/logview/adom/{adom}/logsearch` | FAZ filter syntax `srcip==10.0.0.1 and dstport==443` |
| `fw.traffic_logs` | R | `query_logs` (logtype `traffic`), `analyze_policy_traffic` (FAZ) · FortiOS `/api/v2/log/<device>/traffic/<subtype>` | Local FortiGate logs are short-lived (memory) |
| `proxy.logs` | R | `query_logs` logtype `webfilter`/`app-ctrl` | |
| `dns.logs` | R | `query_logs` logtype `dns` | DNS filter profile must be logging |
| `siem.get_alert` | R | `get_alerts`, `get_alert_details`, `get_alert_logs`, `search_ips_logs` (FAZ) | FAZ event handlers |
| `siem.update_alert` | R* | `acknowledge_alerts`, `add_alert_comment`, `update_incident` (FAZ) | |
| `case.search` / `case.get` | R | `get_incidents`, `get_incident` (FAZ) | |
| `ndr.pcap` | R | `get_pcap_by_session`, `list_available_pcaps`, `search_and_download_pcaps` (FAZ) | IPS packet logging must be enabled |
| `fw.get_rules` | R | `list_firewall_policies`, `list_address_objects`, `list_address_groups`, `list_service_objects`, `list_local_in_policies`, `analyze_policy_hygiene` (FortiGate) · REST `/api/v2/cmdb/firewall/policy` | |
| `asset.lookup` | R | `get_arp_table`, `list_dhcp_leases` (FortiGate), `get_endpoints`, `get_endusers` (FAZ UEBA) | |
| `ti.lookup` | E | `get_indicator_enrichment` (FAZ, SOAR licence) | Stored TI only |
| `fw.block_indicator` | C | REST: create `/api/v2/cmdb/firewall/address` + add to an `addrgrp` used by a deny policy; or external threat feed (manual) | MCP `create_address_object` exists but has no group-membership tool: use the script |
| `fw.change_rule` | C | `create_firewall_policy`, `update_firewall_policy`, `delete_firewall_policy` (writes disabled by default) | Human change process |

## Tier C/D actions exposed by the servers (gate or deny)
- **fortigate-mcp-server**: `create_firewall_policy`, `update_firewall_policy`, `delete_firewall_policy`,
  `create_address_object`, `create_service_object`, `create_virtual_ip`, `update_virtual_ip`, `delete_virtual_ip`,
  `create_static_route`, `update_static_route`, `delete_static_route`, `add_device`, `remove_device`
  (all refused while `allow_writes` is false; keep it false).
- **fortianalyzer-mcp**: `add_device`, `delete_device`, `add_devices_bulk`, `delete_devices_bulk` (tier D on
  logging coverage), `update_api_ratelimit`, `run_ioc_rescan`/`run_and_wait_ioc_rescan` (load), `create_incident`,
  `update_incident`, `acknowledge_alerts`, `unacknowledge_alerts`, `acknowledge_ioc_events`, `save_report` (writes to disk).
  The `R*` case updates are allowed; deny device and rate-limit changes.

## Gotchas
- **FortiOS 8.0** removed the API token as a URL parameter (`access_token=`); always use the `Authorization: Bearer` header.
- REST API admins are bound to **Trusted Hosts**; a call from elsewhere fails with 401/403 even with a valid token.
- Memory logs on a FortiGate rotate quickly; disk logging is absent on many small models. Use FAZ or the SIEM for history.
- FAZ log search is a two-step task (start → fetch by `tid`); `percentage` reaches 100 when done; fetch `limit` ≤ 500.
  FAZ 7.6.5+ has API rate limits (`get_api_ratelimit`).
- VDOMs: pass `vdom=<name>` on FortiOS calls; FAZ uses ADOMs (`DEFAULT_ADOM`). Wrong scope returns empty results, not errors.
- Full FortiOS/FAZ/FMG API references are on the Fortinet Developer Network (FNDN, login required); endpoints in this
  pack are those confirmed in public docs, KB articles or the reviewed server source, others are marked TODO-verify.
- Address-group membership via REST replaces the `member` list: always read, append, then write.
