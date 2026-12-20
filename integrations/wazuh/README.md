# Wazuh integration pack

Status label: **`mcp-community`** (no official Wazuh MCP server found as of 2026-12)

## Products covered
- **Wazuh manager API** (port 55000): agents, syscollector inventory (processes, ports, packages, users,
  services, network), FIM/syscheck, SCA, rootcheck, rules/decoders, CDB lists, MITRE, manager/cluster health and
  logs, **active response**.
- **Wazuh indexer** (OpenSearch, port 9200): alerts (`wazuh-alerts-4.x-*`), archives (`wazuh-archives-4.x-*`,
  only if enabled), vulnerability inventory (`wazuh-states-vulnerabilities-*`) and other `wazuh-states-*` inventories.
- Wazuh dashboard (OpenSearch Dashboards fork) for DQL searches and console steps.
- Versions: written for **4.x (4.8–4.14)**. **Wazuh 5.0.0 (GA 15 Dec 2026)** changes the data path (manager writes to
  the indexer directly, no Filebeat), adopts the **Wazuh Common Schema (WCS)** and renames manager indices. Index
  names and some field names below are 4.x and are **TODO-verify on 5.x**. In-place upgrade from 4.x is not
  supported, so expect mixed estates for a while.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Official Wazuh MCP server | none-known | n/a | n/a | n/a | 2026-12 |
| `gbrigandi/mcp-server-wazuh` (Rust, MIT, ~240 stars, maintainer Gianluca Brigandi) | community | https://github.com/gbrigandi/mcp-server-wazuh | stdio (default); streamable HTTP `/mcp` with `--transport http` (build feature `http`) | Wazuh API user + indexer user via env vars | 2026-12 |
| `gensecaihq/Wazuh-MCP-Server` (Python, MIT, ~300 stars, v5.3.0; README also clones from `alokemajumder/Wazuh-MCP-Server`) | community | https://github.com/gensecaihq/Wazuh-MCP-Server | streamable HTTP `/mcp` (port 3000); no stdio documented | Bearer token from `POST /auth/token` (API key with scopes `wazuh:read`, `wazuh:write`), or OAuth | 2026-12 |

**Community warning:** review the code, pin a release tag or commit/image digest, run with a read-only Wazuh
API user, keep the server on localhost or behind TLS, and never expose write scopes to an autonomous agent.

### Which one
- **Read-only default:** `gbrigandi/mcp-server-wazuh`. Its README describes only read tools. Tool names (from the
  README use-case section; the README has no complete list, so run `tools/list`): `get_wazuh_alert_summary`,
  `get_wazuh_vulnerability_summary`, `get_wazuh_critical_vulnerabilities`, `get_wazuh_agent_processes`,
  `get_wazuh_agent_ports`, `get_wazuh_running_agents`, `get_wazuh_rules_summary`, `get_wazuh_weekly_stats`,
  `get_wazuh_remoted_stats`, `get_wazuh_log_collector_stats`, `get_wazuh_cluster_health`,
  `get_wazuh_cluster_nodes`, `search_wazuh_manager_logs`, `get_wazuh_manager_error_logs`.
- **Broad + response:** `gensecaihq/Wazuh-MCP-Server` (61 tools). Read tools include `get_wazuh_alerts`,
  `get_wazuh_alert_summary`, `get_alerts_aggregated`, `search_security_events`, `get_wazuh_agents`,
  `check_agent_health`, `get_agent_processes`, `get_agent_ports`, `get_agent_packages`,
  `get_agent_configuration`, `get_wazuh_vulnerabilities`, `get_wazuh_critical_vulnerabilities`,
  `get_entity_timeline`, `get_attack_chains`, `check_ioc_reputation`, `get_sca_policy_checks`,
  `get_wazuh_rules_summary`, `get_wazuh_cluster_health`, `search_wazuh_manager_logs`, `validate_wazuh_connection`.
  Write tools are hidden unless the token has `wazuh:write` (see tier C/D list below). Note: `check_ioc_reputation`,
  `search_external_context` and `lookup_threat_intel` send indicators to third parties (tier E).

## Setup

### Claude Code
```bash
# stdio, read-only (binary from the project's Releases page, on PATH)
claude mcp add wazuh \
  -e WAZUH_API_HOST -e WAZUH_API_PORT -e WAZUH_API_USERNAME -e WAZUH_API_PASSWORD \
  -e WAZUH_INDEXER_HOST -e WAZUH_INDEXER_PORT -e WAZUH_INDEXER_USERNAME -e WAZUH_INDEXER_PASSWORD \
  -e WAZUH_VERIFY_SSL=true -- mcp-server-wazuh

# or the HTTP server (gensecaihq), token minted from your wazuh_ API key
claude mcp add --transport http wazuh-gensecai http://127.0.0.1:3000/mcp \
  --header "Authorization: Bearer ${WAZUH_MCP_TOKEN}"
```
Or merge `mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "wazuh": {
      "type": "local",
      "command": ["mcp-server-wazuh"],
      "environment": {
        "WAZUH_API_HOST": "{env:WAZUH_API_HOST}", "WAZUH_API_PORT": "55000",
        "WAZUH_API_USERNAME": "{env:WAZUH_API_USERNAME}", "WAZUH_API_PASSWORD": "{env:WAZUH_API_PASSWORD}",
        "WAZUH_INDEXER_HOST": "{env:WAZUH_INDEXER_HOST}", "WAZUH_INDEXER_PORT": "9200",
        "WAZUH_INDEXER_USERNAME": "{env:WAZUH_INDEXER_USERNAME}", "WAZUH_INDEXER_PASSWORD": "{env:WAZUH_INDEXER_PASSWORD}",
        "WAZUH_VERIFY_SSL": "true"
      },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.wazuh]
command = "mcp-server-wazuh"
env_vars = ["WAZUH_API_HOST", "WAZUH_API_PORT", "WAZUH_API_USERNAME", "WAZUH_API_PASSWORD",
            "WAZUH_INDEXER_HOST", "WAZUH_INDEXER_PORT", "WAZUH_INDEXER_USERNAME", "WAZUH_INDEXER_PASSWORD",
            "WAZUH_VERIFY_SSL"]
```
(`env_vars` forwards variables from your shell; TODO-verify the key name for your Codex version, otherwise use `env = {…}`
with values injected by a wrapper, never committed.)

## Least privilege
- **Manager API, read:** a dedicated API user mapped to the built-in `readonly` role (Wazuh 5.0 also ships a
  default `wazuh-readonly` role mapping). Never reuse the `wazuh` / `wazuh-wui` admin users.
- **Indexer, read:** an internal user with a role granting `read` (and `indices:data/read/*`) on
  `wazuh-alerts-*`, `wazuh-archives-*` (if used) and `wazuh-states-*` only; no cluster admin.
- **Response:** a separate API user with a custom policy allowing only `active-response:command` on the specific
  `agent:id:<id>` or `agent:group:<group>` resources you approve, plus `agent:read`. Keep it out of the MCP server
  config; with `gensecaihq`, keep `MCP_API_KEY_SCOPES=wazuh:read` and mint a separate `wazuh:write` key only for
  an approved session, with `WAZUH_REQUIRE_ACTION_CONFIRMATION=true` and `WAZUH_PROTECTED_IPS` set.
- Use TLS verification (`WAZUH_VERIFY_SSL=true` / `WAZUH_CA_BUNDLE`); stock installs use self-signed certs.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | API indexer `POST /wazuh-alerts-4.x-*/_search`; MCP `search_security_events` (gensecaihq) | Dialect `lucene` (DQL/Query DSL) |
| `siem.get_alert` | R | API indexer `_search` by `_id`/`id`; MCP `get_wazuh_alerts` (gensecaihq) | |
| `siem.update_alert` | R* | manual | Wazuh alerts have no status workflow; track in your case tool |
| `siem.list_rules` | R | API `GET /rules`; MCP `get_wazuh_rules_summary` | |
| `siem.deploy_rule` | C | API `PUT /rules/files/{filename}` + `PUT /manager/analysisd/reload` (4.14 spec) | Test with `PUT /logtest` first |
| `edr.host_info` | R | API `GET /agents?agents_list=<id>`, `GET /syscollector/{agent_id}/os` | MCP `get_wazuh_running_agents` / `get_wazuh_agents` |
| `edr.search_telemetry` | R | API indexer `_search` (Sysmon/auditd/eBPF events forwarded as alerts or archives) | Only what rules alert on unless archives are enabled |
| `edr.process_tree` | R | manual / indexer (Sysmon EID 1 `data.win.eventdata.processGuid`/`parentProcessGuid`) | No native process tree |
| `edr.collect_artifacts` | R | API `GET /syscollector/{agent_id}/processes`, `/ports`, `/packages`, `/services`, `/users`; `GET /syscheck/{agent_id}` | MCP `get_wazuh_agent_processes`, `get_wazuh_agent_ports` |
| `edr.file_prevalence` | R | API indexer agg on `syscheck.sha256_after` or `data.win.eventdata.hashes` | |
| `edr.isolate_host` / `edr.release_host` | C | API `PUT /active-response` with a custom isolation AR script; MCP `wazuh_isolate_host` / `wazuh_unisolate_host` (gensecaihq) | Wazuh has no built-in isolation; needs a deployed AR script |
| `edr.kill_process` | C | API `PUT /active-response` (custom script); MCP `wazuh_kill_process` (gensecaihq) | |
| `edr.quarantine_file` | C | MCP `wazuh_quarantine_file` (gensecaihq) or custom AR script | |
| `edr.add_ioc_block` | C | API `PUT /lists/files/{filename}` (CDB list) + rule referencing it; AR `firewall-drop` | |
| `fw.block_indicator` | C | API `PUT /active-response` command `firewall-drop` / `host-deny`; MCP `wazuh_block_ip`, `wazuh_firewall_drop`, `wazuh_host_deny` | Host-level block on the agent, not a perimeter firewall |
| `idp.disable_user` / `idp.enable_user` | C | AR `disable-account`; MCP `wazuh_disable_user` / `wazuh_enable_user` | Local accounts on the agent only |
| `vuln.findings` | R | API indexer `wazuh-states-vulnerabilities-*/_search`; MCP `get_wazuh_vulnerabilities`, `get_wazuh_critical_vulnerabilities`, `get_wazuh_vulnerability_summary` | `/vulnerability` manager endpoints were deprecated in 4.7 and are absent from the 4.14 API spec |
| `asset.lookup` | R | API `GET /agents`, `GET /syscollector/{agent_id}/hardware`, `/os` | Group membership as a proxy for criticality |
| `ti.lookup` | E | MCP `check_ioc_reputation`, `lookup_threat_intel` (gensecaihq) | Sends indicators externally: ask first for internal ones |

## Tier C/D actions exposed by MCP servers (gate or deny)
- `gbrigandi/mcp-server-wazuh`: none documented (read-only per README; confirm with `tools/list`).
- `gensecaihq/Wazuh-MCP-Server` (only with `wazuh:write`):
  - Tier C: `wazuh_block_ip`, `wazuh_isolate_host`, `wazuh_kill_process`, `wazuh_disable_user`,
    `wazuh_quarantine_file`, `wazuh_firewall_drop`, `wazuh_host_deny`, and rollbacks `wazuh_unisolate_host`,
    `wazuh_enable_user`, `wazuh_restore_file`, `wazuh_firewall_allow`, `wazuh_host_allow`.
  - Tier D / unrestricted: `wazuh_active_response` (runs any configured AR command), `wazuh_restart`.
  - Deny these in client permissions (for example Claude Code `permissions.deny: ["mcp__wazuh-gensecai__wazuh_active_response", …]`)
    and use the `wazuh_check_*` verification tools after any approved action.
  - Results say `"dispatched"`: Wazuh confirmed delivery, not execution. Blocks are permanent until removed.

## Gotchas
- **`PUT /active-response` without `agents_list` targets ALL agents.** Always pass `agents_list`.
- AR commands must exist in the manager `ossec.conf` `<command>` blocks and the script on the agent; with the API,
  prefix `!` to call a script by name (`!firewall-drop`). Stateful AR (timeouts) only applies when configured.
- JWT from `POST /security/user/authenticate` expires after 900 s by default; re-authenticate on 401.
- API rate limit: `max_request_per_minute` (default 300) in the API config; HTTP 429 when exceeded.
- `limit` max is 100,000 but Wazuh recommends ≤ 500; page with `offset`.
- Alerts are only what rules fire on (level ≥ `log_alert_level`, default 3). Raw events need `logall_json` and
  the archives index, which most deployments disable for cost.
- Indexer retention is ISM-policy driven; many installs keep 30–90 days. Vulnerability state is current-state, not history.
- Multi-node: query the master for agent-level API calls; `cluster` endpoints show node health.
- Wazuh 5.0: no Filebeat, WCS fields, renamed indices, new `PUT /agents/scan/vulnerability`; re-check queries.
