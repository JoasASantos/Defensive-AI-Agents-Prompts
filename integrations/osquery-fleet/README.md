# osquery + Fleet integration pack

Status: `mcp-official` (Fleet built-in MCP server and standalone `fleet-mcp`, both from fleetdm, checked 2026-12)

## Products covered
- **osquery** agents (SQL over live OS state) managed by **Fleet** (fleetdm.com), self-hosted or Fleet-managed cloud.
- Fleet features used: hosts inventory, live reports (ad-hoc osquery SQL), saved reports, policies (compliance
  checks), software inventory and vulnerabilities (CVE, CISA KEV, EPSS), scripts, MDM lock/unlock/wipe,
  activities (audit log).
- Naming note: recent Fleet docs renamed **teams → fleets** and **queries → reports** (Fleet 5 docs). Fleet 4.9x
  uses `/api/v1/fleet/queries/*`, `/global/policies` and `/hosts/identifier/:identifier`. Both are listed in
  `skills/vendors/osquery-fleet/references/api.md`.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Fleet built-in MCP server | official (Fleet Premium ≥ 4.95) | https://fleetdm.com/guides/connect-your-ai-tool-to-fleet | Streamable HTTP at `https://<fleet>/api/v1/fleet/mcp` | `Authorization: Bearer <API-only user token>` | 2026-12 |
| fleet-mcp (standalone, `fleetdm/fleet/cmd/fleet-mcp`) | official (Fleet Free or < 4.95) | https://github.com/fleetdm/fleet/tree/main/cmd/fleet-mcp , guide https://fleetdm.com/guides/fleet-mcp | Streamable HTTP `/mcp` (default, port 8080), SSE `/sse`, stdio (`-transport stdio`) | `MCP_AUTH_TOKEN` (client → server, ≥ 32 chars), `FLEET_API_KEY` (server → Fleet) | 2026-12 |
| SimplyMinimal/fleet-mcp (PyPI `fleet-mcp` 1.1.3, Feb 2026) | community (maintainer SimplyMinimal) | https://github.com/SimplyMinimal/fleet-mcp | stdio (`uvx fleet-mcp run`) | `FLEET_SERVER_URL`, `FLEET_API_TOKEN` | 2026-12 |

> **Community server warning (SimplyMinimal):** review the code, pin a version (`uvx fleet-mcp@1.1.3`), keep
> `FLEET_READONLY=true`. Prefer the official server when you can.

### Tools

**Official (built-in and standalone), from Fleet's guide** (confirm with `/mcp` in Claude Code; the guide
describes them for the built-in server):
`get_aggregate_platforms`, `get_endpoints`, `get_fleets`, `get_host`, `get_host_policies`, `get_host_users`,
`get_labels`, `get_osquery_schema`, `get_policies`, `get_policy_compliance`, `get_policy_hosts`, `get_queries`,
`get_software`, `get_total_system_count`, `get_vetted_queries`, `get_vulnerability_hosts`,
`get_vulnerability_impact`, `prepare_live_query`, `run_live_query`.
All are read-only; `run_live_query` executes osquery SQL on hosts (needs Observer+). Changes go through GitOps.

**SimplyMinimal/fleet-mcp** (from its PyPI README; 100+ tools). Read examples: `fleet_list_hosts`,
`fleet_get_host`, `fleet_get_host_by_identifier`, `fleet_search_hosts`, `fleet_get_host_software`,
`fleet_get_vulnerabilities`, `fleet_get_cve`, `fleet_list_policies`, `fleet_get_policy_results`,
`fleet_list_activities`, `fleet_list_host_past_activities`, `fleet_get_script_result`,
`fleet_list_osquery_tables`, `fleet_get_osquery_table_schema`, `fleet_get_query_report`.
Write tools (only with `FLEET_READONLY=false`) include `fleet_query_host`, `fleet_run_live_query_with_results`,
`fleet_lock_host`, `fleet_unlock_host`, `fleet_run_script`, `fleet_run_batch_script`, `fleet_delete_host`,
`fleet_create_policy`, `fleet_delete_user_sessions`, `fleet_update_config`. The wipe tool is disabled by the server.
`FLEET_ALLOW_SELECT_QUERIES=true` allows SELECT-only live queries while staying read-only.

## Setup

### 1. Create a least-privilege API-only user
```bash
# Read identity (observer_plus can run live reports; observer cannot). api_endpoints restriction is Fleet Premium.
curl -sS -X POST "$FLEET_URL/api/v1/fleet/users/api_only" \
  -H "Authorization: Bearer $FLEET_ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"ai-agent-read","global_role":"observer_plus","api_endpoints":[
        {"method":"GET","path":"/api/v1/fleet/me"},
        {"method":"GET","path":"/api/v1/fleet/hosts"},
        {"method":"GET","path":"/api/v1/fleet/hosts/count"}]}'
```
Add every endpoint the tools need (Fleet's guide maps each MCP tool to endpoints). Do **not** reuse a GitOps token.
Create a **separate** `maintainer` API-only user for response (lock/unlock, scripts) and keep it out of autonomous agents.

### 2. Claude Code
```bash
# Built-in server (Fleet Premium >= 4.95)
claude mcp add --transport http fleet "$FLEET_URL/api/v1/fleet/mcp" --header "Authorization: Bearer $FLEET_MCP_TOKEN"
# Standalone server over stdio
claude mcp add fleet --env FLEET_BASE_URL=$FLEET_URL --env FLEET_API_KEY=$FLEET_API_KEY --env MCP_AUTH_TOKEN=$MCP_AUTH_TOKEN -- /opt/fleet-mcp/fleet-mcp -transport stdio
```
Or copy `integrations/osquery-fleet/mcp.json` into `.mcp.json`.

### 3. OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "fleet": {
      "type": "remote",
      "url": "https://fleet.example.com/api/v1/fleet/mcp",
      "headers": { "Authorization": "Bearer {env:FLEET_MCP_TOKEN}" },
      "enabled": true
    }
  }
}
```

### 4. Codex (`~/.codex/config.toml`)
```toml
# Remote (built-in server); requires a Codex version with streamable HTTP support
[mcp_servers.fleet]
url = "https://fleet.example.com/api/v1/fleet/mcp"
bearer_token_env_var = "FLEET_MCP_TOKEN"

# Or the standalone server over stdio
# [mcp_servers.fleet]
# command = "/opt/fleet-mcp/fleet-mcp"
# args = ["-transport", "stdio"]
# env = { FLEET_BASE_URL = "https://fleet.example.com", FLEET_API_KEY = "...", MCP_AUTH_TOKEN = "..." }
```
(Codex key names: TODO-verify against your Codex version's MCP docs.)

## Least privilege
| Use | Fleet role | Notes |
|---|---|---|
| Inventory, policies, software, vulnerabilities, activities | `observer` | Cannot run live reports |
| Live reports (ad-hoc osquery SQL on hosts) | `observer_plus` | Read-only on hosts, but runs SQL on endpoints |
| Lock/unlock host, run scripts | `maintainer` (Premium for lock) | Tier C: separate token, approval |
| Wipe, delete host, config changes | `admin` | Tier D: never give to an agent |

Fleet Premium can restrict an API-only user to listed `api_endpoints` and to specific fleets (`fleets` instead of `global_role`).

## Capability map

| Capability | Tier | MCP tool (official) / API / manual | Notes |
|---|---|---|---|
| `edr.host_info` | R | `get_host`, `get_host_users`; API `GET /api/v1/fleet/hosts/:id` | `:id` also accepts serial, UUID or hostname (Fleet 5 docs) |
| `asset.lookup` | R | `get_host`, `get_endpoints`; API `GET /api/v1/fleet/hosts?query=` | Hostname, serial, IP, end-user email |
| `edr.search_telemetry` | R | `prepare_live_query` + `run_live_query`; API `POST /api/v1/fleet/hosts/:id/query` | Live state only (osquery is point-in-time unless you schedule reports/evented tables) |
| `edr.process_tree` | R | live query on `processes` (pid, parent) | Current processes only |
| `edr.file_prevalence` | R | `run_live_query` on `hash`/`file` across a label | Online hosts only; also `GET /api/v1/fleet/software/versions` for installed software |
| `edr.collect_artifacts` | R | manual (file carving: `GET /api/v1/fleet/carves`) | Carving must be enabled in agent options |
| `vuln.findings` | R | `get_vulnerability_hosts`, `get_vulnerability_impact`, `get_software`; API `GET /api/v1/fleet/vulnerabilities`, `GET /api/v1/fleet/hosts?vulnerability=CVE-…` | Includes CISA KEV (`exploit=true`, Premium) and EPSS |
| `cspm.findings` / compliance | R | `get_policies`, `get_policy_compliance`, `get_policy_hosts`, `get_host_policies` | Policy = osquery yes/no check |
| `siem.search` | R | not provided | Ship osquery results/logs to your SIEM |
| `case.*` | - | not provided | |
| `edr.isolate_host` / `edr.release_host` | C | API `POST /api/v1/fleet/hosts/:id/lock` / `.../unlock` (Premium) | Lock ≠ network isolation: it locks the device (MDM / script). Use only when the playbook accepts that |
| `edr.kill_process`, `edr.quarantine_file`, `edr.remediate_host` | C/D | API `POST /api/v1/fleet/scripts/run` with an approved saved script | Scripts run as root/SYSTEM: approval + named script only |
| `edr.add_ioc_block` | C | manual | Not a Fleet feature |
| wipe | D | API `POST /api/v1/fleet/hosts/:id/wipe` | Irreversible. Never automate |

## Tier C/D actions exposed by MCP servers (gate or deny)
- Official servers: `run_live_query` (runs SQL on endpoints; read-only but visible to users and adds load). Gate with `ask`.
- SimplyMinimal (only when `FLEET_READONLY=false`): `fleet_lock_host`, `fleet_unlock_host`, `fleet_lock_device`,
  `fleet_run_script`, `fleet_run_batch_script`, `fleet_delete_host`, `fleet_unenroll_host_mdm`,
  `fleet_delete_user_sessions`, `fleet_update_config`, `fleet_update_enroll_secrets`, `fleet_create_policy`,
  `fleet_delete_policy`, `fleet_install_software`, `fleet_upload_mdm_profile`. Also sensitive reads:
  `fleet_get_host_encryption_key`, `fleet_get_team_secrets`, `fleet_get_enroll_secrets`, `fleet_list_secrets`.

```json
{ "permissions": {
  "ask":  ["mcp__fleet__run_live_query"],
  "deny": ["mcp__fleet__fleet_delete_host", "mcp__fleet__fleet_update_config", "mcp__fleet__fleet_get_host_encryption_key",
           "mcp__fleet__fleet_get_enroll_secrets", "mcp__fleet__fleet_get_team_secrets", "mcp__fleet__fleet_list_secrets"] } }
```

## Gotchas
- **Live reports only reach online hosts** and stop after `FLEET_LIVE_QUERY_REST_PERIOD` (default 25 s); an
  offline host returns `rows: null` with no error. Report it as a gap, not as "nothing found".
- **Rate limiting:** Fleet returns `429` with `retry-after` (documented for login); the script honors it on every call.
- **Large pages:** `populate_software`, `query` and `device_mapping` with big `per_page` can overload Fleet; use `per_page` ≤ 50.
- **API version drift:** Fleet 5 docs rename `teams`/`team_id` → `fleets`/`fleet_id` and `queries` → `reports`. Check your server version (`GET /api/v1/fleet/version`).
- **Lock semantics:** macOS/iOS lock needs MDM; Windows/Linux lock needs scripts enabled. Unlocking macOS uses a PIN the user types.
- **Retention:** live-report results are not stored; saved reports keep only the latest results per host. Persist evidence in the case.
