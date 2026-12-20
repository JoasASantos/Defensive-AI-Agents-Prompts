# Velociraptor integration pack

Status: `mcp-community` (no vendor-published MCP server known as of 2026-12)

## Products covered
- **Velociraptor** open-source DFIR and endpoint visibility platform (Rapid7-sponsored), server version 0.7+.
- Interfaces: the **gRPC API** (the supported public API), the `velociraptor` CLI in API-client mode, and VQL
  (Velociraptor Query Language). The GUI's REST API is internal and not stable, so do not build on it
  (https://docs.velociraptor.app/docs/server_automation/server_api/).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| socfortress/velociraptor-mcp-server | community (SOCFortress), ~46 stars, AGPL-3.0 | https://github.com/socfortress/velociraptor-mcp-server | stdio (default), streamable HTTP at `/mcp` with `--transport http` | Velociraptor `api.config.yaml` (path in `VELOCIRAPTOR_API_KEY`); `MCP_AUTH_TOKEN` for HTTP | 2026-12 |
| mgreen27/mcp-velociraptor | community (Matt Green, a Velociraptor core contributor), ~98 stars, license not stated | https://github.com/mgreen27/mcp-velociraptor | stdio | `api_client.yaml` (path in `VELOCIRAPTOR_API_CONFIG`) | 2026-12 |
| wagonbomb/megaraptor-mcp, hackerobi velociraptor-forensic-mcp | community, low activity signal | listed on glama.ai / lobehub | TODO-verify | TODO-verify | 2026-12 (not reviewed; not recommended) |

> **Community servers:** review the code, pin a commit or release, run with least privilege, and prefer the
> read-only mode. Neither server above is published by the Velociraptor project.

### Tools (copied from each README)

**socfortress/velociraptor-mcp-server:** `AuthenticateTool`, `GetAgentInfo`, `RunVQLQueryTool`,
`ListLinuxArtifactsTool`, `ListWindowsArtifactsTool`, `CollectArtifactTool`, `GetCollectionResultsTool`,
`CollectArtifactDetailsTool`, `ListLinuxArtifactNamesTool`, `ListWindowsArtifactNamesTool`,
`FindArtifactDetailsTool`, `ListHuntsTool`, `GetHuntResultsTool`.
`VELOCIRAPTOR_READ_ONLY=true` removes `RunVQLQueryTool` and `CollectArtifactTool`. Tools can also be removed
with `VELOCIRAPTOR_DISABLED_TOOLS` / `VELOCIRAPTOR_DISABLED_CATEGORIES`.

**mgreen27/mcp-velociraptor:** `list_orgs`, `client_info`, `list_clients`, `hunt_across_fleet`,
`get_hunt_results_tool`, `run_vql`, `list_windows_artifacts`, `list_linux_artifacts`, `list_macos_artifacts`,
`collect_artifact`, `get_collection_results`, `collect_forensic_triage`, `collect_file`, `quarantine_host`,
`unquarantine_host`, `kill_process`. Per-OS triage tools exist but their exact names are not listed in the
README: run `/mcp` in Claude Code (or `tools/list`) to see them.

The MCP tool prefix depends on the name you register (`mcp__<name>__<tool>`). This pack assumes
`velociraptor` for the socfortress server and `velociraptor_mg` for the mgreen27 server.

## Setup

### 1. Create a least-privilege API client (on the Velociraptor server)
```bash
# Read-mostly identity for investigation (can query, collect and read results)
velociraptor --config server.config.yaml config api_client --name ai-agent-read --role reader,api api-read.config.yaml
# Separate identity for response (quarantine, kill, hunts); keep it out of autonomous agents
velociraptor --config server.config.yaml config api_client --name ai-agent-response --role investigator,api api-response.config.yaml
# Change roles later (replaces existing roles, restart the service after CLI changes)
velociraptor --config server.config.yaml acl grant ai-agent-read --role reader,api
```
The API listens on 127.0.0.1:8001 by default (`API.bind_address` / `bind_port`); expose it only to the agent host.
Note: `reader` cannot launch collections. If you want the agent to collect triage artifacts (tier R in this repo,
but it runs code on endpoints), use `investigator` for the read identity and gate `collect_*` tools in the client.

### 2. Claude Code
```bash
claude mcp add velociraptor --env VELOCIRAPTOR_API_KEY=${VELOCIRAPTOR_API_CONFIG} --env VELOCIRAPTOR_READ_ONLY=true -- velociraptor-mcp-server
# or copy integrations/velociraptor/mcp.json into your project's .mcp.json
```
Install first: `pip install git+https://github.com/socfortress/velociraptor-mcp-server.git@<pinned-commit>`.

### 3. OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "velociraptor": {
      "type": "local",
      "command": ["velociraptor-mcp-server"],
      "environment": { "VELOCIRAPTOR_API_KEY": "{env:VELOCIRAPTOR_API_CONFIG}", "VELOCIRAPTOR_READ_ONLY": "true" },
      "enabled": true
    }
  }
}
```

### 4. Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.velociraptor]
command = "velociraptor-mcp-server"
env = { VELOCIRAPTOR_API_KEY = "/secure/path/api-read.config.yaml", VELOCIRAPTOR_READ_ONLY = "true" }
```

For the mgreen27 server, run `/path/to/venv/bin/python /path/to/mcp_velociraptor_bridge.py` with
`VELOCIRAPTOR_API_CONFIG` pointing to the API client file (see `mcp.json`).

## Least privilege
| Use | Velociraptor roles | Notes |
|---|---|---|
| Tier R (inventory, read results, read hunts) | `reader`, `api` | Cannot start collections |
| Tier R with collection (triage, file pull) | `investigator`, `api` | Collections execute VQL on endpoints: gate in the client |
| Tier C (quarantine, kill process, fleet hunts) | `investigator` (+ `api`), separate API client file | Human approval required |
| Server artifacts, `execve()`, admin | `administrator` | **Never** give to an agent |

Keep the read and response `api.config.yaml` files separate; they contain a client private key (treat as a secret, mode 0600).

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.host_info` | R | `GetAgentInfo` / mg `client_info`, `list_clients`; API: VQL `clients(search=...)`, `client_info()` | Hostname, OS, last seen, labels |
| `edr.search_telemetry` | R | `RunVQLQueryTool` / mg `run_vql`; collect artifacts (`Windows.EventLogs.EvtxHunter`, `Windows.Sysinternals.Autoruns`...) | Velociraptor is query-on-demand, not a telemetry lake |
| `edr.process_tree` | R | collect `Windows.System.Pslist` (or `Linux.Sys.Pslist`) then rebuild from `Pid`/`Ppid` | Live state only; historical trees need Sysmon/EVTX |
| `edr.file_prevalence` | R | mg `hunt_across_fleet`; API: VQL `hunt()` with `Windows.Search.FileFinder` / `Generic.Detection.HashHunter` (TODO-verify name) | A hunt runs on every targeted endpoint: confirm scope |
| `edr.collect_artifacts` | R | `CollectArtifactTool` + `GetCollectionResultsTool` / mg `collect_artifact`, `collect_forensic_triage`, `collect_file`; API: VQL `collect_client()` | Use resource limits (`cpu_limit`, `timeout`) |
| `edr.get_alert` | R | manual | Velociraptor has no alert queue; alerts arrive from client event monitoring or your SIEM |
| `edr.isolate_host` / `edr.release_host` | C | mg `quarantine_host` / `unquarantine_host`; API: collect `Windows.Remediation.Quarantine` / `Linux.Remediation.Quarantine` (`RemovePolicy=Y` to release) | Keeps Velociraptor connectivity; Windows uses IPsec, Linux nftables |
| `edr.kill_process` | C | mg `kill_process`; API: TODO-verify artifact name | Confirm PID and process start time first |
| `edr.quarantine_file` | C | manual | No built-in artifact confirmed; use EDR or remediation script |
| `edr.add_ioc_block` | C | manual | Not a Velociraptor function |
| `edr.remediate_host` | D | manual | Persistence removal via custom artifacts only with approval |
| `case.*`, `siem.*` | - | not provided | Use your SIEM / case tool |

## Tier C/D actions exposed by MCP servers (gate or deny)
- mgreen27: `quarantine_host`, `unquarantine_host`, `kill_process` (tier C); `hunt_across_fleet`, `run_vql`,
  `collect_*` (they run code on endpoints: require approval for fleet-wide scope).
- socfortress: `RunVQLQueryTool` (arbitrary VQL can include `collect_client()`, `hunt()`, `execve()` if the
  identity allows), `CollectArtifactTool`. Disable with `VELOCIRAPTOR_READ_ONLY=true` for autonomous use.

Claude Code deny example (`.claude/settings.json`):
```json
{ "permissions": { "deny": ["mcp__velociraptor_mg__quarantine_host", "mcp__velociraptor_mg__kill_process"],
                   "ask":  ["mcp__velociraptor__RunVQLQueryTool", "mcp__velociraptor__CollectArtifactTool", "mcp__velociraptor_mg__hunt_across_fleet"] } }
```

## Gotchas
- **Offline clients:** collections queue until the client connects; check `last_seen_at` before waiting.
- **Hunts are expensive and visible:** they run on every matching client. Use labels/OS conditions and `cpu_limit`.
- **Quarantine on Windows** rolls back if the client cannot reach the server after applying the IPsec policy
  (by design). Check the flow log, then confirm with `client_info()`.
- **Result size:** set `VELOCIRAPTOR_MAX_ROWS` (socfortress) or `LIMIT` in VQL to avoid flooding the context window.
- **Multi-org:** pass `org_id` (or `VELOCIRAPTOR_ORG_ID` for mgreen27) when the server hosts several orgs.
- **gRPC only:** there is no stable REST API. The bundled script wraps the `velociraptor` binary in API-client mode.
- **TLS:** the API uses mutual TLS with the certificates inside `api.config.yaml`; do not disable verification on shared networks.
