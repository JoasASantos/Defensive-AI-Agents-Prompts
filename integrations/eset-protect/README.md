# ESET PROTECT / ESET Inspect integration pack

Status label: **`mcp-community`** (no official ESET MCP server known as of 2026-12).

## Products covered
- **ESET PROTECT Cloud** (device management, tasks, policies, quarantine, vulnerability and patch management).
- **ESET Inspect** (EDR/XDR detections, incidents, EDR rules and exclusions), through the **ESET Connect** API gateway.
- **ESET PROTECT On-Prem 13.1+**: only a subset (devices, groups, policies, tasks) through the community servers below.

ESET Connect is ESET's REST gateway "between a client and a collection of ESET backend services" for ESET PROTECT (Cloud),
ESET Inspect and ESET Cloud Office Security. Docs: https://help.eset.com/eset_connect/en-US/

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `eset-protect-mcp` (maintainer: Fenrindale, MIT, ~2 stars, last push 2026-11) | community | https://github.com/Fenrindale/eset-protect-mcp (npm `eset-protect-mcp` 1.7.0) | stdio (`npx -y eset-protect-mcp`) | ESET Connect API user (`ESET_USERNAME` / `ESET_PASSWORD`), `ESET_REGION`; on-prem `ESET_SERVER_URL` | 2026-12 |
| `ESET-MCP` (maintainer: maciekaz, MIT, ~6 stars, last push 2026-11) | community | https://github.com/maciekaz/eset-mcp (image `ghcr.io/maciekaz/eset-mcp:2.0.0`) | stdio (default) or streamable HTTP (`ESET_MCP_TRANSPORT=http`, `127.0.0.1:8765/mcp`) | `ESET_USER` / `ESET_PASSWORD`, `ESET_REGION` (`eu`,`de`,`us`,`ca`,`jpn`) | 2026-12 |

> **Community servers: review before use.** Read the code, pin a version (npm `eset-protect-mcp@1.7.0`, image tag
> `2.0.0` or a digest), run with a dedicated least-privilege API user, never with a console admin login.

Notes on each server (from their READMEs):
- **Fenrindale `eset-protect-mcp`** lists explicit tool names (used in `capabilities.yaml`). Write tools go through a
  local gate: `ESET_EXECUTION_MODE` = `live` | `read-only` | `dry-run` | `scoped`, `ESET_REQUIRE_APPROVAL`, and
  `ESET_ALLOWED_*` UUID allowlists. With approval on, the first call returns `approvalRequired` and makes no ESET call;
  the tools `list_pending_approvals` and `approve_action` complete it. **Start in `read-only`.**
- **maciekaz `ESET-MCP`** generates ~101 tools from 16 ESET Connect OpenAPI specs (names are `{service-prefix}_{operation_id}`
  in snake case, so list them with `/mcp` or the `eset://config/tools-catalog` resource) plus 4 composite tools:
  `eset_search`, `device_full_profile`, `incident_full_context`, `latest_detections`. `ESET_MODE=RO` (default) hides
  every write tool (51 tools exposed); `ESET_MODE=RW` exposes 105 with `destructiveHint: true` on mutating tools.

Pick **one** server. The mapping below uses Fenrindale's tool names because they are documented verbatim; if you run
maciekaz's server, replace them with the names from its tools catalog (`tool: TODO-verify` otherwise).

## Setup

Create a dedicated API user first: ESET PROTECT Hub / ESET Business Account → Users → new user with the
**Integrations** toggle enabled (https://help.eset.com/eset_connect/en-US/create_api_user_account.html). On-prem: the
built-in Administrator cannot use the API.

### Claude Code
```bash
claude mcp add eset --env ESET_MODE=cloud --env ESET_REGION=eu \
  --env ESET_USERNAME='${ESET_API_USER}' --env ESET_PASSWORD='${ESET_API_PASSWORD}' \
  --env ESET_EXECUTION_MODE=read-only -- npx -y eset-protect-mcp@1.7.0
```
Or copy `mcp.json` into your project `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "eset": {
      "type": "local",
      "command": ["npx", "-y", "eset-protect-mcp@1.7.0"],
      "environment": {
        "ESET_MODE": "cloud", "ESET_REGION": "eu", "ESET_EXECUTION_MODE": "read-only",
        "ESET_USERNAME": "{env:ESET_API_USER}", "ESET_PASSWORD": "{env:ESET_API_PASSWORD}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.eset]
command = "npx"
args = ["-y", "eset-protect-mcp@1.7.0"]
env = { ESET_MODE = "cloud", ESET_REGION = "eu", ESET_EXECUTION_MODE = "read-only" }
env_vars = ["ESET_USERNAME", "ESET_PASSWORD"]   # forward from your shell; key name TODO-verify for your Codex version
```
Codex does not expand `${VAR}` inside `env`; never paste the password into `config.toml`.

maciekaz alternative (stdio): `docker run --rm -i --env-file .env ghcr.io/maciekaz/eset-mcp:2.0.0` with
`ESET_MODE=RO`, `ESET_USER`, `ESET_PASSWORD`, `ESET_REGION` in `.env`.

## Least privilege
- ESET Connect authorizes by the **API user's role** in ESET PROTECT Hub / ESET Business Account (permission sets per
  module: devices, detections, incidents, tasks...). There are no OAuth scopes.
- **Read credential** (`ESET_API_USER`): read permissions on devices, detections, incidents, EDR rules, vulnerability,
  quarantine (list only). Run the MCP server in `read-only` (`ESET_EXECUTION_MODE=read-only` or `ESET_MODE=RO`).
- **Response credential** (`ESET_RESPONSE_USER`, separate): write on Automation (client tasks) for isolation, write on
  Application Management for block/unblock executables, incident write for close/comment. Scope it to the device groups
  you allow (static groups) and enable `ESET_REQUIRE_APPROVAL` plus `ESET_ALLOWED_*` allowlists.
- Exact permission names: TODO-verify in your console (they differ between ESET PROTECT Cloud and On-Prem).

## Capability map

| Capability | Tier | MCP tool (Fenrindale) / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` | R | `list_detections_v2`, `get_detection`, `list_detection_groups`, `get_detection_group` | API: `GET /v2/detections` on incident-management |
| `siem.get_alert` / `case.get` | R | `get_incident`, `list_incident_indicators` | ESET Inspect incidents |
| `case.search` | R | `list_incidents` | AIP-160 `filter` param |
| `siem.update_alert` | R* | `resolve_detection`, `resolve_detection_group`, `update_incident`, `close_incident`, `reopen_incident` | State on ESET objects only |
| `case.comment` | R* | `create_incident_comment` | |
| `edr.host_info` | R | `get_device`, `list_devices`, `batch_get_devices` | device-management API |
| `edr.process_tree` | R | manual | Detection carries `process.path` / `commandLine` only; full tree in ESET Inspect console (Detections → process tree) |
| `edr.search_telemetry` | R | manual | Raw events are searched in the ESET Inspect console; not exposed in ESET Connect (TODO-verify per release) |
| `edr.file_prevalence` | R | `search_executables`, `get_executable` | Executables inventory (application-management) |
| `edr.collect_artifacts` | R | manual | ESET Inspect Remote Shell / file download from console |
| `edr.isolate_host` | C | `create_device_task` with action `StartNetworkIsolation` | Automation API `POST /v1/device_tasks` |
| `edr.release_host` | C | `create_device_task` with action `EndNetworkIsolation` | |
| `edr.kill_process` | C | `create_device_task` with action `KillProcessByPid` | params TODO-verify |
| `edr.add_ioc_block` | C | `block_executable` / `unblock_executable` | Blocks an executable already in inventory (by its UUID) |
| `fw.block_indicator` | C | `update_ip_set`, `update_web_address_rule_domains` | Network Access Protection IP sets / web address rules |
| `edr.quarantine_file` | C | manual | Quarantine API manages existing items (list/restore/delete); no "quarantine this file" action confirmed |
| `edr.remediate_host` | D | `create_device_task` with `RunCommand` / `ShutdownComputer`; `purge_quarantined_objects` | Always named approver |
| `siem.list_rules` | R | `list_edr_rules`, `get_edr_rule`, `list_edr_rule_exclusions` | ESET Inspect XML rules |
| `siem.deploy_rule` | C | `create_edr_rule`, `update_edr_rule_definition`, `enable_edr_rule`, `disable_edr_rule`, `create_edr_rule_exclusion` | |
| `vuln.findings` | R | `list_device_vulnerabilities`, `list_vulnerable_devices`, `list_device_os_vulnerabilities` | ESET Vulnerability & Patch Management licence |
| `asset.lookup` | R | `get_device`, `list_installed_applications` | |
| `idp.get_user` | R | `get_user`, `list_users` | ESET user inventory, not your IdP |

## Tier C/D tools exposed (gate or deny)
Fenrindale server, tier C: `create_device_task`, `update_device_task_targets`, `update_device_task_triggers`,
`block_executable`, `unblock_executable`, `update_ip_set`, `update_web_address_rule_domains`, `create_edr_rule`,
`update_edr_rule_definition`, `enable_edr_rule`, `disable_edr_rule`, `create_edr_rule_exclusion(s_batch)`,
`update_edr_rule_exclusion_definition`, `assign_policy`, `unassign_policy`, `create_policy`,
`create_endpoint_policy_clone_with_mutation`, `move_device`, `assign_role`, `revoke_role`, `create_role`,
`restore_quarantined_object`, `batch_restore_quarantined_objects`.
Tier D: `delete_policy`, `delete_group`, `delete_device_task`, `delete_edr_rule`, `delete_edr_rule_exclusion`,
`delete_role`, `purge_quarantined_objects`, `batch_delete_quarantined_objects`, `delete_installer`, `approve_action`
(it executes whatever was queued). Deny `approve_action` for the agent in client permissions so a human approves.

Claude Code example (`.claude/settings.json`): `"deny": ["mcp__eset__delete_*", "mcp__eset__purge_*", "mcp__eset__approve_action"]`,
`"ask": ["mcp__eset__create_device_task", "mcp__eset__block_executable", "mcp__eset__update_*"]`.

## Gotchas
- **Regions:** `eu`, `de`, `us`, `jpn`, `ca`. Hosts follow `https://<region>.<service>.eset.systems` (EU confirmed in
  ESET's OpenAPI specs; other prefixes TODO-verify against https://eu.esetconnect.eset.systems/swagger/).
- **Token:** OAuth2 password grant at `https://<region>.business-account.iam.eset.systems/oauth/token`; JWT valid
  60 minutes.
- **Pagination:** `pageSize` (default 50, max 1000) and `pageToken` / `nextPageToken`.
- **Rate limit:** community servers cite ~10 requests/second; TODO-verify official limits. Back off on HTTP 429.
- **Slow responses:** the gateway can return **HTTP 202** with a `response-id` header (result cached; fetch later).
- **On-prem:** Connect-only modules (incidents, detections v2, quarantine, vulnerability, NAP) are cloud only.
- **Isolation** needs ESET Endpoint Security with network isolation support; verify with the task run status
  (`list_device_task_runs`).
