# Sysdig Secure integration pack

Status label: **`mcp-official`**

## Products covered
- **Sysdig Secure**: runtime threat detection (Falco-based rules plus ML detections), Threats Engine
  (correlated threat groups), vulnerability management (runtime and pipeline scan results), posture
  (CSPM/KSPM controls and findings), identity findings (CIEM), Response Actions (kill/pause/stop container,
  network isolation, file quarantine, capture), and SysQL (graph query over inventory, risks and findings).
- **Sysdig Monitor** (metrics, Kubernetes resource views) only as supporting context. It is not a security
  data source and has its own, separate MCP server.
- Open source **Falco** rule names appear in Sysdig runtime events. Self-managed Falco (without Sysdig) is
  out of scope here; ship its alerts to your SIEM and use the core skills.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Sysdig Secure MCP server, hosted | official | `https://<region-host>/mcp/secure` (example: `https://us2.app.sysdig.com/mcp/secure`); docs: https://docs.sysdig.com/en/sysdig-secure/secure-ai/sysdig-mcp-server/ | http (streamable) | OAuth browser sign-in (acts with your Sysdig user's permissions) **or** `Authorization: Bearer <API token>` | 2026-12 |
| `@sysdig/secure-mcp-server` (npm, v0.0.9 when checked; source repo `draios/secure-mcp-server`) | official | https://www.npmjs.com/package/@sysdig/secure-mcp-server | stdio (default) or http (`SYSDIG_MCP_TRANSPORT=http`, port 8808) | `SYSDIG_SECURE_API_TOKEN` + `SYSDIG_SECURE_URL` (or `SYSDIG_MCP_API_TOKEN` / `SYSDIG_MCP_API_HOST`) | 2026-12 |
| `sysdiglabs/sysdig-mcp-server` | official (Monitor only since v2.0.0) | https://github.com/sysdiglabs/sysdig-mcp-server | stdio, streamable-http, sse | `SYSDIG_MCP_API_HOST`, `SYSDIG_MCP_API_TOKEN` | 2026-12 |
| `sysdig/skills` (Sysdig's own agent skills, uses the Secure MCP server) | official | https://github.com/sysdig/skills | n/a | n/a | 2026-12 |

Notes:
- The `sysdiglabs/sysdig-mcp-server` repository **removed** the Secure tools (`list_runtime_events`,
  `get_event_info`, `get_event_process_tree`) in its v2 release. It now serves Sysdig Monitor only
  (`k8s_list_*` tools, permission `metrics-data.read`). Use the Secure MCP server for security work.
- Sysdig says the Secure MCP tool list "is not exhaustive and changes between releases". Tool names below
  come from the npm package README and its `registerTool(...)` calls (v0.0.9). After connecting, list them
  with `/mcp` in Claude Code (or a `tools/list` call) and update `capabilities.yaml` if they changed.
- The hosted server is rate limited to **20 requests per 10 seconds and 5 concurrent calls per customer**.

## Setup

Pick one region host (US East `https://secure.sysdig.com`, US West AWS `https://us2.app.sysdig.com`,
US West GCP `https://app.us4.sysdig.com`, others in the Sysdig "SaaS regions and IP ranges" page).

### Claude Code
```bash
# Hosted, OAuth (recommended by Sysdig: no token on disk)
claude mcp add --transport http sysdig-secure https://us2.app.sysdig.com/mcp/secure

# Local stdio with a read-only service-account token
claude mcp add sysdig-secure --transport stdio \
  --env SYSDIG_SECURE_API_TOKEN='${SYSDIG_SECURE_API_TOKEN}' \
  --env SYSDIG_SECURE_URL='${SYSDIG_SECURE_URL}' \
  -- npx -y @sysdig/secure-mcp-server@0.0.9
```
Or copy `mcp.json` from this folder into the project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "sysdig-secure": {
      "type": "local",
      "command": ["npx", "-y", "@sysdig/secure-mcp-server@0.0.9"],
      "environment": {
        "SYSDIG_SECURE_API_TOKEN": "{env:SYSDIG_SECURE_API_TOKEN}",
        "SYSDIG_SECURE_URL": "{env:SYSDIG_SECURE_URL}"
      },
      "enabled": true
    }
  }
}
```
Hosted alternative: `"sysdig-secure": {"type": "remote", "url": "https://us2.app.sysdig.com/mcp/secure", "headers": {"Authorization": "Bearer {env:SYSDIG_SECURE_API_TOKEN}"}}`.

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.sysdig-secure]
command = "npx"
args = ["-y", "@sysdig/secure-mcp-server@0.0.9"]
env = { SYSDIG_SECURE_URL = "https://us2.app.sysdig.com" }
env_vars = ["SYSDIG_SECURE_API_TOKEN"]   # forwarded from your shell; TODO-verify key name against your Codex version
```

## Least privilege

Create **two** Sysdig team-based service accounts (Settings > Service Accounts) rather than using a personal API token:

| Credential | Use | Permissions |
|---|---|---|
| `sysdig-read` | Tiers R/E: events, threats, vulns, posture, identity findings, SysQL | Read-only team role. Sysdig documents `policy-events.read` for the Events Feed and `sage.exec` + `risks.read` for SysQL. Other read permissions per Sysdig role editor: TODO-verify the exact permission names for vulnerability, posture and Threats Engine reads. |
| `sysdig-response` | Tier C/D: Response Actions | Role that adds Response Actions execution only, scoped to the teams/zones you allow. TODO-verify exact permission name in the role editor. Keep it out of the default agent config. |

- Scope service accounts to a team whose zone covers only the clusters/accounts the agent should see.
- `get_cloud_account` can return **decrypted cloud credentials** (per the tool description). Do not give the agent
  a role that allows it, or deny that tool in the client.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` | R | `get_event_info`, `get_threats_engine_threat`, `get_threats_engine_group` | Runtime event / threat details |
| `siem.get_alert` | R | `get_event_info` | Same object, when Sysdig acts as alert source |
| `siem.search` | R | `list_runtime_events` (filter DSL), `count_runtime_events`, `runtime_events_timeseries` | Events filter language, see skill `references/queries.md` |
| `edr.search_telemetry` | R | `list_runtime_events`, `discover_runtime_event_field_values` | Sysdig keeps detections, not full syscall telemetry. Captures give raw syscalls. |
| `edr.process_tree` | R | `get_event_process_tree` | Per event |
| `edr.host_info` | R | `run_sysql` (host/workload nodes), API | |
| `k8s.inventory` | R | `run_sysql`, `list_threats_engine_resources_by_group` | |
| `k8s.audit_logs` | R | `list_runtime_events` with `sourceType`/`source` filter for k8s audit | TODO-verify source values in your tenant with `discover_runtime_event_field_values` |
| `cloud.audit_logs` | R | `list_runtime_events` filtered on cloud originators (CloudTrail/Azure/GCP) | Only detections, not the full trail |
| `cloud.inventory` | R | `run_sysql`, `list_cloud_accounts` | |
| `cspm.findings` | R | `list_posture_findings`, `list_posture_findings_by_resource`, `list_posture_controls` | |
| `cloud.iam_policies` | R | `list_identity_findings`, `list_identity_findings_by_identity_check` | CIEM view |
| `vuln.findings` | R | `list_vulnerability_findings`, `..._by_image`, `..._by_resource`, `list_runtime_scan_results`, `get_scan_result` | |
| `ti.reports` | R | `fetch_threat_intelligence_feed` | Sysdig threat-center articles |
| `edr.collect_artifacts` | R* | `submit_response_action` with capture/file-acquire type | Creates a capture; check `get_capture_storage` first. Still gated: it uses the response credential. |
| `edr.kill_process` | C | `submit_response_action` (`KILL_PROCESS`) | **Irreversible** per Sysdig; treat as gated C |
| `edr.isolate_host` / `edr.release_host` | C | `submit_response_action` (`ISOLATE_NETWORK`) / `undo_response_action` | Isolation is a Kubernetes NetworkPolicy on the workload |
| `edr.quarantine_file` | C | `submit_response_action` (file quarantine type) | TODO-verify type name with `list_response_actions` |
| `edr.remediate_host` | D | `submit_response_action` (`KILL_CONTAINER`, `DELETE_POD`) | Destructive |
| `case.update` | R* | `update_remediation_job` | Remediation workflow only |

## Tier C/D actions exposed by the Secure MCP server (gate or deny)

| Tool | Effect | Tier |
|---|---|---|
| `submit_response_action` | Runs any Response Action (kill process/container, pause/stop container, delete pod, isolate network, quarantine, capture). Annotated destructive by Sysdig. | C/D |
| `undo_response_action` | Reverts a reversible action (removes isolation NetworkPolicy, unpauses) | C |
| `create_plan`, `update_plan`, `delete_plan`, `duplicate_plan` | Remediation plan changes | R*/D (delete) |
| `update_remediation_job` | Status/assignee/notes on a remediation job | R* |
| `validate_cloud_account` | Triggers re-validation of a cloud account and persists result | R* |
| `save_skill_state`, `delete_skill_state` | Persists/deletes Bloom skill state in the tenant | R* |
| `get_cloud_account` | Read, but can return decrypted credentials: deny unless needed | sensitive R |
| `test_posture_rego` | Evaluates Rego against sample fixtures only | R |

Claude Code deny example (`.claude/settings.json`):
```json
{"permissions": {"deny": ["mcp__sysdig-secure__submit_response_action", "mcp__sysdig-secure__undo_response_action", "mcp__sysdig-secure__delete_plan", "mcp__sysdig-secure__get_cloud_account"]}}
```
Use `ask` instead of `deny` for `submit_response_action` if responders run the agent.

## Gotchas
- **Time units:** Secure Events API `from`/`to` are **nanoseconds** since epoch. Event counts/timeseries reject
  windows over **336 h (14 days)**. Cursor pagination ignores `from`/`to`.
- **Noise filter:** the MCP server prepends `not originator in ("benchmarks","compliance","cloudsec","scanning","hostscanning")`
  to every runtime-event filter. Direct API calls do not, so add it yourself when you want runtime signal only.
- **Severity codes** are strings `"0"`–`"7"`: 0–3 high, 4–5 medium, 6 low, 7 info.
- **Regions:** API base hosts are `https://api.<region>.sysdig.com` (us1, us2, us3, us4, eu1, eu2, au1, me2, in1);
  UI/MCP hosts differ (`secure.sysdig.com`, `us2.app.sysdig.com`, ...). On-prem: `https://api.<dnsName>`.
- **Capture storage:** GET_LOGS / CAPTURE / FILE_ACQUIRE fail with HTTP 412 if capture storage is not configured.
- **Isolation scope:** network isolation applies to Kubernetes workloads via NetworkPolicy and needs a CNI that enforces policies.
- **Retention:** event and capture retention depend on your plan; check before relying on old data (TODO-verify for your contract).
- Community servers: none recommended; the official ones cover Secure.
