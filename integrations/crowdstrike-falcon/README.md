# CrowdStrike Falcon integration pack

Status label: **`mcp-official`**

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to the CrowdStrike Falcon
platform. The operating skill is `skills/vendors/crowdstrike-falcon/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Falcon Insight EDR / XDR | Alerts (detections), hosts, endpoint telemetry, containment, Real Time Response (RTR) |
| Falcon Next-Gen SIEM (LogScale) | CQL search over EDR, XDR and third-party data; correlation rules |
| Falcon Spotlight / Exposure Management | Vulnerability findings per host and CVE |
| Falcon Identity Protection | Identity entities, risk, authentication timeline (GraphQL) |
| Falcon Fusion SOAR | Search workflows and executions; run on-demand workflows |
| Falcon Intelligence / Recon | Actors, indicators, reports; dark-web and leaked-credential notifications |
| Falcon Cloud Security | CSPM assets, IOM findings, Kubernetes and image vulnerabilities |
| Falcon Discover, Firewall Management, Data Security, Shield (SaaS) | Asset and application inventory, firewall rules, DLP config, SaaS posture |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `falcon-mcp` (self-hosted, PyPI `falcon-mcp`, image `quay.io/crowdstrike/falcon-mcp`) | official | https://github.com/CrowdStrike/falcon-mcp (docs: https://developer.crowdstrike.com/falcon-mcp/) | stdio (default), streamable-http (`--transport streamable-http`) | Falcon API client (OAuth2 client credentials): `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET`, `FALCON_BASE_URL` | 2026-12 (commit 53cb73c, 294 stars) |
| CrowdStrike MCP (hosted inside the Falcon platform) | official | https://docs.crowdstrike.com/r/en-US/pclqa2q2/tefc5682 (Falcon docs, login required) | remote, `TODO-verify` | Falcon user roles and permissions; activity recorded in the Falcon audit log | 2026-12 |
| `crowdstrike-mcp` (willwebster5) | community | https://github.com/willwebster5/crowdstrike-mcp (PyPI `crowdstrike-mcp`) | `TODO-verify` | Falcon API client | 2026-12 (14 stars, last push 2026-09) |

Notes:
- **falcon-mcp is in maintenance mode** (README, 2026-12): security and dependency fixes only; new features ship
  in the hosted **CrowdStrike MCP**, which is available in US-1, US-2 and EU-1. Most hosted tools keep the same
  `falcon_*` names but are reached through discovery (`search_tools` then `execute_tool`). Hosted tool names
  beyond that are `TODO-verify`; list them with `/mcp` in Claude Code or a `tools/list` call. Stay on falcon-mcp
  for US-GOV and other clouds, and for modules only it has (Fusion SOAR, Zero Trust Assessment).
- Community servers: review the code, pin a release or commit, and run with least privilege. They are not
  mapped in `capabilities.yaml`.
- All falcon-mcp tool names below were copied from the server source (`falcon_mcp/modules/*.py`; every tool is
  registered with the `falcon_` prefix) and the module overview (`docs/modules/overview.md`).

## Setup

Create an API client in the Falcon console (**Support and resources → API clients and keys**). Put the secrets
in your shell environment or a secret manager, never in a committed file.

```bash
export FALCON_CLIENT_ID=...          # read client (see least privilege below)
export FALCON_CLIENT_SECRET=...
export FALCON_BASE_URL=https://api.crowdstrike.com   # US-1; see "Regional endpoints"
```

### Claude Code

```bash
uv tool install falcon-mcp   # or: pip install falcon-mcp
claude mcp add falcon -s project \
  -e FALCON_CLIENT_ID='${FALCON_CLIENT_ID}' -e FALCON_CLIENT_SECRET='${FALCON_CLIENT_SECRET}' \
  -e FALCON_BASE_URL='${FALCON_BASE_URL}' \
  -- falcon-mcp --read-only --modules detections,hosts,ngsiem,intel,spotlight,idp,discover,cloud,correlationrules,cases
```

Or copy `mcp.json` from this folder into your project's `.mcp.json`. Tools then appear as `mcp__falcon__falcon_*`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "falcon": {
      "type": "local",
      "command": ["uvx", "falcon-mcp", "--read-only", "--modules", "detections,hosts,ngsiem,intel,spotlight,idp,discover,cloud,correlationrules,cases"],
      "environment": {
        "FALCON_CLIENT_ID": "{env:FALCON_CLIENT_ID}",
        "FALCON_CLIENT_SECRET": "{env:FALCON_CLIENT_SECRET}",
        "FALCON_BASE_URL": "{env:FALCON_BASE_URL}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.falcon]
command = "uvx"
args = ["falcon-mcp", "--read-only", "--modules", "detections,hosts,ngsiem,intel,spotlight,idp,discover,cloud,correlationrules,cases"]
env_vars = ["FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET", "FALCON_BASE_URL"]
```

(`env_vars` forwards variables from your shell; if your Codex version lacks it, use an `env = { ... }` table filled
from a secret manager at launch, never a literal secret.)

### Useful server flags (from the falcon-mcp README)

| Flag / env | Effect |
|---|---|
| `--read-only` / `FALCON_MCP_READ_ONLY` | Registers no tool that mutates tenant state. **Use for the read server.** |
| `--modules a,b` | Enable modules (all-or-nothing per module, including its write tools) |
| `--tools x,y` / `FALCON_MCP_TOOLS` | Allow-list exact tools |
| `--exclude-tools x` / `FALCON_MCP_EXCLUDE_TOOLS` | Drop tools from enabled modules |
| `--dynamic` / `FALCON_MCP_DYNAMIC` | Replace the tool surface with `falcon_list_enabled_tools`, `falcon_search_tools`, `falcon_execute_tool` (saves context) |
| `--transport streamable-http --api-key ...` | HTTP mode. **Unauthenticated by default**: never bind beyond localhost without `--api-key`. |

## Least privilege

Use **two API clients** and two MCP server entries.

**Read client (tiers R/E)** — run with `--read-only`:
`Alerts:read`, `Hosts:read`, `Host Groups:read`, `NGSIEM:read` (the NGSIEM module lists `NGSIEM:write` too because the
search API is job-based: starting a query job needs it; `TODO-verify` in your tenant whether read alone suffices),
`Vulnerabilities:read`, `Assets:read`, `IOC Management:read`, `Actors/Indicators/Reports (Falcon Intelligence):read`,
`Identity Protection Entities/Detections/Timeline/Assessment:read` (+ `Identity Protection GraphQL:write`, which the
GraphQL query endpoint requires per the module overview), `Cloud Security API Assets/Detections/Risks:read`,
`Falcon Container Image:read`, `Correlation Rules:read`, `Real time response:read`, `real-time-response-audit:read`,
`Quarantined Files:read`, `Cases:read`, `Case Templates:read`, `Workflows:read`, `Firewall Management:read`.

**Response client (tier C/D)** — separate credentials, separate server entry, gated by approval:
`Hosts:write` (contain / lift containment), `IOC Management:write` (block hashes, domains, IPs),
`Real time response:write` (session + read-only commands) and, only if the team uses them, `Real time response (admin):write`
(active responder / admin commands such as kill and file removal), `Quarantined Files:write`, `Alerts:write`
(status/assign/comment, allowed as `siem.update_alert`), `Cases:write`, `Workflows:write` (run Fusion workflows).

Never grant `Delete Managed Assets:write`, policy/exclusion write scopes or `Custom IOA Rules:write` to an agent
client unless detection engineering explicitly needs it; those change protection for the whole fleet.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` | R | `falcon_search_detections`, `falcon_get_detection_details` | Alerts API v2 (detects API is retired) |
| `edr.process_tree` | R | `falcon_search_ngsiem` (CQL over `ProcessRollup2`) | No dedicated tree tool; rebuild by `TargetProcessId`/`ParentProcessId` (see queries.md) |
| `edr.host_info` | R | `falcon_search_hosts`, `falcon_get_host_details` | |
| `edr.search_telemetry` | R | `falcon_search_ngsiem` | Repository `search-all` or `investigate_view` |
| `edr.file_prevalence` | R | `falcon_search_ngsiem`; API `GET /indicators/aggregates/devices-count/v1` | API counts hosts that observed a custom IOC value |
| `edr.collect_artifacts` | R | `falcon_run_rtr_read_only_command_and_wait` (`ls`, `ps`, `cat`, `filehash`, `reg`) | File `get` / memory dump need RTR active responder via API or console |
| `edr.isolate_host` / `edr.release_host` | C | API `POST /devices/entities/devices-actions/v2?action_name=contain` / `lift_containment` | **No falcon-mcp tool**; use the script or console |
| `edr.kill_process` | C | API RTR active-responder command `kill` | `TODO-verify` command list in your RTR role |
| `edr.quarantine_file` | C | manual / prevention policy; `falcon_update_quarantined_files` manages existing quarantine records | Releasing from quarantine is also tier C |
| `edr.add_ioc_block` | C | `falcon_add_ioc` (action `prevent` for hashes; `detect` for domains/IPs), `falcon_remove_iocs` | API `POST /iocs/entities/indicators/v1` |
| `edr.remediate_host` | D | manual (RTR admin scripts, Fusion workflow, reimage) | Named approver required |
| `siem.search` | R | `falcon_search_ngsiem` | dialect `cql` |
| `siem.get_alert` | R | `falcon_get_detection_details` | |
| `siem.update_alert` | R* | `falcon_update_detections` | Status, assignee, comment, tags |
| `siem.list_rules` | R | `falcon_search_correlation_rules` | |
| `siem.deploy_rule` | C | `falcon_create_correlation_rule`, `falcon_update_correlation_rule` | Through detection-engineering review |
| `idp.get_user`, `idp.signin_logs` | R | `falcon_idp_investigate_entity` | Identity Protection licence needed |
| `idp.disable_user`, `idp.revoke_sessions`, `idp.reset_credentials` | C | manual (Identity Protection policy rules / Fusion workflow / the IdP itself) | Prefer the IdP's own integration |
| `vuln.findings` | R | `falcon_search_vulnerabilities` | Spotlight FQL |
| `ti.lookup` | E | `falcon_search_indicators` | CrowdStrike intel (tenant-licensed) |
| `ti.reports` | R | `falcon_search_reports`, `falcon_search_actors`, `falcon_get_mitre_report` | |
| `sandbox.submit` | E | API `POST /samples/entities/samples/v2` then `POST /falconx/entities/submissions/v1` | Ask first for non-public files |
| `asset.lookup` | R | `falcon_search_managed_assets`, `falcon_search_unmanaged_assets`, `falcon_search_applications` | Discover |
| `cspm.findings` | R | `falcon_search_iom_findings`, `falcon_search_cloud_risks` | |
| `cloud.inventory` | R | `falcon_search_cspm_assets`, `falcon_get_cloud_asset_insights` | |
| `k8s.inventory` | R | `falcon_search_kubernetes_containers`, `falcon_search_images_vulnerabilities` | |
| `fw.get_rules` | R | `falcon_search_firewall_rules`, `falcon_search_firewall_rule_groups`, `falcon_search_firewall_policy_rules` | Host firewall |
| `dlp.policies` | R | `falcon_search_data_security_entities`, `falcon_get_data_security_entities` | Data Security config |
| `case.search` / `case.get` | R | `falcon_search_cases`, `falcon_get_cases` | |
| `case.create` / `case.update` | R* | `falcon_create_case`, `falcon_update_case`, `falcon_add_case_alert_evidence` | |

## Tier C/D actions the server exposes (gate or deny)

falcon-mcp annotates these tools as mutating (`readOnlyHint=False`); `--read-only` removes all of them.
Deny them in the read server's client permissions, and allow only the ones you need on the response server:

- Response / containment: `falcon_add_ioc`, `falcon_remove_iocs`, `falcon_update_quarantined_files`,
  `falcon_delete_quarantined_files`, `falcon_execute_workflow` (Fusion workflows can do anything the workflow does:
  treat as tier C/D by workflow content), `falcon_manage_host_grouping_tags`, `falcon_perform_host_group_action`.
- RTR sessions: `falcon_init_rtr_session`, `falcon_pulse_rtr_session`, `falcon_execute_rtr_read_only_command`,
  `falcon_run_rtr_read_only_command_and_wait`, `falcon_delete_rtr_session` (read-only commands, but they open a
  live session on the host: allow for N2 collection, log every use).
- Protection posture (deny for agents by default, tier C/D): `falcon_create_policy`, `falcon_update_policy`,
  `falcon_delete_policies`, `falcon_perform_policy_action`, `falcon_set_policy_precedence`, `falcon_create_exclusion`,
  `falcon_update_exclusion`, `falcon_delete_exclusions`, `falcon_create_ioa_rule_group`, `falcon_update_ioa_rule_group`,
  `falcon_delete_ioa_rule_groups`, `falcon_create_ioa_rule`, `falcon_update_ioa_rule`, `falcon_delete_ioa_rules`,
  `falcon_create_firewall_rule_group`, `falcon_delete_firewall_rule_groups`, `falcon_create_host_group`,
  `falcon_update_host_group`, `falcon_delete_host_groups`, `falcon_create_cspm_suppression_rule`,
  `falcon_delete_cspm_suppression_rules`, `falcon_create_data_security_entity`, `falcon_update_data_security_entity`,
  `falcon_dismiss_shield_check`.
- Detection content: `falcon_create_correlation_rule`, `falcon_update_correlation_rule`, `falcon_delete_correlation_rules`.
- Alert / case state (R*, allowed with audit): `falcon_update_detections`, `falcon_create_case`, `falcon_update_case`,
  `falcon_add_case_alert_evidence`, `falcon_add_case_event_evidence`, `falcon_manage_case_tags`,
  `falcon_launch_scheduled_report`.
- AI agents: `falcon_invoke_agentworks_agent` (runs a Charlotte AI agent; gate like a workflow).

Containment (`contain` / `lift_containment`) is **not** in falcon-mcp; it goes through the API script with
`--execute --confirm`, or the console.

## Gotchas

- **Regional endpoints** (falcon-mcp credentials guide): US-1 `https://api.crowdstrike.com`, US-2
  `https://api.us-2.crowdstrike.com`, EU-1 `https://api.eu-1.crowdstrike.com`, US-GOV
  `https://api.laggar.gcw.crowdstrike.com`. A token from one cloud does not work in another.
- **Legacy APIs retired:** the Detects API was replaced by Alerts, and the Incidents API was deprecated with removal
  announced for March 2026 (FalconPy endpoint notes). Use Alerts, NG-SIEM and Cases instead.
- **Rate limits:** the Falcon API enforces per-customer request limits and returns HTTP 429 with rate-limit
  headers; exact numbers are in the gated Falcon docs (`TODO-verify`). The script backs off on 429.
- **NG-SIEM search is asynchronous** (start job, poll, read events) and bounded by your NG-SIEM retention; very wide
  queries can time out. Start narrow (host, hash, 24 h).
- **Alert IDs are composite IDs** (`<cid>:<type>:...`); pass them unchanged.
- **RTR** needs the host online; sessions expire after inactivity. Read-only commands still leave an audit trail on
  the host and in Falcon, which is desirable.
- **Containment** cuts all network traffic except to the Falcon cloud (and any containment allowlist in policy).
  Do not contain domain controllers, hypervisors or OT gateways without the owner's approval.
- **Context size:** enabling every module registers 200+ tools. Use `--modules` or `--dynamic`.

The response server in `mcp.json` uses `--tools` to register only the response tools it needs (with `--tools` alone,
no modules load). Module names accepted by `--modules`: `agentworks, cases, cloud, correlationrules, customioa,
datasecurity, detections, discover, exclusions, firewall, fusion, guardian, hostgroups, hosts, idp, intel, ioc,
ngsiem, policies, quarantine, recon, rtr, scheduledreports, sensorusage, serverless, shield, spotlight,
zerotrustassessment` (from the server's module registry).
