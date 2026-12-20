# Microsoft Sentinel integration pack

Status: `mcp-official` (Microsoft-hosted Sentinel MCP server, remote HTTP) plus `api` (Azure Resource Manager
`Microsoft.SecurityInsights` and the Azure Monitor Logs query API).

Vendor operating skill: [`skills/vendors/microsoft-sentinel/SKILL.md`](../../skills/vendors/microsoft-sentinel/SKILL.md)

## Products covered

- Microsoft Sentinel (SIEM) on a Log Analytics workspace: incidents, alerts, entities, analytics rules,
  watchlists, threat intelligence, playbooks (Logic Apps).
- Microsoft Sentinel data lake (KQL over long-retention lake tables).
- Microsoft Sentinel in the Defender portal (unified SecOps): the MCP **triage** collection also exposes
  Defender XDR / Defender for Endpoint incidents, alerts, devices, files, IPs and advanced hunting.
  Defender-specific response actions (isolate device, indicators) belong to a Defender pack, not this one.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Sentinel MCP: **data exploration** collection | official (Microsoft-hosted) | `https://sentinel.microsoft.com/mcp/data-exploration` — docs: https://learn.microsoft.com/azure/sentinel/datalake/sentinel-mcp-data-exploration-tool | streamable HTTP | Microsoft Entra ID sign-in (interactive OAuth in the client) | 2026-12 |
| Sentinel MCP: **triage** collection | official (Microsoft-hosted) | `https://sentinel.microsoft.com/mcp/triage` — docs: https://learn.microsoft.com/azure/sentinel/datalake/sentinel-mcp-triage-tool | streamable HTTP | Entra ID sign-in | 2026-12 |
| Sentinel MCP: Security Copilot agent creation collection | official | `https://sentinel.microsoft.com/mcp/security-copilot-agent-creation` | streamable HTTP | Entra ID | 2026-12 (not mapped: builds agents, not SOC data access) |
| Sentinel MCP: custom tools (your saved KQL as tools) | official feature | https://learn.microsoft.com/azure/sentinel/datalake/sentinel-mcp-create-custom-tool | HTTP | Entra ID | 2026-12 |
| Azure MCP Server (`monitor` namespace: Log Analytics workspace log query) | official (Microsoft, `microsoft/mcp`) | https://github.com/microsoft/mcp (`npx -y @azure/mcp@latest server start`) | stdio | Azure credential chain (Azure CLI login, managed identity, env service principal) | 2026-12 |
| dstreefkerk/ms-sentinel-mcp-server | community — **archived** | https://github.com/dstreefkerk/ms-sentinel-mcp-server | n/a | n/a | 2026-12: README says the implementation was removed; do not use |

Tool overview page: https://learn.microsoft.com/azure/sentinel/datalake/sentinel-mcp-tools-overview

### Confirmed tool names (copied from Microsoft Learn, 2026-12)

**Data exploration collection:** `search_tables`, `query_lake`, `list_sentinel_workspaces`,
`analyze_user_entity`, `analyze_url_entity`, `get_entity_analysis`, graph tools (preview) `find_blastradius`,
`find_walkable_paths`, `find_exposure_perimeter`, `find_connected_nodes`, `find_nodes`, `get_graph_context`.

**Triage collection:** `ListIncidents`, `GetIncidentById`, `ListAlerts`, `GetAlertByID`,
`FetchAdvancedHuntingTablesOverview`, `FetchAdvancedHuntingTablesDetailedSchema`, `RunAdvancedHuntingQuery`,
`GetDefenderFileInfo`, `GetDefenderFileStatistics`, `GetDefenderFileAlerts`, `GetDefenderFileRelatedMachines`,
`ListDefenderIndicators`, `ListDefenderInvestigations`, `GetDefenderInvestigation`, `GetDefenderIpAlerts`,
`GetDefenderIpStatistics`, `GetDefenderMachine`, `GetDefenderMachineAlerts`, `GetDefenderMachineLoggedOnUsers`,
`GetDefenderMachineVulnerabilities`, `FindDefenderMachineByIp`, `ListDefenderRemediationActivities`,
`GetDefenderRemediationActivity`, `ListUserRelatedAlerts`, `ListUserRelatedMachines`,
`ListDefenderMachinesByVulnerability`, `ListDefenderVulnerabilitiesBySoftware`.

**Azure MCP Server:** in the default *namespace* mode each Azure service is one tool (for example `monitor`)
that routes to operations such as `monitor workspace log query`, `monitor workspace list`, `monitor table list`.
Exact per-operation tool names in `--mode all` are `TODO-verify` (list them with `/mcp` in Claude Code or a
`tools/list` call).

Every tool listed above is read-only as documented. Client-side tool names take the form
`mcp__<server-name>__<tool>`, so with the server names used in `mcp.json` the triage incident list is
`mcp__sentinel-triage__ListIncidents`.

## Prerequisites

- Data exploration collection: Sentinel **data lake** onboarded (graph tools also need the lake onboarded to
  the Defender portal and Exposure Management read access).
- Triage collection: Defender XDR / MDE, or Sentinel onboarded to the Defender portal. Works only in your home
  tenant (no guest / delegated access); you cannot pick the Sentinel workspace; it cannot query the lake.
- Entity analyzer tools consume **Security Compute Units** and need the *Security Copilot Contributor* role.

## Setup

### Claude Code

```bash
claude mcp add --transport http sentinel-data   https://sentinel.microsoft.com/mcp/data-exploration
claude mcp add --transport http sentinel-triage https://sentinel.microsoft.com/mcp/triage
# then run /mcp and complete the Entra sign-in for each server
# Optional, for classic Log Analytics workspaces (stdio, read-only tools only):
claude mcp add azure-mcp -- npx -y @azure/mcp@latest server start --namespace monitor --read-only
```

Microsoft documents the hosted server with VS Code, Security Copilot, Copilot Studio and Foundry. Whether the
Entra OAuth flow completes from Claude Code, OpenCode and Codex is `TODO-verify`; if it does not, bridge it
with `npx -y mcp-remote <url>` (community bridge, review and pin it) or use the Azure MCP Server / the API
script instead. Project-scoped config: copy [`mcp.json`](mcp.json) to `.mcp.json`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "sentinel-data":   { "type": "remote", "url": "https://sentinel.microsoft.com/mcp/data-exploration", "enabled": true },
    "sentinel-triage": { "type": "remote", "url": "https://sentinel.microsoft.com/mcp/triage", "enabled": true },
    "azure-mcp": {
      "type": "local",
      "command": ["npx", "-y", "@azure/mcp@latest", "server", "start", "--namespace", "monitor", "--read-only"],
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.sentinel-data]
url = "https://sentinel.microsoft.com/mcp/data-exploration"

[mcp_servers.sentinel-triage]
url = "https://sentinel.microsoft.com/mcp/triage"

[mcp_servers.azure-mcp]
command = "npx"
args = ["-y", "@azure/mcp@latest", "server", "start", "--namespace", "monitor", "--read-only"]
```

Codex remote (streamable HTTP) servers and their OAuth login (`codex mcp login <name>`) depend on your Codex
version: `TODO-verify`. The stdio Azure MCP Server works everywhere.

## Least privilege

| Use | Identity | Role / scope |
|---|---|---|
| MCP tools (tiers R/E) | Analyst user or service principal | **Security Reader** (Entra) is the documented minimum for the Sentinel MCP server; entity analyzer adds *Security Copilot Contributor* |
| API read (`microsoft_sentinel_api.py`) | Read service principal (`SENTINEL_READ_*`) | **Microsoft Sentinel Reader** on the workspace resource group + **Log Analytics Reader** (for the query API) |
| Incident status / comments (R*) | Separate triage SP | **Microsoft Sentinel Responder** |
| Run playbooks (C) | Response SP | **Microsoft Sentinel Playbook Operator** + Responder, scoped to the playbooks' resource group |
| Analytics rules, watchlists (C) | Engineering SP, CI only | **Microsoft Sentinel Contributor** |

Token audiences: ARM `https://management.azure.com/.default`; Logs query API `https://api.loganalytics.io/.default`.
Keep read and response credentials separate (different app registrations); never give the agent
Contributor on the subscription.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `query_lake` (lake) · `RunAdvancedHuntingQuery` (Defender advanced hunting) · API Logs query | Dialect `kql`. Use `search_tables` / `FetchAdvancedHuntingTablesDetailedSchema` first |
| `siem.get_alert` | R | `GetIncidentById` (`includeAlertsData`), `GetAlertByID` · API incident get + `alerts` | |
| `siem.update_alert` | R* | API: incidents Create Or Update (PUT), incident comments | No MCP write tool known |
| `siem.list_rules` | R | API: `alertRules` list | |
| `siem.deploy_rule` | C | API: `alertRules` PUT | Prefer detection-as-code pipeline; Contributor SP |
| `case.search` / `case.get` | R | `ListIncidents`, `GetIncidentById` · API incidents | Sentinel incidents act as cases |
| `case.comment` / `case.update` | R* | API: incident comments PUT, incident PUT | |
| `edr.get_alert` | R | `GetAlertByID`, `GetDefenderMachineAlerts` | Defender data via triage collection |
| `edr.host_info` | R | `GetDefenderMachine`, `GetDefenderMachineLoggedOnUsers` | |
| `edr.search_telemetry` / `edr.process_tree` | R | `RunAdvancedHuntingQuery` on `DeviceProcessEvents` etc. | Tree rebuilt by query (see queries.md) |
| `edr.file_prevalence` | R | `GetDefenderFileStatistics`, `GetDefenderFileRelatedMachines` | SHA-1 for the related-machines tool |
| `idp.signin_logs` / `idp.audit_logs` | R | `query_lake` / API query on `SigninLogs`, `AuditLogs` | |
| `idp.get_user` | R | `analyze_user_entity` + `get_entity_analysis` (costs SCUs) · `IdentityInfo` query | |
| `cloud.audit_logs` | R | Query `AzureActivity`, `AWSCloudTrail`, `GCPAuditLogs` | |
| `ti.lookup` | E | `analyze_url_entity` · query `ThreatIntelIndicators` | Internal TI only; external TI via TI skills |
| `asset.lookup` | R | Query `_GetWatchlist('<alias>')` · API watchlist items | |
| `vuln.findings` | R | `GetDefenderMachineVulnerabilities`, `ListDefenderMachinesByVulnerability` | |
| `edr.isolate_host`, `idp.disable_user`, `idp.revoke_sessions` … | C | API: incident **Run Playbook** (Logic App that performs the action) | Sentinel acts through playbooks; the action's tier is the playbook's tier |
| `fw.block_indicator` / `edr.add_ioc_block` | C | Playbook, or TI indicator + analytics rule; Defender indicators → Defender pack | |

## Tier C/D actions exposed by the MCP servers

The documented Sentinel MCP collections and the Azure MCP Server with `--read-only` expose **no write tools**.
Gate these anyway:
- **Custom Sentinel MCP tools** can wrap any saved query; review them before exposing them.
- **Entity analyzer** (`analyze_user_entity`, `analyze_url_entity`) is read-only but **costs SCUs**; cap use.
- Azure MCP Server **without** `--read-only` exposes write operations across Azure services: always pass
  `--read-only` (or `--namespace monitor` and deny other tools in client permissions).
- API writes (the script's `update-incident`, `comment`, `run-playbook`) require `--execute --confirm`.

## Gotchas

- **Two KQL backends:** `query_lake` hits the data lake (long retention, lake-tier tables); the Logs query API
  and `RunAdvancedHuntingQuery` hit the analytics tier / Defender advanced hunting (30 days in AH). Pick the
  one where the table lives.
- Logs query API limits (published by Azure Monitor): about 500,000 rows / ~64 MB per result, query timeout
  around 10 minutes, per-user throttling (HTTP 429 with `Retry-After`). Summarize server-side.
- ARM throttling returns 429 with `Retry-After`; `$top` max 1000 on incidents list; follow `nextLink`.
- Sovereign clouds use other hosts (`management.usgovcloudapi.net`, `api.loganalytics.us`, China
  `management.chinacloudapi.cn`); the hosted MCP server is documented for the public cloud only (`TODO-verify`
  for GCC).
- Incidents created in the Defender portal are synced; edits to classification there and in Azure may conflict.
  In the unified portal prefer updating in one place.
- `analyze_user_entity` supports at most 7 days and Entra users only; graph queries bill the graph meter.
