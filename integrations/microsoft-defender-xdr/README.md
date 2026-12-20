# Microsoft Defender XDR integration pack

Connects the repository's capabilities to **Microsoft Defender XDR** (the unified Microsoft Defender portal):
Defender for Endpoint (MDE), Defender for Identity (MDI), Defender for Office 365 (MDO), Defender for Cloud Apps
(MDA), Advanced Hunting (KQL), incidents and alerts, exposed through the Microsoft Graph Security API and the
Defender for Endpoint API.

Vendor operating skill: [`skills/vendors/microsoft-defender-xdr/SKILL.md`](../../skills/vendors/microsoft-defender-xdr/SKILL.md).
Related packs: `microsoft-sentinel` (SIEM workspace and data lake), `microsoft-entra-id` (identity response),
`microsoft-purview` (DLP, eDiscovery), `microsoft-defender-for-cloud` (CSPM/CWPP).

## Products covered

| Product | Data / actions reached through |
|---|---|
| Defender XDR incidents and alerts | Graph `security/incidents`, `security/alerts_v2`; MCP triage tools |
| Advanced Hunting (all Defender tables, KQL) | Graph `security/runHuntingQuery`; MCP `RunAdvancedHuntingQuery` |
| Defender for Endpoint devices, files, IPs, indicators, machine actions, TVM | MDE API `https://api.security.microsoft.com/api/...`; MCP triage tools (read) |
| Defender for Identity | Advanced Hunting `Identity*` tables (read); user response through Entra ID / Graph |
| Defender for Office 365 | Advanced Hunting `Email*` tables (read); purge through the portal "Take action" (manual) |
| Defender for Cloud Apps | Advanced Hunting `CloudAppEvents` (read) |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Microsoft Sentinel MCP server, **triage collection** | official (Microsoft) | Endpoint `https://sentinel.microsoft.com/mcp/triage`; docs https://learn.microsoft.com/en-us/azure/sentinel/datalake/sentinel-mcp-triage-tool | Streamable HTTP (remote) | Interactive Entra ID sign-in (OAuth) as the analyst; at least **Security Reader** | 2026-12 |
| Defender-MCP (MenkW) | community | https://github.com/MenkW/Defender-MCP (MIT, ~12 stars, Node/TypeScript) | stdio (`node dist/index.js`) | Entra app registration, client secret (`DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, `DEFENDER_CLIENT_SECRET`) | 2026-12 |

Notes on the official server:
- The triage collection works with **Defender XDR / MDE alone** (no Sentinel workspace needed). Its prerequisites
  are "Microsoft Defender XDR, Microsoft Defender for Endpoint, or Microsoft Sentinel onboarded to the Defender portal".
- It is **read-only**: no isolate, block or update tools. Response actions go through the API (see below).
- It only works in your **home tenant** (no guest / delegated / multi-tenant access), and it cannot query the Sentinel
  data lake (use the `microsoft-sentinel` pack's data exploration collection for that).
- Microsoft documents clients VS Code, Security Copilot, Copilot Studio and Foundry. Claude Code, OpenCode and Codex
  support remote HTTP MCP with OAuth, but compatibility with this server's Entra sign-in is `TODO-verify`.
- Tool names (copied from the Microsoft Learn page): `ListIncidents`, `GetIncidentById`, `ListAlerts`, `GetAlertByID`,
  `FetchAdvancedHuntingTablesOverview`, `FetchAdvancedHuntingTablesDetailedSchema`, `RunAdvancedHuntingQuery`,
  `GetDefenderFileInfo`, `GetDefenderFileStatistics`, `GetDefenderFileAlerts`, `GetDefenderFileRelatedMachines`,
  `ListDefenderIndicators`, `ListDefenderInvestigations`, `GetDefenderInvestigation`, `GetDefenderIpAlerts`,
  `GetDefenderIpStatistics`, `GetDefenderMachine`, `GetDefenderMachineAlerts`, `GetDefenderMachineLoggedOnUsers`,
  `GetDefenderMachineVulnerabilities`, `FindDefenderMachineByIp`, `ListDefenderRemediationActivities`,
  `GetDefenderRemediationActivity`, `ListUserRelatedAlerts`, `ListUserRelatedMachines`,
  `ListDefenderMachinesByVulnerability`, `ListDefenderVulnerabilitiesBySoftware`.
- Hash quirk: `GetDefenderFileAlerts` and `GetDefenderFileRelatedMachines` accept **SHA-1 only**; MD5 is not supported
  by any file tool. Prefer SHA-1 when chaining file tools.

> **Community server warning (Defender-MCP):** it exposes write actions (device isolation, AV scan, restrict code
> execution, live response, indicator create/delete, alert and incident updates). Exact tool names are not listed in
> its README: `TODO-verify` with `/mcp` or `tools/list`. Review the code, pin a commit, give it a read-only app
> registration unless you deliberately want response, and deny its write tools in the client.

## Setup

### Claude Code
```bash
# Official, read-only triage collection (remote HTTP; sign in with Entra when prompted)
claude mcp add --transport http defender-triage https://sentinel.microsoft.com/mcp/triage
# then run /mcp in Claude Code to authenticate and list tools
```
Or merge [`mcp.json`](mcp.json) into your project `.mcp.json`.

Community server (optional, review first):
```bash
git clone https://github.com/MenkW/Defender-MCP.git && cd Defender-MCP && git checkout <pinned-commit> && npm install && npm run build
claude mcp add defender-community -e DEFENDER_TENANT_ID=${DEFENDER_TENANT_ID} -e DEFENDER_CLIENT_ID=${DEFENDER_CLIENT_ID} \
  -e DEFENDER_CLIENT_SECRET=${DEFENDER_CLIENT_SECRET} -- node /path/to/Defender-MCP/dist/index.js
```

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "defender-triage": { "type": "remote", "url": "https://sentinel.microsoft.com/mcp/triage", "enabled": true }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.defender-triage]
url = "https://sentinel.microsoft.com/mcp/triage"
# OAuth: run `codex mcp login defender-triage` (Entra sign-in compatibility: TODO-verify)
```

### API (no MCP, or for response actions)
Use `skills/vendors/microsoft-defender-xdr/scripts/microsoft_defender_xdr_api.py` (stdlib Python). See
`skills/vendors/microsoft-defender-xdr/references/api.md`. Environment variables:
`AZURE_TENANT_ID`, `MDE_READ_CLIENT_ID`, `MDE_READ_CLIENT_SECRET` (read app) and, only on response workers,
`MDE_RESPONSE_CLIENT_ID`, `MDE_RESPONSE_CLIENT_SECRET`. Optional `MDE_API_BASE` (regional host).

## Least privilege

Use **two Entra app registrations** (or two managed identities): one read-only for agents, one response app that only
a gated workflow can use.

| App | API | Permissions (application) | Tier |
|---|---|---|---|
| Read | Microsoft Graph | `SecurityIncident.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` | R |
| Read | WindowsDefenderATP | `Machine.Read.All`, `Alert.Read.All`, `File.Read.All`, `Ip.Read.All` (TODO-verify name), `User.Read.All` (logon users), `Ti.Read.All` (TODO-verify name), `Vulnerability.Read.All` (TODO-verify name) | R |
| Triage (optional) | Microsoft Graph | `SecurityIncident.ReadWrite.All`, `SecurityAlert.ReadWrite.All` (status, classification, comments only) | R* |
| Forensics | WindowsDefenderATP | `Machine.CollectForensics` (investigation package) | R (per contract) |
| Response | WindowsDefenderATP | `Machine.Isolate`, `Machine.StopAndQuarantine`, `Machine.Scan` (TODO-verify), `Machine.RestrictExecution` (TODO-verify), `Ti.ReadWrite.All` | C |
| Identity response | Microsoft Graph | `User.RevokeSessions.All`; disable user needs a user-write permission (see `microsoft-entra-id` pack) | C |

Interactive MCP users: **Security Reader** is enough for the triage collection. With Defender unified RBAC, scope the
analyst's role to the device groups they own; the MCP server inherits it.

## Capability map

| Capability | Tier | MCP tool (defender-triage) / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `RunAdvancedHuntingQuery`; API `POST graph/v1.0/security/runHuntingQuery` | Dialect `kql`. Call `FetchAdvancedHuntingTablesDetailedSchema` first |
| `siem.get_alert` | R | `GetAlertByID`, `ListAlerts`; API `GET security/alerts_v2/{id}` | Alerts include evidence |
| `siem.update_alert` | R* | API `PATCH security/alerts_v2/{id}` / `security/incidents/{id}` (TODO-verify body) | Not in MCP |
| `siem.list_rules` | R | manual (portal: Detection rules); Graph beta `security/rules/detectionRules` TODO-verify | |
| `siem.deploy_rule` | C | manual / TODO-verify | Custom detection rules |
| `case.search` / `case.get` | R | `ListIncidents`, `GetIncidentById`; API `GET security/incidents` | Defender incident = case |
| `edr.get_alert` | R | `GetAlertByID`, `GetDefenderMachineAlerts` | |
| `edr.process_tree` | R | `RunAdvancedHuntingQuery` over `DeviceProcessEvents` | Rebuild by `InitiatingProcess*` columns; see queries.md |
| `edr.search_telemetry` | R | `RunAdvancedHuntingQuery` (`Device*Events`) | 30 days in Advanced Hunting |
| `edr.host_info` | R | `GetDefenderMachine`, `GetDefenderMachineLoggedOnUsers`; API `GET /api/machines/{id}` | |
| `edr.file_prevalence` | R | `GetDefenderFileStatistics`, `GetDefenderFileRelatedMachines`; API `GET /api/files/{sha1}/stats` | SHA-1 preferred |
| `edr.collect_artifacts` | R | API `POST /api/machines/{id}/collectInvestigationPackage` | Live response files: manual/TODO-verify |
| `edr.isolate_host` / `edr.release_host` | C | API `POST /api/machines/{id}/isolate` / `unisolate` | Not in official MCP |
| `edr.kill_process` | C | manual (Live Response `processes`/`remediate`), or `StopAndQuarantineFile` by SHA-1 | |
| `edr.quarantine_file` | C | API `POST /api/machines/{id}/StopAndQuarantineFile` | Windows only; SHA-1 |
| `edr.add_ioc_block` | C | API `POST /api/indicators`; check `ListDefenderIndicators` first | Limit 15,000 active indicators |
| `edr.remediate_host` | D | manual (portal; reimage through Intune/ITSM) | |
| `idp.signin_logs` | R | `RunAdvancedHuntingQuery` over `EntraIdSignInEvents`, `IdentityLogonEvents` | Raw Entra logs: `microsoft-entra-id` pack |
| `idp.audit_logs` | R | `RunAdvancedHuntingQuery` over `IdentityDirectoryEvents`, `CloudAppEvents` | |
| `idp.revoke_sessions` | C | API Graph `POST /users/{id}/revokeSignInSessions` | Prefer the Entra pack |
| `idp.disable_user` | C | API Graph `PATCH /users/{id}` `accountEnabled=false` (see Entra pack); on-prem AD: MDI action (manual) | |
| `email.search` | R | `RunAdvancedHuntingQuery` over `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo` | Metadata only, no bodies |
| `email.get_message` | R | partial: `EmailEvents` metadata; body/headers manual (Explorer / eDiscovery) | |
| `email.mailbox_rules` | R | `RunAdvancedHuntingQuery` over `CloudAppEvents` (`New-InboxRule`, `Set-InboxRule`) | |
| `email.purge` | D | manual (Explorer / AH "Take action" soft or hard delete) | Named approver |
| `email.block_sender` | C | manual (Tenant Allow/Block List) / TODO-verify API | |
| `ti.lookup` | E | partial: `GetDefenderFileInfo` (global prevalence), `GetDefenderIpStatistics` | Not a full TI service |
| `vuln.findings` | R | `GetDefenderMachineVulnerabilities`, `ListDefenderMachinesByVulnerability`, `ListDefenderVulnerabilitiesBySoftware` | |
| `asset.lookup` | R | partial: `GetDefenderMachine` (device group, tags, exposure) | Use CMDB for owner |

## Tier C/D actions exposed by MCP servers (gate or deny)

- **Official triage collection:** none (read-only). Advanced Hunting is read-only.
- **Community Defender-MCP:** isolate / unisolate, AV scan, restrict and unrestrict code execution, live response,
  investigation package, indicator create / import / delete, alert update / batch update / create, incident update.
  Deny these in the client (`permissions.deny` in Claude Code settings) unless covered by `preapproved_actions`.

## Gotchas

- **Token audience:** MDE API tokens must use scope `https://api.securitycenter.microsoft.com/.default` even when
  calling `api.security.microsoft.com`; otherwise `403`. Graph calls use `https://graph.microsoft.com/.default`.
- **Regional hosts:** `us.`, `eu.`, `uk.`, `au.`, `swa.`, `ina.`, `aea.api.security.microsoft.com`. US Government
  clouds use different hosts (see MDE "US Government customers" docs).
- **Legacy MDE hunting API** (`/api/advancedqueries/run`) is being retired (started January 2026): use Graph
  `runHuntingQuery`.
- **Rate limits:** MDE entity and action APIs: 100 calls/min and 1,500/hour. Advanced Hunting: 45 calls/min, 1,500/hour,
  10 min CPU per hour, 3 h per day, 200 s per query, 100,000 rows, 50 MB result (MDE API page; assume the same for Graph,
  TODO-verify). `429` bodies say whether the limit was calls or CPU.
- **Retention:** Advanced Hunting holds 30 days by default (longer only through Sentinel / data lake).
- **Time columns:** `Timestamp` in Defender tables, `TimeGenerated` when the same table is queried in Sentinel.
- **Device groups:** delegated tokens and MCP results only include devices the user's RBAC scope allows; an empty
  result can mean "no permission", not "not found".
- Isolation of devices behind a full-tunnel VPN can cut them off from MDE itself; use split tunnelling.
