# Bitdefender GravityZone integration pack

Status label: **`mcp-community`** (no official Bitdefender MCP server known as of 2026-12).

## Products covered
- **GravityZone Cloud** (Business Security / Premium / Ultra / Enterprise), EDR and XDR incidents, Blocklist,
  network isolation, quarantine, policies, reports.
- **GravityZone On-premises** Control Center: same JSON-RPC API shape at the console host (feature set varies).

API: GravityZone **Public API**, JSON-RPC 2.0 over HTTPS POST, one endpoint per API area and version:
`<CONTROL_CENTER_APIs_ACCESS_URL>/v1.x/jsonrpc/<area>`. Docs: https://www.bitdefender.com/business/support/en/77209-125277-public-api.html

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `@wyre-ai/bitdefender-mcp` (WYRE-AI, 1 star, active 2026-12) | community | https://github.com/WYRE-AI/bitdefender-mcp | stdio (default) or HTTP (`MCP_TRANSPORT=http`) | `BITDEFENDER_API_KEY`, `BITDEFENDER_ACCESS_URL` | 2026-12 |
| `bitdefender-gravityzone-mcp` (npm, maintainer `rookief`, v1.0.1, 2026-03) | community | https://www.npmjs.com/package/bitdefender-gravityzone-mcp (repo `chanont025/bitdefender`, not publicly reachable when checked) | stdio | `BITDEFENDER_API_KEY`, `BITDEFENDER_API_BASE_URL` or `BITDEFENDER_ENV_FILE` | 2026-12 |
| `bitdefender-mcp` (MSPbots.ai, Apache-2.0, Python/FastMCP) | community | https://github.com/MSPbotsAIFramework/bitdefender-mcp | Streamable HTTP | API key; mainly used via their hosted gateway | 2026-12 |

> **Community servers: review before use.** Read the code, pin a commit or version, run with an API key limited to
> the API areas you need, and keep read and response keys separate.

Which one:
- **WYRE-AI** is **read-only by construction** (13 `get*/list*` methods; no isolate, blocklist or incident writes).
  Recommended for investigation. Not on npm when checked: build from source (`npm install && npm run build`,
  then `node dist/index.js`). Tools: `bitdefender_list_endpoints`, `bitdefender_get_endpoint`,
  `bitdefender_list_custom_groups`, `bitdefender_list_network_inventory`, `bitdefender_list_scan_tasks`,
  `bitdefender_list_policies`, `bitdefender_get_policy`, `bitdefender_list_blocklist_items`,
  `bitdefender_list_incidents`, `bitdefender_get_incident`, `bitdefender_list_quarantine_items`,
  `bitdefender_list_reports`, `bitdefender_get_report_download_links`.
- **rookief `bitdefender-gravityzone-mcp`** exposes one generic tool per API area that forwards any allowed
  `method` + raw `params`: `bitdefender_server_info`, `bitdefender_accounts`, `bitdefender_companies`,
  `bitdefender_network`, `bitdefender_policies`, `bitdefender_incidents`, `bitdefender_licensing`,
  `bitdefender_reports`, `bitdefender_sandbox_report`, `bitdefender_push`. Because `bitdefender_incidents` and
  `bitdefender_network` can carry write methods (isolate, blocklist, scan, delete), **treat those tools as tier C**.
- **MSPbots** includes change-priority, assign, isolate and restore tools (tool names: TODO-verify with `tools/list`).

## Setup (WYRE-AI, read-only)

### Claude Code
```bash
git clone https://github.com/WYRE-AI/bitdefender-mcp && cd bitdefender-mcp && git checkout <reviewed-commit>
npm install && npm run build
claude mcp add gravityzone --env BITDEFENDER_API_KEY='${GZ_READ_API_KEY}' \
  --env BITDEFENDER_ACCESS_URL='${GZ_ACCESS_URL}' -- node /abs/path/bitdefender-mcp/dist/index.js
```
Or copy `mcp.json` to `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "gravityzone": {
      "type": "local",
      "command": ["node", "/abs/path/bitdefender-mcp/dist/index.js"],
      "environment": {"BITDEFENDER_API_KEY": "{env:GZ_READ_API_KEY}", "BITDEFENDER_ACCESS_URL": "{env:GZ_ACCESS_URL}"}
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.gravityzone]
command = "node"
args = ["/abs/path/bitdefender-mcp/dist/index.js"]
env_vars = ["BITDEFENDER_API_KEY", "BITDEFENDER_ACCESS_URL"]   # forwarded from your shell; key name TODO-verify for your Codex version
```

## Least privilege
- API keys are created in Control Center (**My Account → API keys**, or **Service API keys** under Accounts for
  keys not tied to a user). Each key is limited to the **API areas** selected at creation (Network, Policies,
  Reports, Incidents, Quarantine, Companies, Licensing, Accounts, Packages, Integrations, Push...). There is no
  per-method read/write flag: a key with "Incidents" can both read incidents and isolate endpoints.
- **Read key** (`GZ_READ_API_KEY`): Network, Policies, Incidents, Quarantine, Reports. Use it only with a read-only
  server (WYRE-AI) or the script's read subcommands, which enforce read-only in code.
- **Response key** (`GZ_RESPONSE_API_KEY`), created under a user whose role covers only the target companies/groups,
  stored separately: Incidents (isolate, restore, blocklist), Network (scan tasks). Never load it into the MCP server
  used for triage.
- Personal keys inherit the creating user's rights; prefer a dedicated user with a restricted role.

## Capability map

| Capability | Tier | MCP tool (WYRE-AI) / API method | Notes |
|---|---|---|---|
| `edr.get_alert` / `siem.get_alert` | R | `bitdefender_list_incidents`, `bitdefender_get_incident` / `getIncidentsList`, `getIncident` (incidents v1.2) | Needs EDR/XDR licence |
| `case.search` | R | `bitdefender_list_incidents` | filters: status, priority, type, dates |
| `siem.update_alert` | R* | api `changeIncidentStatus`, `changeIncidentPriority`, `assignIncident`, `updateIncidentNote` | not in WYRE-AI |
| `edr.host_info` / `asset.lookup` | R | `bitdefender_list_endpoints`, `bitdefender_get_endpoint` / `getEndpointsList` (v1.1), `getManagedEndpointDetails` | `isIsolated`, policy, agent |
| `edr.process_tree` | R | `bitdefender_get_incident` (incident nodes/alerts graph) / manual | Full graph in console (Incidents → Investigate) |
| `edr.search_telemetry` | R | manual / api Investigation API (TODO-verify methods) | Console: Incidents → Search |
| `edr.file_prevalence` | R | manual | Console search on hash |
| `edr.collect_artifacts` | R | manual | Remote Shell / investigation package in console |
| `edr.isolate_host` | C | api `createIsolateEndpointTask` (incidents v1.1) | |
| `edr.release_host` | C | api `createRestoreEndpointFromIsolationTask` (incidents v1.1) | |
| `edr.add_ioc_block` | C | api `addToBlocklist` (incidents v1.2); undo `removeFromBlocklist` | SHA256 or MD5 |
| `edr.kill_process` / `edr.quarantine_file` | C | api `createResponseAction` (incidents v1.0; action types TODO-verify), `createAddFileToQuarantineTask` (quarantine) | |
| `edr.remediate_host` | D | api `createEmptyQuarantineTask`, `createRemoveQuarantineItemTask`, `deleteEndpoint` | named approver |
| quarantine review | R | `bitdefender_list_quarantine_items` / `getQuarantineItemsList` (`quarantine/computers`) | |
| `siem.list_rules` | R | api `getCustomRulesList` (incidents v1.0) | |
| `siem.deploy_rule` | C | api `createCustomRule`, `updateCustomRule`, `deleteCustomRule` (D) | |
| policies | R | `bitdefender_list_policies`, `bitdefender_get_policy` | |
| scan | C | api `createScanTask` (network) | Light impact but changes endpoint state |

## Tier C/D actions to gate or deny
- WYRE-AI: none (read-only).
- rookief server: `bitdefender_incidents`, `bitdefender_network`, `bitdefender_policies`, `bitdefender_push`,
  `bitdefender_companies`, `bitdefender_accounts` can forward write methods → require approval for every call, or
  deny them and use the script with `--execute` instead.
- MSPbots server: isolate/restore/assign/priority tools → ask/deny.
- API methods that change state: `createIsolateEndpointTask`, `createRestoreEndpointFromIsolationTask`,
  `addToBlocklist`, `removeFromBlocklist`, `createResponseAction`, `startYaraScan`, `createScanTask`,
  `createCustomRule`/`updateCustomRule`/`deleteCustomRule`, `changeIncidentStatus`/`Priority`, `assignIncident`,
  `updateIncidentNote`, quarantine `create*Task`, `moveEndpoints`, `deleteEndpoint` (D), `setPushEventSettings`,
  `createReport`/`deleteReport`.

## Gotchas
- **Access URL differs by tenant**: copy it from Control Center (My Account → Control Center API). Common cloud values:
  `https://cloud.gravityzone.bitdefender.com/api` and EU `https://cloudgz.gravityzone.bitdefender.com/api` (as used by
  community servers; confirm yours).
- **Versions matter**: incident retrieval only in v1.2; isolate/restore and `updateIncidentNote` documented at v1.1;
  blocklist methods at v1.2; Network `getEndpointsList` v1.1 allows `perPage` up to 1000 (v1.0: 100).
- `getIncidentsList` `perPage` range is 10–10000.
- **Rate limits** per API key; HTTP 429 with `Retry-After` (Bitdefender docs mention ~10 requests/second; figures vary
  by method). JSON-RPC errors come back as HTTP 200 with an `error` member.
- **No batch requests** or notifications in the JSON-RPC implementation.
- Event streaming (Push API) is configured with `setPushEventSettings`: that is a write; set it up once with an admin,
  not from the agent.
