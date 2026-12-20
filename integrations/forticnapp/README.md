# Fortinet FortiCNAPP (formerly Lacework) integration pack

Status label: **`mcp-community`**

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to Fortinet FortiCNAPP, the
CNAPP formerly sold as Lacework (FortiCNAPP still runs on the Lacework API 2.0 at `https://<account>.lacework.net`).
The operating skill is `skills/vendors/forticnapp/SKILL.md`.

## Products covered

| Module | What the agent uses it for |
|---|---|
| Alerts (anomaly and policy alerts, Composite Alerts) | Alert details, evidence (`Events`), related entities, timeline, comment and close |
| Cloud audit and configuration (CSPM / CIEM) | Cloud activities (CloudTrail, Azure Activity, GCP Audit), compliance evaluations, resource inventory, entitlements |
| Workload security (agent, Linux and Windows) | Machines, processes, command lines, files, connections, DNS, logins, packages (Entities API and LQL datasources) |
| Vulnerability management | Host and container image vulnerabilities, exceptions |
| Kubernetes | K8s audit activity (LQL `LW_ACT_K8S_AUDIT`), pods, containers, K8s compliance |
| LQL (Lacework Query Language) and Policies | Custom queries over all datasources; policy (detection) inventory |

FortiCNAPP is not an EDR: it has **no host isolation, process kill or file quarantine**. Containment happens in the
EDR, the cloud provider or Kubernetes (see the capability map).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `forticnapp-mcp` (svuillaume) | community | https://github.com/svuillaume/forticnapp-mcp | stdio (`forticnapp-mcp`); streamable HTTP (`forticnapp-mcp-http`, `POST /mcp/`, bearer `FORTICNAPP_MCP_HTTP_TOKEN`) | API key: `FORTICNAPP_KEY_ID` + `FORTICNAPP_API_SECRET` exchanged for a bearer token at `/api/v2/access/tokens` | 2026-12 (commit 86f8ad4, 0 stars, last push 2026-10, no license file; MIT declared in `pyproject.toml`) |
| `mcp-forticnapp-server` (jmvigueras) | community | https://github.com/jmvigueras/mcp-forticnapp-server | HTTP (`/mcp`, port 8000) | `FORTICNAPP_KEY_ID`, `FORTICNAPP_KEY_SECRET`, `FORTICNAPP_BASE_URL` | 2026-12 (0 stars, last push 2026-06). Tools: `cnapp_health_check`, `cnapp_validate_config`, `cnapp_get_agent_tokens`, `cnapp_scan_image_vulnerabilities` (per its Glama listing). Not useful for SOC work; not mapped |
| Official Fortinet MCP server | none-known | Searched GitHub orgs `fortinet` and `lacework`, Fortinet docs and FortiCNAPP release notes (through 2026) | — | — | 2026-12 |

Notes:
- Hosted third-party connectors also exist (StackOne "Lacework MCP", Vinkius "Lacework MCP"); they are commercial
  proxies that hold your API key. Not reviewed and not mapped.
- **Community server warning:** review the code, install from a pinned commit, run with a read-only service user,
  and keep `ENABLE_MUTATION_TOOLS=false` on the read server.
- `forticnapp-mcp` generates one tool per OpenAPI operation from the bundled spec (`lw.yaml`, a copy of the Lacework
  API 2.0 spec). Tool names below were copied from its README (default tag set, 37 read-only tools). Enabling more
  tags (`Queries`, `CloudActivities`, `Configs`, `AuditLogs`, `Datasources`) adds tools whose names are generated
  from method + path: list them with `/mcp` in Claude Code or `tools/list` before mapping them (`TODO-verify`).
- The server classifies **every POST that is not `.../search` as a mutation**, so `POST /api/v2/Queries/execute`
  (run LQL) is only exposed with `ENABLE_MUTATION_TOOLS=true`. Run LQL through the API script instead of enabling
  mutation tools on the read server.

## Setup

Create an API key in the console (**Settings → Configuration → API keys**; account admin or API-key write
permission needed). For least privilege, create it for a **service user** with a read-only role (see below).
Keys are per account: create one in each sub-account you query, or use the `Account-Name` header.

```bash
export FORTICNAPP_API_BASE_URL=https://<account>.lacework.net   # EU tenants e.g. https://<account>.fra.lacework.net (TODO-verify)
export FORTICNAPP_KEY_ID=...
export FORTICNAPP_API_SECRET=...
git clone https://github.com/svuillaume/forticnapp-mcp && cd forticnapp-mcp && git checkout 86f8ad4
pip install .            # Python 3.11+; installs the forticnapp-mcp entry point
export FORTICNAPP_OPENAPI_SPEC=$PWD/lw.yaml
```

### Claude Code

```bash
claude mcp add forticnapp -s project \
  -e FORTICNAPP_API_BASE_URL='${FORTICNAPP_API_BASE_URL}' -e FORTICNAPP_KEY_ID='${FORTICNAPP_KEY_ID}' \
  -e FORTICNAPP_API_SECRET='${FORTICNAPP_API_SECRET}' -e FORTICNAPP_OPENAPI_SPEC='${FORTICNAPP_OPENAPI_SPEC}' \
  -e ENABLE_MUTATION_TOOLS=false -- forticnapp-mcp
```

Or copy `mcp.json` from this folder into `.mcp.json`. Tools appear as `mcp__forticnapp__forticnapp_*`.

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "forticnapp": {
      "type": "local",
      "command": ["forticnapp-mcp"],
      "environment": {
        "FORTICNAPP_API_BASE_URL": "{env:FORTICNAPP_API_BASE_URL}",
        "FORTICNAPP_KEY_ID": "{env:FORTICNAPP_KEY_ID}",
        "FORTICNAPP_API_SECRET": "{env:FORTICNAPP_API_SECRET}",
        "FORTICNAPP_OPENAPI_SPEC": "{env:FORTICNAPP_OPENAPI_SPEC}",
        "ENABLE_MUTATION_TOOLS": "false"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.forticnapp]
command = "forticnapp-mcp"
args = []
env_vars = ["FORTICNAPP_API_BASE_URL", "FORTICNAPP_KEY_ID", "FORTICNAPP_API_SECRET", "FORTICNAPP_OPENAPI_SPEC"]
env = { ENABLE_MUTATION_TOOLS = "false" }
```

### Server settings (from the server's README and `.env.example`)

| Variable | Effect |
|---|---|
| `ENABLE_MUTATION_TOOLS` | `false` (default): only `GET` and `POST .../search` tools. **Keep false on the read server.** |
| `FORTICNAPP_ENABLED_TAGS` | OpenAPI tags turned into tools. Default `Alerts,Entities,Vulnerabilities,VulnerabilityExceptions,Inventory,Policies,Reports,CloudAccounts,Events` |
| `FORTICNAPP_TOKEN_EXPIRY_SECONDS` | Bearer token lifetime (max 86400) |
| `MAX_RESPONSE_BYTES` | Caps a tool response; large Inventory results are chunked via `next_page_url` |
| `FORTICNAPP_MCP_HTTP_TOKEN`, `_HOST`, `_PORT` | HTTP mode. Default bind is `0.0.0.0:8000`: bind to localhost or put it behind a proxy |

Pagination in tools: call the same tool again with `page_url` = `pagination.next_page_url`.

## Least privilege

The FortiCNAPP docs warn that a standard user's API key gives that user's full API access. Use **service users**:

**Read credential (tiers R/E):** a service user with a **read-only** role (Read-only User, or an RBAC user group
limited to read permissions on Alerts, Compliance/Cloud, Workload, Vulnerabilities, Inventory and Queries/Policies
read). `TODO-verify` the exact permission names of the RBAC user groups in your tenant.
Running LQL with `POST /api/v2/Queries/execute` is a read of data but check that your read-only role allows it.

**Response credential (alert state, rule deployment):** a separate service user and key, used only by the script
or a separate MCP entry with `ENABLE_MUTATION_TOOLS=true` and a narrow `FORTICNAPP_ENABLED_TAGS` (for example
`Alerts`). Needed for alert comment/close, creating LQL queries and policies, vulnerability exceptions and
alert-rule changes. Never give an agent permissions to change alert channels, alert rules, cloud account
integrations, team members or agent access tokens.

Org-level data needs an org admin token plus the `Org-Access: true` header; avoid this for agents unless required.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` / `siem.get_alert` | R | `forticnapp_alerts_get`, `forticnapp_alerts_search`, `forticnapp_alerts_list`, `forticnapp_events_search` | API `GET /api/v2/Alerts/{alertId}?scope=Details|Investigation|Events|RelatedAlerts|Timeline` |
| (alert entities) | R | `forticnapp_alerts_entities_get`, `forticnapp_alerts_entity_details_get` | Machine or IP context |
| `edr.host_info` | R | `forticnapp_entities_machines_search`, `forticnapp_entities_machine_details_search` | Agent hosts only (online in the time window) |
| `edr.search_telemetry` | R | `forticnapp_entities_processes_search`, `forticnapp_entities_command_lines_search`, `forticnapp_entities_files_search`, `forticnapp_entities_users_search`; API LQL | LQL `LW_HE_PROCESSES`, `LW_HA_DNS_REQUESTS`, `LW_HA_CONNECTION_SUMMARY`, `LW_HA_USER_LOGINS` |
| `edr.process_tree` | R | API LQL over `LW_HE_PROCESSES` (`PID_HASH` / `PPID_HASH`) | No dedicated tool |
| `edr.file_prevalence` | R | `forticnapp_entities_new_file_hashes_search`, `forticnapp_entities_files_search`; LQL `LW_HE_FILES.FILEDATA_HASH` | Linux agent file inventory |
| `edr.isolate_host`, `edr.kill_process`, `edr.quarantine_file`, `edr.add_ioc_block`, `edr.remediate_host` | C/D | manual | Not supported by FortiCNAPP; use the EDR or cloud skill |
| `siem.search` | R | API `POST /api/v2/Queries/execute` (LQL) | dialect `lql` (not in the contract's list; skills fall back to explicit LQL from `references/queries.md`) |
| `siem.update_alert` | R* | API `POST /api/v2/Alerts/{alertId}/comment`, `POST /api/v2/Alerts/{alertId}/close` | **Close cannot be undone** (closed alerts cannot be reopened): confirm first |
| `siem.list_rules` | R | `forticnapp_policies_list`, `forticnapp_policies_search`, `forticnapp_policies_get` | Policies = detections (LQL-backed) |
| `siem.deploy_rule` | C | API `POST /api/v2/Queries`, `POST /api/v2/Policies` | Through detection-engineering review |
| `cloud.audit_logs` | R | API `POST /api/v2/CloudActivities/search`; LQL `CloudTrailRawEvents`, `LW_ACT_GCP_ACTIVITY` | Azure activity datasource name `TODO-verify` |
| `cloud.inventory` | R | `forticnapp_inventory_search`, `forticnapp_cloud_accounts_list` | Daily collection by default |
| `cloud.iam_policies` | R | LQL `LW_CE_IDENTITIES`, `LW_CE_ENTITLEMENTS` (CIEM) | |
| `cspm.findings` | R | API `POST /api/v2/Configs/ComplianceEvaluations/search`; `forticnapp_alerts_search` (policy/compliance alerts) | Dataset `AwsCompliance`, `AzureCompliance`, `GcpCompliance`, `K8sCompliance` |
| `k8s.audit_logs` | R | LQL `LW_ACT_K8S_AUDIT` | |
| `k8s.inventory` | R | `forticnapp_entities_k8s_pods_search`, `forticnapp_entities_containers_search`, `forticnapp_entities_images_search` | |
| `vuln.findings` | R | `forticnapp_vulnerabilities_hosts_search`, `forticnapp_vulnerabilities_containers_search`, `forticnapp_vulnerability_exceptions_search` | |
| `asset.lookup` | R | `forticnapp_inventory_search`, `forticnapp_entities_machines_search` | Cloud tags carry owner/env when tagged |
| `cloud.disable_key`, `cloud.quarantine_resource`, `cloud.delete_resource` | C/D | manual | Use the cloud provider skill; FortiCNAPP only detects |

## Tier C/D actions the server exposes (gate or deny)

With `ENABLE_MUTATION_TOOLS=false` (default) the server registers **no** mutating tool. If you set it to `true`,
every non-search POST, PUT, PATCH and DELETE in the enabled tags becomes a tool. Exact generated names are
`TODO-verify` (list them with `/mcp`). The operations behind them, from the API spec:

- Alert state (R*, allowed with audit, but close is irreversible): `POST /api/v2/Alerts/{alertId}/comment`,
  `POST /api/v2/Alerts/{alertId}/close`.
- Vulnerability exceptions (tier C, they hide findings): `POST/PATCH/DELETE /api/v2/VulnerabilityExceptions...`.
- Policies and queries (tier C, detection coverage): `POST/PATCH/DELETE /api/v2/Policies...`, `/api/v2/Queries...`
  (note: `POST /api/v2/Queries/execute` and `/Queries/validate` are reads but are classified as mutations).
- Inventory and container scans (`POST /api/v2/Inventory/scan`, `POST /api/v2/Vulnerabilities/Containers/scan`):
  trigger collection, rate-limited (10 calls/hour per key for some scan APIs).
- Deny outright for agents: `AlertChannels`, `AlertRules`, `AlertProfiles`, `CloudAccounts` (create/update/delete),
  `AgentAccessTokens`, `TeamMembers`, `TeamUsers`, `UserGroups`, `ResourceGroups`, `ContainerRegistries`,
  `DataExportRules`, `ReportRules`.

## Gotchas

- **Rate limit:** 480 requests per hour per user, per API functionality (token bucket); HTTP 429 when exceeded.
  Headers `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` (seconds). Some scan APIs are limited to
  10 calls per hour per key. Budget agent calls accordingly.
- **Time windows:** most search APIs default to the last 24 h and accept at most **7 days** per request; loop over
  windows for longer ranges. Compliance evaluations cover the last 90 days.
- **Pagination:** `paging.urls.nextPage` (full URL, `GET`, valid 24 h); 5,000 rows per page, 500,000 per result set.
- **POST body limit:** 1 MB.
- **Tenant URL** is per account (`<account>.lacework.net`); regional tenants use a regional sub-domain
  (`TODO-verify` for yours). Sub-accounts: `Account-Name: <sub-account>` header.
- **Inventory** reflects the last daily collection; a narrow recent window can return nothing.
- **Entities APIs** only return machines online in the window: absence is not proof the host does not exist.
- **Tokens** expire (default 3600 s, max 86400 s); re-exchange on 401.
- Official CLI (`lacework` CLI, Fortinet docs "CLI reference") can run LQL (`lacework query run`) and list sources
  (`lacework query list-sources`, `show-source`) for analysts without MCP.
