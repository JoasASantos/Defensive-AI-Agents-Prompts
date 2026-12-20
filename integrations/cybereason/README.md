# Cybereason Defense Platform integration pack

Status label: **`api`** (no Cybereason-published MCP server; an indirect MCP path exists through Google SecOps SOAR)

Connects the repository's abstract capabilities (`docs/capability-contract.md`) to the Cybereason Defense
Platform (EDR, MalOps, Endpoint Protection). The operating skill is `skills/vendors/cybereason/SKILL.md`.

## Products covered

| Product | What the agent uses it for |
|---|---|
| Cybereason EDR (AI Hunting engine) | MalOps (Malicious Operations), investigation (visual search) queries over processes, connections, files, users, logon sessions |
| Cybereason Endpoint Protection (NGAV, Anti-Ransomware, App Control) | Endpoint Protection MalOps (`detection/inbox`, `detection/details`), malware list, file prevention (blacklist) |
| Sensors management | Sensor inventory (`pylumId`, status, isolation state), isolation, scans |
| Reputation / Threat Intel | Custom reputations (blacklist/whitelist), Cybereason threat-intel lookups for files, domains, IPs |
| Remediation and IR tools | Kill process, quarantine file, delete registry key, block file; fetch file; IR/forensic tool runs |

Cybereason XDR (with data from third parties) uses the same query engine but adds XDR elements; field coverage
there is `TODO-verify` in your tenant.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Cybereason-published MCP server | none-known | — (searched GitHub repos for `cybereason mcp` and the web) | — | — | 2026-12 |
| `secops-soar` with `--integrations Cybereason` (Google SecOps SOAR MCP server, marketplace module `cybereason.py`) | official (Google, not Cybereason); **indirect** | https://github.com/google/mcp-security/tree/main/server/secops-soar (docs: https://google.github.io/mcp-security/soar_integrations/cybereason.html) | stdio | `SOAR_URL`, `SOAR_APP_KEY` (Google SecOps SOAR); Cybereason credentials live in the SOAR integration instance | 2026-12 (repo 558 stars; module last changed 2026-12-04, commit 553bf09) |

Notes:
- The Google server only helps if you already run **Google SecOps SOAR** with the Cybereason marketplace integration
  configured. Each tool runs a SOAR integration action and requires `case_id` and `alert_group_identifiers` of a
  SOAR case. Tool names below were copied from the module source
  (`server/secops-soar/secops_soar_mcp/marketplace/cybereason.py`); the server prefixes nothing, so in Claude Code
  they appear as `mcp__secops-soar__cybereason_*`.
- Everyone else uses the **REST API** through `skills/vendors/cybereason/scripts/cybereason_api.py` or the console.
- Community API clients exist (for example `tobor88/CybereasonAPI` PowerShell, `forensic-security/cybereason`
  Python); they are not MCP servers and are not mapped here.

## Setup

### Option A: REST API script (any tenant)

```bash
export CYBEREASON_URL=https://<tenant>.cybereason.net      # add :8443 if your server uses it
export CYBEREASON_USER=...                                 # local API user, not an SSO/MFA user
export CYBEREASON_PASSWORD=...
python3 skills/vendors/cybereason/scripts/cybereason_api.py sensors --limit 5
```

### Option B: Google SecOps SOAR MCP (only with SecOps SOAR)

Clone https://github.com/google/mcp-security, pin a commit, and set `MCP_SECURITY_REPO` to the clone path.

#### Claude Code

```bash
claude mcp add secops-soar -s project -e SOAR_URL='${SOAR_URL}' -e SOAR_APP_KEY='${SOAR_APP_KEY}' \
  -- uv --directory "$MCP_SECURITY_REPO/server/secops-soar/secops_soar_mcp" run server.py --integrations Cybereason
```

Or copy `mcp.json` from this folder into your project's `.mcp.json`.

#### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "secops-soar": {
      "type": "local",
      "command": ["uv", "--directory", "/path/to/mcp-security/server/secops-soar/secops_soar_mcp", "run", "server.py", "--integrations", "Cybereason"],
      "environment": {
        "SOAR_URL": "{env:SOAR_URL}",
        "SOAR_APP_KEY": "{env:SOAR_APP_KEY}"
      }
    }
  }
}
```

#### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.secops-soar]
command = "uv"
args = ["--directory", "/path/to/mcp-security/server/secops-soar/secops_soar_mcp", "run", "server.py", "--integrations", "Cybereason"]
env_vars = ["SOAR_URL", "SOAR_APP_KEY"]
```

## Least privilege

The Cybereason API uses **console users and roles** (session cookie from `/login.html`); there are no API scopes.
API users must be local users: SSO and MFA users cannot log in through the plain API (a TFA login flow exists,
see `references/api.md`). The official guide has a "Required Roles Per Endpoint" page; exact role names per
endpoint are `TODO-verify` for your server version.

Use **two users**:
- **Read user (tiers R/E):** the most restricted analyst role that can run investigation queries and read MalOps
  and sensors (commonly *Analyst L1*; `TODO-verify`). No sensor admin, no user admin, no policy admin.
- **Response user (tier C/D):** an analyst role allowed to isolate machines, remediate and change reputations
  (commonly *Analyst L2/L3* or *Responder*; `TODO-verify`). Separate credentials, used only by `--execute` runs.

Never give an agent *System Admin*, *Sensor Admin* or *User Admin*: those can delete or purge sensors, change
policies and isolation rules, upgrade sensors or create users for the whole fleet.

For the SOAR path, restrict the SOAR API key's permissions and deny tier C tools in the MCP client (below).

## Capability map

| Capability | Tier | MCP tool (secops-soar) / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` | R | `cybereason_get_malop`, `cybereason_list_malop_processes`, `cybereason_list_malop_affected_machines`; API `POST /rest/detection/inbox`, `POST /rest/mmng/v2/malops`, `POST /rest/crimes/unified`, `POST /rest/detection/details` | MalOp = alert/incident |
| `edr.process_tree` | R | `cybereason_execute_custom_investigation_search`; API `POST /rest/visualsearch/query/simple` (Process → `parentProcess` / children) | Console: MalOp → attack tree |
| `edr.host_info` | R | `cybereason_get_sensor_details`, `cybereason_is_probe_connected`; API `POST /rest/sensors/query` | `pylumId` is the sensor ID used for isolation |
| `edr.search_telemetry` | R | `cybereason_execute_simple_investigation_search`, `cybereason_execute_custom_investigation_search`, `cybereason_list_processes`; API visual search | Query JSON (queryPath) |
| `edr.file_prevalence` | R | `cybereason_list_files`; API visual search on `File` by `md5String` / `sha1String` / `sha256String` | Returns `ownerMachine` per file instance |
| `edr.collect_artifacts` | R | API `POST /rest/fetchfile/start` (+ progress, getfiles, close); IR tools `sensors/action/runIRTool` | Fetching a file moves it off the endpoint: ask first |
| `edr.isolate_host` / `edr.release_host` | C | `cybereason_isolate_machine` / `cybereason_unisolate_machine`; API `POST /rest/monitor/global/commands/isolate` / `un-isolate` | Script `isolate` / `unisolate` |
| `edr.kill_process` | C | `cybereason_remediate_malop`; API `POST /rest/remediate` `actionType: KILL_PROCESS` | Needs machine GUID + process GUID |
| `edr.quarantine_file` | C | `cybereason_remediate_malop`; API `POST /rest/remediate` `QUARANTINE_FILE` (rollback `UNQUARANTINE_FILE`) | |
| `edr.add_ioc_block` | C | `cybereason_prevent_file` (MD5), `cybereason_set_reputation`; API `POST /rest/classification/update` | Rollback `cybereason_allow_file` / `cybereason_clear_reputation` / `remove: true` |
| `edr.remediate_host` | D | `cybereason_remediate_malop` with `DELETE_REGISTRY_KEY`; reimage manual | Named approver |
| `siem.update_alert` | R* | `cybereason_update_malop_status`, `cybereason_add_comment_to_malop`; API `POST /rest/crimes/status`, `POST /rest/crimes/comment/{malopId}`, `PUT /rest/mmng/v2/malops/{guid}` | `crimes/status` is not supported on the newer data platform (use MalOp management) |
| `siem.list_rules` | R | API `GET /rest/v2/customRules/decisionFeature/live` | Custom detection rules |
| `siem.deploy_rule` | C | API `POST /rest/v2/customRules/decisionFeature/create` / `update` | Detection-engineering review |
| `ti.lookup` | E | `cybereason_enrich_entities`; API `GET /rest/classification/classify/{key}`, `POST /rest/classification_v1/file_batch` / `domain_batch` / `ip_batch` | Cybereason intel; also `classification/reputations/list` for custom reputations |
| `idp.get_user` | R | API visual search on `User` (`elementDisplayName`, `isAdmin`, `isDomainUser`) | Endpoint view of the user, not the IdP |
| `idp.signin_logs` | R | API visual search on `LogonSession` (`logonType`, `remoteMachine`) | Endpoint logons only |
| `case.comment` | R* | `cybereason_add_comment_to_malop` | |
| `sandbox.submit` | E | manual | No confirmed sandbox endpoint |

## Tier C/D actions the server exposes (gate or deny)

From `marketplace/cybereason.py` (secops-soar). Deny these on any read-only agent, allow per action with approval:

- Containment (C): `cybereason_isolate_machine`, `cybereason_unisolate_machine`.
- Blocking (C): `cybereason_prevent_file`, `cybereason_allow_file` (rollback, still a state change),
  `cybereason_set_reputation`, `cybereason_clear_reputation`.
- Remediation (C/D by action type): `cybereason_remediate_malop` (kill, quarantine, delete registry key, block file).
- MalOp state (R*, allowed with audit): `cybereason_update_malop_status`, `cybereason_add_comment_to_malop`.
- Read-only: `cybereason_ping`, `cybereason_get_malop`, `cybereason_list_malop_processes`,
  `cybereason_list_malop_affected_machines`, `cybereason_list_malop_remediations`, `cybereason_get_sensor_details`,
  `cybereason_is_probe_connected`, `cybereason_list_processes`, `cybereason_list_files`,
  `cybereason_list_reputation_items`, `cybereason_execute_simple_investigation_search`,
  `cybereason_execute_custom_investigation_search`, `cybereason_enrich_entities` (tier E: indicator lookups).

API endpoints that change the fleet and must never be given to an agent: `sensors/action/delete`,
`purgeSensors`, `upgrade`, `restart`, `setPreventionMode`, `setRansomwareMode`, `settings/isolation-rule*`,
`users*`, `irtools/upload`, `forensics/uploadForensicTool`, `detection/exclude`.

## Gotchas

- **Base URL per tenant:** `https://<tenant>.cybereason.net` (port 443; some servers use 8443). No regional
  shared API host.
- **Session auth:** `POST /login.html` (form fields `username`, `password`) returns a `JSESSIONID` cookie; sessions
  expire and the server redirects to the login page with HTTP 200, so detect redirects and re-login (the script does).
- **Two MalOp families:** AI Hunt (EDR) MalOps (`crimes/unified`, element `MalopProcess` / `MalopLogonSession`) and
  Endpoint Protection MalOps (`detection/details`). `detection/inbox` returns both. Tenants on the newer data
  platform use MalOp management (`mmng/v2/malops`), and `crimes/status` updates do not work there.
- **Query cost:** `ContainsIgnoreCase` is expensive; prefer `Equals` and narrow element chains. Keep
  `totalResultLimit` reasonable and set `queryTimeout`. Do not resend a slow `crimes/unified` request while waiting.
- **Rate limits:** not published in the guide (`TODO-verify`). The script backs off on HTTP 429 and 5xx.
- **Retention:** investigation data is bounded by your data-retention setting; empty results are not proof of absence.
- **Isolation** cuts the machine off except for the Cybereason server and any isolation-rule exceptions. Do not
  isolate DCs, hypervisors or OT gateways without the owner's approval.
- **Docs availability:** `api-doc.cybereason.com` returned 404 at check time (2026-12); endpoints were confirmed from
  the Internet Archive copy of the official guide (2024-09) and the open-source Cortex XSOAR integration.
