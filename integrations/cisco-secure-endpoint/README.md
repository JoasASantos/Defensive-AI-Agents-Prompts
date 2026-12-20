# Cisco Secure Endpoint (formerly AMP for Endpoints) and Cisco XDR integration

Status: `mcp-community` for **Cisco XDR** (CiscoDevNet community server), `api` for **Secure Endpoint** itself
(no Secure Endpoint MCP server known as of 2026-12).

## Products covered

| Product | Notes |
|---|---|
| **Cisco Secure Endpoint** (Essentials / Advantage / Premier) | Computers, device trajectory, events, IOC activity search, isolation, file lists (simple custom detections, application blocking), vulnerabilities |
| **Cisco XDR** (formerly SecureX) | Incidents, observables investigation across modules (Secure Endpoint, Umbrella, Talos...), response actions, casebooks, workflows (Automation) |
| Orbital Advanced Search (Secure Endpoint Advantage+) | osquery-based live queries; API `TODO-verify`, console use described in the skill |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Cisco XDR MCP Server (`xdr-mcp-community`) | community (published in the CiscoDevNet GitHub org, community-supported; Apache-2.0; 2 stars, 6 commits when checked) | https://github.com/CiscoDevNet/xdr-mcp-community | stdio (Node.js or Docker) | OAuth2 client: `XDR_CLIENT_ID`, `XDR_CLIENT_PASSWORD`, optional `XDR_REGION` (`us`/`eu`/`apjc`), `XDR_CONURE_BASE_URL` | 2026-12 |
| Cisco Secure Endpoint MCP | none-known | — | — | — | 2026-12 |

Tool names (copied from the server's `INSTALL.md`, 27 tools):

- Inspect & investigate: `xdr_inspect`, `xdr_investigate`, `xdr_inspect_and_investigate`
- Incidents: `xdr_incidents_list`, `xdr_incident_get`, `xdr_incident_update`, `xdr_incident_worklog`, `xdr_incident_worklog_add`, `xdr_incident_observables`
- Response: `xdr_response_get_actions`, `xdr_response_trigger`
- Casebooks: `xdr_casebook_list`, `xdr_casebook_get`, `xdr_casebook_create`, `xdr_casebook_add_observables`
- Threat intel: `xdr_intel_indicators`, `xdr_intel_judgments`, `xdr_intel_feeds`, `xdr_intel_sightings`
- Workflows: `xdr_workflow_list`, `xdr_workflow_get`, `xdr_workflow_start`, `xdr_workflow_instance_list`, `xdr_workflow_instance_get`, `xdr_workflow_instance_cancel`
- Admin: `xdr_integrations_list`, `xdr_profile_get`

**Community server warning:** review the code, build from a pinned commit, give it an XDR API client with the
smallest scopes you can, and gate the state-changing tools below. Confirm the live list with `/mcp` (Claude Code)
or a `tools/list` call; the README counts 27 tools.

Other Cisco MCP servers that can help in the same investigations (separate packs, not covered here):
Secure Access, Secure Firewall FMC, ISE, Secure Network Analytics (all under https://github.com/CiscoDevNet).

## Setup

Build the community server (pin a commit first):
```bash
git clone https://github.com/CiscoDevNet/xdr-mcp-community && cd xdr-mcp-community && git checkout <commit>
cd xdr-mcp && docker build -t cisco-xdr-mcp .
```

**Claude Code:**
```bash
claude mcp add cisco-xdr -e XDR_CLIENT_ID=$XDR_CLIENT_ID -e XDR_CLIENT_PASSWORD=$XDR_CLIENT_PASSWORD -e XDR_REGION=eu \
  -- docker run -i --rm -e XDR_CLIENT_ID -e XDR_CLIENT_PASSWORD -e XDR_REGION cisco-xdr-mcp
```
or project `.mcp.json` as in `mcp.json` in this folder.

**OpenCode** (`opencode.json`):
```json
{
  "mcp": {
    "cisco-xdr": {
      "type": "local",
      "command": ["docker", "run", "-i", "--rm", "-e", "XDR_CLIENT_ID", "-e", "XDR_CLIENT_PASSWORD", "-e", "XDR_REGION", "cisco-xdr-mcp"],
      "environment": {"XDR_CLIENT_ID": "{env:XDR_CLIENT_ID}", "XDR_CLIENT_PASSWORD": "{env:XDR_CLIENT_PASSWORD}", "XDR_REGION": "us"},
      "enabled": true
    }
  }
}
```

**Codex** (`~/.codex/config.toml`):
```toml
[mcp_servers.cisco-xdr]
command = "docker"
args = ["run", "-i", "--rm", "-e", "XDR_CLIENT_ID", "-e", "XDR_CLIENT_PASSWORD", "-e", "XDR_REGION", "cisco-xdr-mcp"]
env = { XDR_REGION = "us" }   # export XDR_CLIENT_ID / XDR_CLIENT_PASSWORD in the shell, not here
```

**Secure Endpoint API (no MCP):** `skills/vendors/cisco-secure-endpoint/scripts/cisco_secure_endpoint_api.py`
with `SE_API_HOST`, `SE_CLIENT_ID`, `SE_API_KEY`.

## Least privilege

| Credential | Scope | Used for |
|---|---|---|
| `se-read` | Secure Endpoint console → Administration → API Credentials → **Read-only** | Tiers R/E (script) |
| `se-respond` | Secure Endpoint **Read & Write** credential, kept in a separate env, used only after approval | Isolation, file-list changes |
| `xdr-read` | Cisco XDR API client with read scopes only (e.g. private intel read, inspect, enrich, casebook read, incident read; exact scope names `TODO-verify` in XDR → Administration → API Clients) | MCP read tools |
| `xdr-respond` | XDR client adding `response` and incident write scopes | `xdr_response_trigger`, `xdr_incident_update` |

Secure Endpoint v1 credentials are all-or-nothing within read-only vs read/write; there is no per-endpoint scope.
Read/write also allows deleting computers and editing groups and policies, so keep it out of the agent's default env.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `edr.get_alert` | R | api `GET /v1/events` (detection event types) · `xdr_incident_get` | Event type ids from `GET /v1/event_types` |
| `siem.get_alert` / `case.get` | R | `xdr_incident_get`, `xdr_incident_observables` | XDR incidents |
| `case.search` | R | `xdr_incidents_list`, `xdr_casebook_list` | |
| `case.update` / `case.comment` | R* | `xdr_incident_update`, `xdr_incident_worklog_add` | |
| `case.create` | R* | `xdr_casebook_create`, `xdr_casebook_add_observables` | |
| `edr.host_info` / `asset.lookup` | R | api `GET /v1/computers`, `GET /v1/computers/{guid}` | Connector version, policy, group, last seen, isolation |
| `edr.search_telemetry` | R | api `GET /v1/computers/{guid}/trajectory` (`q=` filter) | Per-device trajectory only; fleet search via activity or Orbital |
| `edr.process_tree` | R | api trajectory (parent/child fields) · console Device Trajectory | No dedicated tree endpoint |
| `edr.file_prevalence` | R | api `GET /v1/computers/activity?q=<sha256|ip|url|filename>` · `xdr_intel_sightings` | |
| `ti.lookup` | E | `xdr_investigate`, `xdr_intel_judgments` | Investigate queries every configured module, including third-party ones |
| `vuln.findings` | R | api `GET /v1/vulnerabilities`, `GET /v1/computers/{guid}/vulnerabilities` | |
| `edr.collect_artifacts` | R | manual (console file fetch / Orbital) | `TODO-verify` API |
| `edr.isolate_host` / `edr.release_host` | C | api `PUT` / `DELETE /v1/computers/{guid}/isolation` · `xdr_response_trigger` | Isolation must be enabled in the policy |
| `edr.add_ioc_block` | C | api `POST /v1/file_lists/{list_guid}/files/{sha256}` (simple custom detection or application blocking list) · `xdr_response_trigger` | Rollback: `DELETE` same path |
| `edr.quarantine_file` | C | detection quarantines automatically once the hash is in an SCD list; manual otherwise | |
| `edr.kill_process` | C | manual (Orbital / console) | |
| `edr.remediate_host` | D | manual | |
| `siem.list_rules` | R | api `GET /v1/file_lists/simple_custom_detections`, `/application_blocking`, `GET /v1/policies` | |

## Tier C/D actions to gate or deny

MCP (deny by default, allow per call after approval):
- **C:** `xdr_response_trigger` (block, isolate, quarantine through any module), `xdr_workflow_start` (a workflow can do anything; read its definition first with `xdr_workflow_get`), `xdr_workflow_instance_cancel`.
- **R\*** (allowed but logged): `xdr_incident_update`, `xdr_incident_worklog_add`, `xdr_casebook_create`, `xdr_casebook_add_observables`.

Secure Endpoint API (script `--execute --confirm`):
- **C:** isolation start/stop, file-list add/remove.
- **D / deny for agents:** `DELETE /v1/computers/{guid}` (removes the computer), `PATCH /v1/computers/{guid}` (move group = change policy), group create/delete/parent/policy changes, removing hashes from blocking lists without a ticket.

Claude Code example (`.claude/settings.json`): `"deny": ["mcp__cisco-xdr__xdr_response_trigger", "mcp__cisco-xdr__xdr_workflow_start"]`, moved to `ask` when a responder is driving.

## Gotchas

- **Regional hosts:** NAM `api.amp.cisco.com`, EU `api.eu.amp.cisco.com`, APJC `api.apjc.amp.cisco.com`. XDR region (`us`/`eu`/`apjc`) must match the tenant.
- **Rate limit:** a fixed number of requests per hour per API client; each response carries rate-limit headers and excess returns **HTTP 429** (number and header names `TODO-verify` on the overview page).
- **Pagination:** `limit`/`offset`; follow `metadata.links.next`.
- **Isolation:** requires a supported connector version and isolation enabled in the policy; check availability (`OPTIONS .../isolation`) and current state (`GET .../isolation`) first. Isolated hosts keep talking to the Cisco cloud. Losing the **unlock code** means you can only release from the console.
- **User trajectory** endpoint was deprecated (removal announced for 2024-09-24): use `GET /v1/computers/{guid}/trajectory`.
- **v3 API** (organizations, OAuth through Cisco Security Cloud) exists for some resources; this pack uses v1. `TODO-verify` for v3-only features.
- **Data retention:** device trajectory and events are retained for a limited window (commonly 30 days, `TODO-verify` for your license); say so before concluding "not seen".

## Sources (checked 2026-12)
- XDR MCP server: https://github.com/CiscoDevNet/xdr-mcp-community (README, INSTALL.md)
- Secure Endpoint API: https://developer.cisco.com/docs/secure-endpoint/ (developer.cisco.com was unreachable from the research environment at check time; paths were cross-checked against the Cisco TAC isolation article and the open-source Cortex XSOAR CiscoAMP integration, https://github.com/demisto/content/tree/master/Packs/CiscoAMP)
- Isolation automation: https://www.cisco.com/c/en/us/support/docs/security/secure-endpoint/222226-automate-start-stop-isolation-on-multipl.html
