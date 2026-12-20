# Vectra AI Platform: integration pack

Status: `mcp-official` (read, triage and assignment tools) + `api` (close detections/entities, Investigations SQL)

## Products covered
- Vectra AI Platform (RUX / SaaS): network (NDR), identity (Active Directory, Entra ID / M365) and cloud
  (AWS, Azure) detections, entities (hosts and accounts) with urgency/prioritization, assignments, notes,
  Lockdown status, detection PCAPs.
- Vectra **Investigations** (Pro license): SQL over Zeek-style network metadata, M365, AWS CloudTrail and Azure
  control-plane logs.
- Vectra on-premises (QUX): separate MCP server and API v2.x; see the QUX repository below. This pack targets RUX.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `vectra-ai-mcp-server` | official (Vectra AI research GitHub org, announced by Vectra 2025-08) | https://github.com/vectra-ai-research/vectra-ai-mcp-server | stdio (default), `sse`, `streamable-http` (`/mcp`) | OAuth2 client credentials (API client ID/secret) | 2026-12 |
| `vectra-ai-mcp-server-qux` | official (on-premises QUX) | https://github.com/vectra-ai-research/vectra-ai-mcp-server-qux | stdio (per Vectra blog) | `TODO-verify` (see repo README) | 2026-12 |

Install: `uvx vectra-ai-mcp-server` (PyPI), `uvx --from git+https://github.com/vectra-ai-research/vectra-ai-mcp-server vectra-ai-mcp-server`,
or Docker `ghcr.io/vectra-ai-research/vectra-ai-mcp-server` (pin a release tag, not `latest`).
Environment: `VECTRA_BASE_URL`, `VECTRA_CLIENT_ID`, `VECTRA_CLIENT_SECRET`; optional `VECTRA_API_VERSION`
(default `v3.4`), `VECTRA_MCP_TRANSPORT`, `VECTRA_MCP_HOST`, `VECTRA_MCP_PORT`, `VECTRA_RATE_LIMIT_REQUESTS`
(default 100) / `VECTRA_RATE_LIMIT_PERIOD` (default 60 s). Multi-tenant mode uses `VECTRA_TENANT_<NAME>_*`
variables, prefixes every tool with the tenant name and adds `list_tenants`.

Tool names below were read from the server source (`src/vectra_mcp_server/tool/*.py`, main branch, checked 2026-12).
Verify with `/mcp` in Claude Code or `tools/list`, since names change between releases.

| Group | Tools |
|---|---|
| Detections (read) | `list_detections_with_basic_info`, `list_detections_with_details`, `list_detection_ids`, `get_detection_details`, `get_detection_summary`, `get_detection_count`, `list_entity_detections`, `get_detection_pcap` |
| Entities (read) | `list_entities`, `get_host_details`, `get_account_details`, `lookup_entity_info_by_name`, `lookup_host_by_ip` |
| Investigations SQL (read) | `get_investigation_sql_reference`, `get_investigation_schema`, `run_investigation`, `get_investigation_results` |
| Assignments (read) | `list_assignments`, `list_assignments_for_user`, `get_assignment_detail_by_id`, `get_assignment_for_entity` |
| Response / management (read) | `list_lockdown_entities`, `get_platform_health`, `list_platform_users` |
| **State-changing** | `create_assignment`, `create_entity_note`, `delete_assignment`, `mark_detection_fixed` |

No tool in this release starts or ends Lockdown.

## Setup

Create an API client in the Vectra UI (Configuration → Access → API Clients). Make **two** clients: one with a
read-only role for the MCP server and scripts, one with a triage-capable role used only after approval.

### Claude Code
```bash
claude mcp add vectra --env VECTRA_BASE_URL=${VECTRA_BASE_URL} \
  --env VECTRA_CLIENT_ID=${VECTRA_CLIENT_ID} --env VECTRA_CLIENT_SECRET=${VECTRA_CLIENT_SECRET} \
  -- uvx vectra-ai-mcp-server
```
or copy `mcp.json` into the project's `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "vectra": {
      "type": "local",
      "command": ["uvx", "vectra-ai-mcp-server"],
      "environment": {
        "VECTRA_BASE_URL": "{env:VECTRA_BASE_URL}",
        "VECTRA_CLIENT_ID": "{env:VECTRA_CLIENT_ID}",
        "VECTRA_CLIENT_SECRET": "{env:VECTRA_CLIENT_SECRET}"
      }
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.vectra]
command = "uvx"
args = ["vectra-ai-mcp-server"]
env_vars = ["VECTRA_BASE_URL", "VECTRA_CLIENT_ID", "VECTRA_CLIENT_SECRET"]
```
`env_vars` forwards the variables from your shell; keep the secret in your secret manager.

## Least privilege

| Profile | Vectra role / scope | Used for |
|---|---|---|
| **Read (tiers R/E)** | API client with a read-only role (OAuth scope `read` per apidocs) | MCP server, `vectra_ai_api.py` read subcommands, dashboards |
| **Triage (R\*)** | Role allowed to create assignments/notes and close detections (`TODO-verify` exact role name in your tenant) | `create_assignment`, `create_entity_note`, `mark_detection_fixed`, `close-*` script commands |
| **Response (tier C)** | Lockdown is configured in the Vectra UI with EDR / AD / Entra integrations; keep it behind human approval | Host/account Lockdown |

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.get_alert` | R | `get_detection_details`, `get_detection_summary` / `GET /api/v3.4/detections/{id}/` | A Vectra detection is the alert unit |
| `siem.search` | R | `run_investigation` + `get_investigation_results` / `POST /api/v3.4/investigations/` | Vectra SQL (Trino-like), Pro license; 5 req/min |
| `siem.update_alert` | R* | `create_assignment`, `create_entity_note`, `mark_detection_fixed` / `PATCH /detections/{id}/close/` | Triage state only |
| `ndr.flows` | R | `run_investigation` on `network.isession._all`, `network.beacon._all` | Zeek-style metadata |
| `ndr.pcap` | R | `get_detection_pcap` / `GET /detections/{id}/pcap/` | Detection-scoped PCAP only |
| `dns.logs` | R | `run_investigation` on `network.dns._all` | |
| `proxy.logs` | R | `run_investigation` on `network.http._all` | Cleartext HTTP only |
| `edr.host_info` / `asset.lookup` | R | `get_host_details`, `lookup_host_by_ip`, `list_entities` / `GET /hosts/{id}/`, `/entities/` | Urgency score, key-asset flag, tags |
| `idp.get_user` | R | `get_account_details`, `lookup_entity_info_by_name` / `GET /accounts/{id}/` | Vectra account entity, not the IdP record |
| `idp.signin_logs` / `idp.audit_logs` | R | `run_investigation` on `m365.signins._all`, `m365.directory_audits._all` | Only if M365/Entra is a data source |
| `cloud.audit_logs` | R | `run_investigation` on `aws.cloudtrail._all`, `azurecp.operations._all` | |
| `case.comment` | R* | `create_entity_note` / `POST /api/v3.4/{hosts|accounts}/{id}/notes/` | |
| `edr.isolate_host` | C | manual (Vectra UI Lockdown via EDR integration) | No MCP tool; API endpoint `TODO-verify` |
| `idp.disable_user` | C | manual (Vectra UI account Lockdown via AD/Entra) | No MCP tool; API endpoint `TODO-verify` |
| `ti.lookup`, `sandbox.submit` | E | not provided | Use a TI pack |

## Tier C/D and state-changing tools exposed by the MCP server
Gate or deny these in the client (`permissions.deny` in Claude Code, or keep them for the triage profile only):
- `create_assignment`, `delete_assignment` (assignment state), `create_entity_note` (writes notes),
  `mark_detection_fixed` (closes detections as remediated, reduces entity scoring: treat as R\* with review).
- `get_detection_pcap` is read-only but returns packet payloads (possible PII/credentials): store in the evidence
  store, do not paste into chat.

## Gotchas
- API versions: the MCP server defaults to `v3.4`; the spec also documents `v3.5` (findings, new detection fields).
  QUX (on-prem) uses API v2.x paths and different auth (token).
- Investigations endpoint: 5 requests/min per user; queries must be one `SELECT` with `LIMIT` and a `timestamp`
  filter, no JOIN/CTE/subquery; searchable range is limited per tenant (`searchable_days_allowed`).
- Detection list pages cap at 1000 items per page; `/events/*` uses `from`/`next_checkpoint` checkpoints.
- Lockdown is time-boxed and configured per entity type; check `GET /lockdown/` before and after.
- The base URL is tenant-specific (`https://<id>.<region>.portal.vectra.ai`).

Sources (checked 2026-12): https://github.com/vectra-ai-research/vectra-ai-mcp-server,
https://www.vectra.ai/blog/introducing-the-vectra-ai-mcp-server,
https://www.vectra.ai/blog/introducing-the-vectra-ai-mcp-server-for-on-premises-qux, https://apidocs.vectra.ai/
