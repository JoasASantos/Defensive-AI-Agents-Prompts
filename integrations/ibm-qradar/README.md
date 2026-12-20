# IBM QRadar SIEM integration pack

Status: `mcp-official`

## Products covered
- **IBM QRadar SIEM** (on-premises / QRadar on Cloud): offenses, Ariel search (AQL) over events and flows,
  reference data (sets, maps, tables), analytics rules and building blocks, log sources, assets, QVM
  vulnerabilities, forensics cases, DNS/WHOIS/geolocation services.
- **QRadar Suite** (Log Insights, SOAR, EDR/ReaQta): not covered by this server. QRadar SOAR and EDR need their own
  packs; QRadar Log Insights was sold to Palo Alto Networks together with QRadar SaaS (2024), status of those
  products for your tenant: `TODO-verify`.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `qradar-mcp` | official (IBM, Apache-2.0, ~15 stars, active Dec 2026) | https://github.com/IBM/qradar-mcp | streamable HTTP (FastMCP at `http://<host>:5000/mcp`, Docker maps 5001) and stdio (`stdio_server.py`) | QRadar authorized service token (`SEC` header), or SEC+CSRF session, or HTTP Basic | 2026-12 |
| Community servers (e.g. `addanuj/qradar-mcp-server`, `ram-krishna-katakwar/ibmqradarmcp2.0`) | community | listed on glama.ai / lobehub | stdio | varies | 2026-12, not reviewed; prefer the IBM server |

Tool names below are copied from the IBM repo source (`tools/<group>/<name>.py`, `name` property). The README says
83 tools; the source tree has ~80; confirm with `/mcp` after connecting.

## Setup

Run the server (Docker Compose, from the repo):
```bash
git clone https://github.com/IBM/qradar-mcp.git && cd qradar-mcp
git checkout <pinned-commit>
cat > .env <<EOF
QRADAR_HOST=qradar.example.internal
QRADAR_AUTH_TOKEN=${QRADAR_READ_TOKEN}
LOG_LEVEL=info
EOF
docker-compose up -d          # serves http://localhost:5001/mcp
```
Restrict the server with `feature_toggles.json` (see "Read-only profile" below) before exposing it to an agent.

### Claude Code
```bash
claude mcp add --transport http qradar http://localhost:5001/mcp
```
or stdio (no listening port), from a checkout with dependencies installed:
```bash
claude mcp add qradar --env QRADAR_HOST=$QRADAR_HOST --env QRADAR_AUTH_TOKEN=$QRADAR_READ_TOKEN -- python /opt/qradar-mcp/stdio_server.py
```
(stdio launch command is not documented in the README: `TODO-verify`.)

### OpenCode (`opencode.json`)
```json
{ "mcp": { "qradar": { "type": "remote", "url": "http://localhost:5001/mcp", "enabled": true } } }
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.qradar]
url = "http://localhost:5001/mcp"
```
(HTTP MCP support depends on the Codex version; otherwise use the stdio form with `command = "python"`.)

## Least privilege

QRadar uses **authorized service tokens** bound to a **user role** and **security profile**
(Admin > User Management > Authorized Services).

| Credential | User role capabilities | Security profile |
|---|---|---|
| `QRADAR_READ_TOKEN` (tiers R/E) | Offenses (view), Log Activity, Network Activity, Assets (view), Vulnerability Management (view), View Reference Data | Only the domains/networks the SOC covers |
| `QRADAR_RESPONSE_TOKEN` (tier R*/C) | Offenses: Assign, Manage Closing Reasons, Add notes; Manage Reference Data | Same |
| Never for agents | Admin, Deploy changes, user management | |

Exact capability names vary by QRadar version (`TODO-verify` against your console). Run two server instances
(read and response) or swap the token per request.

### Read-only profile (`feature_toggles.json`)
The server supports toggles by HTTP verb, tool group and tool class. Ariel search needs `POST`, so disable write
groups instead of the verb:
```json
{
  "verb_toggles": {"GET": true, "POST": true, "PUT": false, "DELETE": false},
  "group_toggles": {"offense": true, "ariel": true, "reference_data": true, "asset": true, "log_source": true,
    "analytics": true, "system": true, "config": false, "services": true, "forensics": true, "qvm": true,
    "data_classification": false},
  "per_tool_toggles": {
    "AddOffenseNoteTool": false, "AssignOffenseTool": false, "SetOffenseStatusTool": false,
    "AddToReferenceSetTool": false, "CreateReferenceSetTool": false
  }
}
```
Per-tool keys are tool **class names** (e.g. `SetOffenseStatusTool`, `CreateArielSearchTool`); confirm each class
name in `tools/<group>/<tool>.py` before relying on it.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `create_ariel_search` → `get_ariel_search_status` → `get_ariel_search_results`; `validate_aql` | API `POST /api/ariel/searches` |
| `siem.get_alert` | R | `get_offense`, `list_offenses`, `get_offense_notes`, `list_source_addresses`, `list_local_destination_addresses` | API `/api/siem/offenses` |
| `siem.update_alert` | R* | `add_offense_note`, `assign_offense`, `set_offense_status`, `set_offense_follow_up`, `set_offense_protected` | Closing needs `closing_reason_id` (`list_offense_closing_reasons`) |
| `siem.list_rules` | R | `list_rules`, `get_rule`, `list_building_blocks`, `get_building_block` | |
| `siem.deploy_rule` | C | manual (Rule Wizard) | No rule create/update tool in the server |
| `asset.lookup` | R | `list_assets`, `list_asset_properties` | |
| `vuln.findings` | R | `list_vulnerabilities`, `list_qvm_assets` | QVM only |
| `ti.lookup` | E | `whois_lookup`/`get_whois_result`, `dns_lookup`/`get_dns_result`, `geolocate_ip` | QRadar resolves from its own appliance |
| `case.search` / `case.get` | R | `list_cases`, `get_case` (forensics cases) | |
| `fw.block_indicator` / `edr.add_ioc_block` | C | `add_to_reference_set`, `add_to_reference_map`, `add_to_reference_table` | Effective only if a rule/custom action or integration enforces the set |
| `edr.*`, `idp.*` containment | C | manual / QRadar SOAR | Not exposed |

## Tier C/D tools exposed (gate or deny)
- **Offense state (R*):** `add_offense_note`, `assign_offense`, `set_offense_status` (closing hides future events in that offense), `set_offense_follow_up`, `set_offense_protected`.
- **Reference data (C):** `create_reference_set`, `update_reference_set`, `add_to_reference_set`, `remove_from_reference_set`,
  `create_reference_map`, `add_to_reference_map`, `remove_from_reference_map`, `create_reference_table`,
  `add_to_reference_table`, `remove_from_reference_table`.
- **Destructive (D):** `delete_reference_set`, `delete_reference_map`, `delete_reference_table`, `delete_saved_search`.
- **Configuration (D, deny for agents):** `deploy_qradar_config`, `add_staged_network`, `update_staged_network`,
  `delete_staged_network`, `create_dsm_event_mapping`, `update_dsm_event_mapping`, `create_qid_record`, `update_qid_record`.
- `delete_ariel_search` only cancels/deletes a search job (R, harmless).

## Gotchas
- **Ariel searches are asynchronous**: create, poll status until `COMPLETED`, then fetch results with a `Range` header.
  Always include `START`/`STOP` or `LAST n HOURS`; unbounded AQL over months can load the event processors.
- **API version header** (`Version: 20.0`, etc.) changes response fields; pin it.
- **Pagination** uses `Range: items=0-49` request header, `Content-Range` in the response.
- **Self-signed certificates** are common on consoles: provide `REQUESTS_CA_BUNDLE`, do not disable TLS verification.
- **Rate limits:** no published global API rate limit; concurrent Ariel searches are limited per user (`TODO-verify` for your version).
- **Retention** is set by the event/flow retention buckets on your deployment.
- **Offense timestamps** are epoch milliseconds.
- The MCP server binds `0.0.0.0` by default (`MCP_HOST`): set `MCP_HOST=127.0.0.1` or front it with auth.
