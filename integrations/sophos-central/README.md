# Sophos Central (Intercept X EDR/XDR, Live Discover, XDR Data Lake, Cases)

Status: **`mcp-community`** (no official Sophos MCP server found as of 2026-12) plus a documented REST API.
Vendor skill: [`skills/vendors/sophos-central/SKILL.md`](../../skills/vendors/sophos-central/SKILL.md).
API CLI: `skills/vendors/sophos-central/scripts/sophos_central_api.py` (Python 3 stdlib only).

## Products covered
- **Sophos Central** tenant APIs: Common (alerts, admins, roles, directory users), Endpoint (devices, isolation,
  scans, tamper protection, blocked/allowed items, exclusions, forensic logs, memory dumps), SIEM Integration
  (alerts and events, last 24 h), Detections, Cases, Live Discover (osquery on live endpoints), XDR Query (Data Lake).
- **Intercept X Advanced with XDR / MDR**: detections, cases, Data Lake queries, endpoint isolation.
- Sophos is moving tenants to **Sophos Fusion** (GraphQL: Detections v2, Cases v2, Events, Search, Live Endpoint
  Search, Identity). The developer portal lists the REST XDR Query API under "Legacy APIs". Check which one your
  tenant uses before automating (see Gotchas).
- Not covered here: Sophos Firewall (separate on-box XML/REST API), Cloud Optix / Sophos Cloud Native Security
  (separate API), Sophos Email (Central Email API exists; mapping `TODO-verify`).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| `sophos-central-mcp-server` (Aaronjacobs000/sophos-mcp) | community (individual maintainer; ~22 stars, ~215 commits, MIT) | https://github.com/Aaronjacobs000/sophos-mcp (npm: `sophos-central-mcp-server`) | stdio or Streamable HTTP (default `http://127.0.0.1:3100/mcp`) | Sophos Central API credential (OAuth2 client credentials): `SOPHOS_CLIENT_ID`, `SOPHOS_CLIENT_SECRET` | 2026-12 |
| solomonneas/sophos-mcp | community, **archived (read-only since 2026-06)** | https://github.com/solomonneas/sophos-mcp | stdio | same | 2026-12 |
| Hosted connectors (StackOne, Composio) | commercial third party | stackone.com, composio.dev | http | vendor-specific | 2026-12 (not evaluated) |
| Official Sophos server | none-known | - | - | - | 2026-12 |

Recommended: `sophos-central-mcp-server`, started with **`SOPHOS_READ_ONLY=true`** for the read credential
(the README says read-only mode registers only read tools and blocks non-GET requests). Run a second, separately
credentialed instance only when you want the agent to propose containment.

> **Community server warning.** Review the code before use, pin an exact npm version
> (`npx -y sophos-central-mcp-server@<version>`), run it with least-privilege credentials, and keep HTTP transport on
> loopback (or set `MCP_HTTP_TOKEN`). The tool count differs between the README (377) and the repo description (360):
> list the tools yourself with `/mcp` in Claude Code or an MCP `tools/list` call.

Tool names used below were copied from the Aaronjacobs000 README (prefix `sophos_`). Anything not seen there is `TODO-verify`.

## Setup

Create the API credential in Sophos Central: **Global Settings → API Credentials Management → Add Credential**,
choose the role (see least privilege), and store the client ID and secret in your secret manager.

### Claude Code
```bash
claude mcp add sophos \
  -e SOPHOS_CLIENT_ID='${SOPHOS_CLIENT_ID}' -e SOPHOS_CLIENT_SECRET='${SOPHOS_CLIENT_SECRET}' \
  -e TRANSPORT=stdio -e SOPHOS_READ_ONLY=true \
  -- npx -y sophos-central-mcp-server@<pinned-version>
```
Or merge [`mcp.json`](mcp.json) into the project `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "sophos": {
      "type": "local",
      "command": ["npx", "-y", "sophos-central-mcp-server@<pinned-version>"],
      "environment": {
        "SOPHOS_CLIENT_ID": "{env:SOPHOS_CLIENT_ID}",
        "SOPHOS_CLIENT_SECRET": "{env:SOPHOS_CLIENT_SECRET}",
        "TRANSPORT": "stdio",
        "SOPHOS_READ_ONLY": "true"
      },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.sophos]
command = "npx"
args = ["-y", "sophos-central-mcp-server@<pinned-version>"]
env = { TRANSPORT = "stdio", SOPHOS_READ_ONLY = "true" }
env_vars = ["SOPHOS_CLIENT_ID", "SOPHOS_CLIENT_SECRET"]   # passed through from your shell; TODO-verify key name on your Codex version
```

## Least privilege

Sophos Central API credentials take one of the built-in roles (Super Admin, Admin, Help Desk, Read-only) or a
custom role (Central Enterprise/partner and newer tenants). Exact permission names per API are `TODO-verify` in
your console.

| Credential | Role | Used for |
|---|---|---|
| `sophos-read` | **Read-only** (or custom read role) | Tier R/E: alerts, endpoints, SIEM, detections, cases (read), XDR / Live Discover queries (TODO-verify that your read role can run queries) |
| `sophos-response` | Custom role with endpoint isolation, scans, blocked items, alert actions only; never Super Admin | Tier C: isolate/release, block SHA-256, acknowledge alerts, update cases |

Keep the response credential out of the default agent session. Partner/organization credentials (`X-Partner-ID`,
`X-Organization-ID`) reach every tenant: do not give them to an agent unless it really works across tenants.

## Capability map

| Capability | Tier | MCP tool (sophos-central-mcp-server) | API (see `references/api.md`) | Notes |
|---|---|---|---|---|
| `edr.get_alert` / `siem.get_alert` | R | `sophos_get_alert`, `sophos_list_alerts`, `sophos_search_alerts` | `GET /common/v1/alerts/{alertId}`, `GET /common/v1/alerts`, `POST /common/v1/alerts/search` | Central alerts |
| `edr.get_alert` (XDR detections) | R | `sophos_run_detections_query` → `sophos_get_detections_run` → `sophos_get_detections_results` | `POST /detections/v1/queries/detections` (+ run/results) | Async run |
| `edr.search_telemetry` / `siem.search` | R | `sophos_run_xdr_query` → `sophos_get_xdr_query_run` → `sophos_get_xdr_query_results` | `POST /xdr-query/v1/queries/runs` | Data Lake SQL (`xdr_data`); dialect `sql` |
| `edr.process_tree` | R | via `sophos_run_xdr_query` / Live Discover | XDR / Live Discover queries in `references/queries.md` | No dedicated tree tool; console Threat Graph is manual |
| `edr.host_info` / `asset.lookup` | R | `sophos_get_endpoint`, `sophos_list_endpoints`, `sophos_get_endpoint_isolation_status` | `GET /endpoint/v1/endpoints[/{id}]`, `GET /endpoint/v1/endpoints/{id}/isolation` | |
| `edr.file_prevalence` | R | `sophos_run_xdr_query` | XDR query (count distinct hosts by `sha256`) | |
| `edr.collect_artifacts` | R | `sophos_run_live_discover_query` (+ run/results), `sophos_request_forensic_logs` | `POST /live-discover/v1/queries/runs`, `POST /endpoint/v1/endpoints/{id}/forensic-logs`, `.../memory-dumps` | Runs on the device; quota 10 runs/min, 500/day |
| `siem.update_alert` | R* | `sophos_acknowledge_alert` | `POST /common/v1/alerts/{alertId}/actions` | Allowed action values TODO-verify per alert (`allowedActions` field) |
| `case.search` / `case.get` | R | `sophos_list_cases`, `sophos_get_case`, `sophos_list_case_detections`, `sophos_get_case_mitre_summary` | `GET /cases/v1/cases[/{caseId}]`, `.../detections`, `.../impacted-entities`, `.../mitre-attack-summary` | |
| `case.create` / `case.update` | R* | `sophos_create_case`, `sophos_update_case` | `POST /cases/v1/cases`, `PATCH /cases/v1/cases/{caseId}` | |
| `edr.isolate_host` | **C** | `sophos_isolate_endpoint`, `sophos_bulk_isolate_endpoints` | `POST /endpoint/v1/endpoints/isolation`, `PATCH /endpoint/v1/endpoints/{id}/isolation` | Requires XDR/MDR licence |
| `edr.release_host` | **C** | `sophos_release_endpoint` | `PATCH /endpoint/v1/endpoints/{id}/isolation` (`enabled: false`) | |
| `edr.add_ioc_block` | **C** | TODO-verify (blocked-items tool not confirmed) | `POST /endpoint/v1/settings/blocked-items` (SHA-256), `POST /endpoint/v1/settings/blocked-addresses/bulk` | Tenant-wide |
| `edr.kill_process` | **C** | none | manual: Live Response console (Central → device → Live Response) | No public API confirmed |
| `edr.quarantine_file` | **C** | none | manual / TODO-verify | Sophos auto-cleans detected files; on-demand scan via `sophos_scan_endpoint` / `POST /endpoint/v1/endpoints/{id}/scans` |
| `edr.remediate_host` | **D** | none | manual (Live Response, reimage) | |
| `idp.*` (Sophos ITDR) | R | TODO-verify | Identity GraphQL APIs (Fusion) TODO-verify | |

## Tier C/D tools the community server exposes (gate or deny)

Deny these in client permissions for the read session, or run with `SOPHOS_READ_ONLY=true`:

- **C (approval):** `sophos_isolate_endpoint`, `sophos_bulk_isolate_endpoints`, `sophos_release_endpoint`,
  `sophos_scan_endpoint`, `sophos_bulk_scan_endpoints`, `sophos_add_isolation_exclusion`,
  `sophos_set_endpoint_maintenance_mode`, `sophos_request_forensic_logs`, `sophos_acknowledge_alert` (R*),
  `sophos_create_case` / `sophos_update_case` (R*), `sophos_cancel_xdr_query_run`.
- **D (always deny for agents):** `sophos_delete_endpoint`, `sophos_bulk_delete_endpoints`, `sophos_restore_endpoint`,
  `sophos_toggle_tamper_protection` (turning tamper protection off is defence evasion), `sophos_delete_case`,
  any policy / exclusion / admin / role / user create-update-delete tool.

Example Claude Code deny list (`.claude/settings.json`):
```json
{"permissions": {"deny": [
  "mcp__sophos__sophos_delete_endpoint", "mcp__sophos__sophos_bulk_delete_endpoints",
  "mcp__sophos__sophos_toggle_tamper_protection", "mcp__sophos__sophos_delete_case"],
 "ask": ["mcp__sophos__sophos_isolate_endpoint", "mcp__sophos__sophos_bulk_isolate_endpoints",
  "mcp__sophos__sophos_release_endpoint", "mcp__sophos__sophos_scan_endpoint"]}}
```

## Gotchas
- **Data region.** After the token call, `GET https://api.central.sophos.com/whoami/v1` returns `apiHosts.dataRegion`
  (for example `https://api-eu01.central.sophos.com`); every tenant call goes there with `X-Tenant-ID`. Regions:
  eu01, eu02, us01, us03, ca01, au01, jp01, in01, br01, ae01.
- **Token lifetime** is 3600 s; refresh on 401.
- **SIEM API** returns only the last 24 hours (`from_date` must be within 24 h). Use it for polling, not hunting.
- **Live Discover quota:** 10 query runs per minute and 500 per day per tenant, on top of global rate limits; HTTP 429
  when exceeded. Journal tables (`sophos_*_journal`) need a time constraint or they are slow/fail.
- **XDR Query** results: up to 500,000 rows, 2,000 per page, `page` 1–250. The REST XDR Query API is listed as
  **legacy** in favour of Fusion GraphQL (Search / Data Lake Search). Fusion tenants may also see the classic tools
  flagged by the MCP server's migration check.
- **Isolation needs an XDR/MDR licence**; without it the API rejects isolation.
- Data Lake retention depends on licence (typically 30 days; longer with add-ons): TODO-verify for your tenant.
- Global API rate limits exist ("Rate limits" page on developer.sophos.com); numbers not captured here: TODO-verify.

Sources (checked 2026-12): https://developer.sophos.com/apis, https://developer.sophos.com/getting-started-tenant,
https://developer.sophos.com/reference/endpoint-v1/, https://developer.sophos.com/reference/common-v1/,
https://developer.sophos.com/siem, https://developer.sophos.com/getting-started-with-live-discover,
https://developer.sophos.com/getting-started-with-xdr-query, https://developer.sophos.com/detections,
https://developer.sophos.com/reference/cases-v1/, https://github.com/Aaronjacobs000/sophos-mcp.
