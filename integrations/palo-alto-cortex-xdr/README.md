# Palo Alto Networks Cortex XDR / XSIAM integration

Status: `mcp-official` (open beta; the built-in tools are read-only) plus the `api` mapping for everything else.

## Products covered

| Product | Notes |
|---|---|
| **Cortex XDR** (Prevent, Pro per Endpoint, Pro per GB) | Incidents, alerts, endpoints, XQL hunting, response actions, scripts, audit |
| **Cortex XSIAM** | Same Cortex MCP Server; XQL is the same language. Its public API follows the same `/public_api/v1/...` pattern, but check each endpoint in the XSIAM API reference (`TODO-verify` for any XSIAM-only differences) |
| **Cortex XSOAR** | Separate product (SOAR and case management). Use the `cortex-xsoar` pack for playbooks and war-room automation. XSIAM includes XSOAR-style playbooks; standalone XDR does not |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Cortex MCP Server (Palo Alto Networks) | official (open beta) | https://cortex-docs.paloaltonetworks.com/cortex-xdr/configure-cortex-xdr/configure-and-deploy-cortex-xdr/cortex-mcp-server | stdio (default) or streamable HTTP | Cortex API key + API key ID + API URL | 2026-12 |
| CoveoSec `xsiam-mcp` | community (0 stars, 1 commit when checked) | https://github.com/CoveoSec/xsiam-mcp | stdio | `XSIAM_API_KEY`, `XSIAM_API_KEY_ID`, `XSIAM_FQDN` | 2026-12 |

**Official server notes (from vendor docs):**
- It is not on GitHub or PyPI. Download it from the console: **Settings → Configurations → Integrations → Cortex MCP Server → Download MCP File**. Verify the checksum (`shasum -a 256 -c cortex-checksum.zip.sha256`).
- It runs in Docker (`docker run --env-file .env -i --rm cortex-mcp`) or in a Poetry virtualenv on Python ≥ 3.13 (`python src/main.py`). Read the README inside the zip for the build command.
- Environment variables (from the client-config docs page): `CORTEX_MCP_PAPI_URL`, `CORTEX_MCP_PAPI_AUTH_HEADER` (the API key), `CORTEX_MCP_PAPI_AUTH_ID` (the key ID), `MCP_TRANSPORT` (`stdio` or `streamable-http`).
- Built-in tools (from "Use the Cortex MCP Server"): `get_assets`, `get_assets_by_id`, `get_cases`, `get_issues`, `get_assessment_profile_results`, `get_filtered_endpoints`. **All are read-only.** `python src/cli.py update` downloads new or updated built-in tools into `builtin_components/`, which is replaced on every update, so the list can grow. Re-check it with `/mcp` (Claude Code) or a `tools/list` call after each update.
- **Custom tools** can be added, including tools that write to the tenant. Any custom tool that isolates, blocks, quarantines, runs scripts or changes policy is tier C/D. Add it to the deny/ask list below.

**Community server warning:** `xsiam-mcp` generates about 129 tools from the XSIAM OpenAPI spec, including a "Response Actions" category. Review the code, pin a commit, give it a read-only key, and restrict it with `XSIAM_TOOLSETS`. Generated tool names are not listed in its README, so this pack maps no capabilities to it (`TODO-verify` with `uv run xsiam-mcp --list`).

## Setup

Keep the API key in an `.env` file (mode 600) or a secrets manager. Never put it in a committed config file.

**Claude Code** (Docker build of the official server):
```bash
claude mcp add cortex -- docker run --env-file /secure/path/cortex.env -i --rm cortex-mcp
```
or project `.mcp.json`, as in `mcp.json` in this folder.

**OpenCode** (`opencode.json`):
```json
{
  "mcp": {
    "cortex": {
      "type": "local",
      "command": ["docker", "run", "--env-file", "/secure/path/cortex.env", "-i", "--rm", "cortex-mcp"],
      "enabled": true
    }
  }
}
```

**Codex** (`~/.codex/config.toml`):
```toml
[mcp_servers.cortex]
command = "docker"
args = ["run", "--env-file", "/secure/path/cortex.env", "-i", "--rm", "cortex-mcp"]
```

`cortex.env`:
```
CORTEX_MCP_PAPI_URL=https://api-<your-fqdn>
CORTEX_MCP_PAPI_AUTH_HEADER=${CORTEX_API_KEY}
CORTEX_MCP_PAPI_AUTH_ID=${CORTEX_API_KEY_ID}
MCP_TRANSPORT=stdio
```

## Least privilege

API keys are created under **Settings → Configurations → Integrations → API Keys**, with a role (or Custom permissions), an optional expiration date and an optional scope (when Scope-Based Access Control is on).

| Credential | Role / permissions | Used for |
|---|---|---|
| `cortex-read` (MCP server, read script) | **Viewer** (the MCP download page preselects Standard + Viewer), or Custom with view-only rights on incidents/alerts, endpoints and XQL | Tiers R/E |
| `cortex-respond` (separate key, separate env file) | Custom role with only the response permissions you allow (isolation, file blocklist, quarantine, file retrieval). No endpoint administration, no prevention-policy or exception rights | Tier C, used only after approval |

- Set an expiration date on both keys and use **Advanced** keys (nonce + timestamp hash, replay-resistant) for scripts. The script in this repo supports both.
- XQL API queries count against the tenant's query quota (`get_quota`). Give the hunting key to people who know that.
- Required licenses: XQL API needs Pro per Endpoint or Pro per GB. Isolation needs Prevent or Pro per Endpoint.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | api `POST /public_api/v1/xql/start_xql_query` + `get_query_results` | No built-in MCP tool runs XQL; a custom MCP tool can |
| `siem.get_alert` | R | `get_issues` · api `alerts/get_alerts`, `v2/alerts/get_alerts_multi_events` | "Issues" is the newer name for alerts in Cortex |
| `siem.update_alert` | R* | api `alerts/update_alerts` | Status, severity and comments on alerts |
| `case.search` / `case.get` | R | `get_cases` · api `incidents/get_incidents`, `incidents/get_incident_extra_data` | "Cases" is the newer name for incidents; `get_incident_extra_data` is limited to 10 requests/min |
| `case.update` / `case.comment` | R* | api `incidents/update_incident` | Assignee, status, severity, resolve comment |
| `edr.get_alert` | R | `get_issues` · api `alerts/get_alerts` | |
| `edr.host_info` | R | `get_filtered_endpoints`, `get_assets_by_id` · api `endpoints/get_endpoint` | |
| `asset.lookup` | R | `get_assets`, `get_assets_by_id` | Asset inventory, not a CMDB: owner and criticality may be missing |
| `edr.search_telemetry` | R | api XQL on `xdr_data` | See `skills/vendors/palo-alto-cortex-xdr/references/queries.md` |
| `edr.process_tree` | R | api XQL on `causality_actor_process_*` | Console: Causality View |
| `edr.file_prevalence` | R | api XQL (`comp count_distinct(agent_hostname)`) | |
| `edr.collect_artifacts` | R | api `endpoints/file_retrieval`, `triage_endpoint` | They touch the endpoint; log the action ID |
| `cspm.findings` | R | `get_assessment_profile_results` | Compliance assessment results only |
| `idp.audit_logs` | R | none | `audits/management_logs` is the Cortex tenant's own audit log, not IdP audit |
| `edr.isolate_host` / `edr.release_host` | C | api `endpoints/isolate` / `endpoints/unisolate` | Up to 1000 endpoints per request; track with `actions/get_action_status` |
| `edr.quarantine_file` | C | api `endpoints/quarantine` (rollback: `endpoints/restore`) | |
| `edr.add_ioc_block` | C | api `hash_exceptions/blocklist` (hashes) · `indicators/insert_jsons` (IOC rules) | |
| `edr.kill_process` | C | manual (Live Terminal), or `scripts/run_script` with a kill script `TODO-verify` | |
| `edr.remediate_host` | D | manual (console Remediation suggestions, reimage) | |

## Tier C/D actions to gate or deny

The official server's built-in tools are read-only. Gate these if you add custom MCP tools or run the script with `--execute`:

- **Gate (C):** `endpoints/isolate`, `endpoints/unisolate`, `endpoints/quarantine`, `endpoints/restore`, `hash_exceptions/blocklist`, `indicators/insert_jsons`, `indicators/insert_csv`, `endpoints/scan`, `endpoints/abort_scan`, `endpoints/file_retrieval`, `triage_endpoint`.
- **Treat as D or deny for agents:** `scripts/run_script`, `scripts/run_snippet_code_script` (arbitrary code on endpoints), `endpoints/delete`, `endpoints/upgrade`, `endpoints/downgrade`, `hash_exceptions/allowlist`, `legacy_exceptions/add|edit|delete`, `disable_prevention/add|edit|delete`, `disable_injection_prevention_rules/add|disable`, `profiles/prevention/add|edit`, `profiles/add_signer_cn_to_allowlist`, `distributions/delete`. Allowlists, exceptions and prevention-profile edits weaken protection, which is exactly what an attacker or an injected prompt would want.

## Gotchas

- **Base URL:** `https://api-<fqdn>`. Every call is a `POST` with a JSON body `{"request_data": {...}}`, including reads.
- **Rate limit:** 10 requests/second per tenant, shared by **all** API keys. Exceeding it returns HTTP 429. `get_incident_extra_data` is limited to 10 requests/minute per tenant.
- **Result windows:** `search_from`/`search_to` give at most 100 results per call. XQL returns at most 1000 rows per `get_query_results`; above that you get a `stream_id` for `get_query_results_stream`. Up to 4 XQL API queries can run at once, and extra ones are rejected with HTTP 400.
- **Isolation is asynchronous:** the response only means the request was accepted. Verify with `actions/get_action_status` and `get_endpoint` (`isolate` filter).
- **Time:** filters use Unix epoch **milliseconds**.
- **Data retention** depends on the license and add-ons. Check your tenant before you say "no events found".
- **MSSP:** XQL `tenants` selects child tenants. `sort` is not supported across child tenants.

## Sources (checked 2026-12)
- Cortex MCP Server: overview, install, client config, use (URLs above and `.../cortex-mcp-server/use-the-cortex-mcp-server`)
- API: https://cortex-docs.paloaltonetworks.com/xdr-3-api/get-started-with-cortex-xdr-apis and the sections `incident-management`, `endpoint-management`, `response-action`, `xql-query`, `script-execution`, `audit-log`, `rule-management` under https://cortex-docs.paloaltonetworks.com/xdr-3-api/cortex-xdr-3.x-apis/
