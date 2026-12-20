# Cortex XDR / XSIAM public API reference (for agents)

Sources (checked 2026-12), all official Palo Alto Networks docs:
- Get started (auth, rate limits): https://cortex-docs.paloaltonetworks.com/xdr-3-api/get-started-with-cortex-xdr-apis
- Incident management: https://cortex-docs.paloaltonetworks.com/xdr-3-api/cortex-xdr-3.x-apis/incident-management
- Endpoint management: https://cortex-docs.paloaltonetworks.com/xdr-3-api/cortex-xdr-3.x-apis/endpoint-management
- Response action: https://cortex-docs.paloaltonetworks.com/xdr-3-api/cortex-xdr-3.x-apis/response-action
- XQL query: https://cortex-docs.paloaltonetworks.com/xdr-3-api/cortex-xdr-3.x-apis/xql-query
- Script execution, audit log, rule management (IOCs): same folder, `script-execution`, `audit-log`, `rule-management`

The pages are the Cortex XDR 3.x API (OpenAPI "Cortex XDR REST API" 3.18). XSIAM uses the same
`/public_api/v1` pattern; confirm each call in the XSIAM API reference before relying on it (`TODO-verify`).

## Authentication

Create the key under **Settings → Configurations → Integrations → API Keys → + New Key**. Note:
- **API key** → header `Authorization`
- **API key ID** → header `x-xdr-auth-id`
- **FQDN** → right-click the key → **View Examples**. Base URL is `https://api-<fqdn>`.

**Standard key:** send the key as is.
```bash
curl -s -X POST "$CORTEX_API_URL/public_api/v1/incidents/get_incidents" \
  -H "x-xdr-auth-id: $CORTEX_API_KEY_ID" -H "Authorization: $CORTEX_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"request_data":{"filters":[{"field":"status","operator":"eq","value":"new"}],"search_from":0,"search_to":100,"sort":{"field":"creation_time","keyword":"desc"}}}'
```

**Advanced key** (replay-resistant, recommended for scripts): `Authorization = sha256(api_key + nonce + timestamp_ms)`,
plus the headers `x-xdr-nonce` (a 64-character random string) and `x-xdr-timestamp` (epoch ms). cURL cannot do this by
itself; `scripts/palo_alto_cortex_xdr_api.py` does it when `CORTEX_AUTH_TYPE=advanced`.

Permissions come from the key's **role** (or Custom permissions) and optional **scope**. HTTP 402 means a missing license and 403 means missing RBAC permission.

## Request conventions
- Every call is `POST` with a body `{"request_data": {...}}`, reads included.
- Filters: `[{"field": ..., "operator": "in|eq|gte|lte", "value": ...}]`, combined with AND (no OR).
- Times are Unix epoch **milliseconds** (UTC).
- Pagination: `search_from` (default 0) and `search_to` (exclusive). The window is at most **100** results; loop until `total_count` is reached.
- `Accept-Encoding: gzip` gives compressed responses.

## Rate limits
- **10 requests/second per tenant**, shared by all keys and integrations. HTTP 429 means back off exponentially.
- `get_incident_extra_data`: **10 requests/minute per tenant**. Use `get_incidents` with a `modification_time` filter to find changed incidents, then fetch extra data only for those you need.
- XQL: at most **4 concurrent** API queries (more are rejected with HTTP 400), and queries consume the tenant's quota (`get_quota`).

## READ endpoints (tier R)

| Use case | Endpoint | Key request fields |
|---|---|---|
| List incidents (cases) | `/public_api/v1/incidents/get_incidents` | filters `creation_time`, `modification_time`, `incident_id_list`, `status`, `alert_sources`, `starred`, `description`; sort `creation_time\|incident_id\|modification_time` |
| Incident with alerts, network/file artifacts | `/public_api/v1/incidents/get_incident_extra_data` | `incident_id`, `alerts_limit` |
| List alerts (issues) | `/public_api/v1/alerts/get_alerts` | filters `alert_id_list` (ints), `alert_source`, `severity` (`low\|medium\|high\|critical`), `creation_time`, `server_creation_time` |
| Alert events | `/public_api/v2/alerts/get_alerts_multi_events` | `filters` |
| Alert PCAP | `/public_api/v1/alerts/get_alerts_pcap` | filters `alert_id_list` ... |
| Endpoints (filtered) | `/public_api/v1/endpoints/get_endpoint` | filters `endpoint_id_list`, `endpoint_status` (`connected\|disconnected\|lost\|uninstalled`), `hostname`, `ip_list`, `public_ip_list`, `platform`, `isolate` (`isolated\|unisolated`), `group_name`, `alias`, `first_seen`, `last_seen` |
| All endpoints (unfiltered) | `/public_api/v1/endpoints/get_endpoints` | `{}` |
| Endpoint policy | `/public_api/v1/endpoints/get_policy` | `endpoint_id` |
| Device control violations | `/public_api/v1/device_control/get_violations` | filters incl. `hostname`, `username`, `vendor`, `timestamp` |
| XQL start | `/public_api/v1/xql/start_xql_query` | `query`, `timeframe` `{"relativeTime": ms}` or `{"from": ms, "to": ms}`, `tenants` (MSSP) → `reply` = query ID |
| XQL results | `/public_api/v1/xql/get_query_results` | `query_id`, `pending_flag`, `limit`, `format` (`json\|csv`) → `reply.status` `PENDING\|SUCCESS\|FAIL`, `reply.results.data` |
| XQL > 1000 rows | `/public_api/v1/xql/get_query_results_stream` | `stream_id`, `is_gzip_compressed` |
| XQL quota | `/public_api/v1/xql/get_quota` | `{}` |
| Management audit log | `/public_api/v1/audits/management_logs` | filters `email`, `type`, `sub_type`, `result`, `timestamp` |
| Agent audit reports | `/public_api/v1/audits/agents_reports` | filters `endpoint_id`, `endpoint_name`, `type`, `category`, `timestamp` ... |
| Action status | `/public_api/v1/actions/get_action_status` | `group_action_id` |
| Quarantine status | `/public_api/v1/quarantine/status` | `files` |
| Scripts library | `/public_api/v1/scripts/get_scripts`, `get_script_metadata`, `get_script_code` | |
| Script results | `/public_api/v1/scripts/get_script_execution_status`, `get_script_execution_results`, `get_script_execution_results_files` | `action_id` |

### XQL flow
```bash
QID=$(curl -s -X POST "$CORTEX_API_URL/public_api/v1/xql/start_xql_query" \
  -H "x-xdr-auth-id: $CORTEX_API_KEY_ID" -H "Authorization: $CORTEX_API_KEY" -H "Content-Type: application/json" \
  -d '{"request_data":{"query":"dataset = xdr_data | filter event_type = ENUM.PROCESS | limit 10","timeframe":{"relativeTime":86400000}}}' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["reply"])')
curl -s -X POST "$CORTEX_API_URL/public_api/v1/xql/get_query_results" \
  -H "x-xdr-auth-id: $CORTEX_API_KEY_ID" -H "Authorization: $CORTEX_API_KEY" -H "Content-Type: application/json" \
  -d "{\"request_data\":{\"query_id\":\"$QID\",\"pending_flag\":true,\"limit\":1000,\"format\":\"json\"}}"
```
Poll while `status` is `PENDING`. If more than 1000 results match, `results.stream_id` is set.

## Case and alert updates (tier R*: state on the alert or case only)
| Endpoint | Fields |
|---|---|
| `/public_api/v1/incidents/update_incident` | `incident_id`, `update_data` (assignee, status, severity, resolve comment) |
| `/public_api/v1/alerts/update_alerts` | `alert_id_list`, `update_data` |

## RESPONSE endpoints (tier C/D: human approval required)

| Action | Endpoint | Tier | Body | Verify / rollback |
|---|---|---|---|---|
| Isolate | `/public_api/v1/endpoints/isolate` | C | `endpoint_id` (one) **or** `filters` `endpoint_id_list` (≤ 1000), optional `incident_id` | `get_action_status`; `get_endpoint` with `isolate=isolated`. Rollback: unisolate |
| Release isolation | `/public_api/v1/endpoints/unisolate` | C | same | `get_endpoint` with `isolate=unisolated` |
| Quarantine file | `/public_api/v1/endpoints/quarantine` | C | `filters` `endpoint_id_list`, `file_path`, `file_hash`, `incident_id` | `quarantine/status`. Rollback: `/public_api/v1/endpoints/restore` (`file_hash`, `endpoint_id`) |
| Block hash | `/public_api/v1/hash_exceptions/blocklist` | C | `hash_list`, `comment`, `incident_id` | Console block list. Removal path: `TODO-verify` |
| Insert IOC rules | `/public_api/v1/indicators/insert_jsons` (or `insert_csv`) | C | indicator objects (`TODO-verify` the schema in rule-management) | |
| Scan endpoints | `/public_api/v1/endpoints/scan`, cancel `endpoints/abort_scan` | C | `filters`, `incident_id` | `get_action_status` |
| Retrieve file | `/public_api/v1/endpoints/file_retrieval` | R (touches the endpoint) | `filters` `endpoint_id_list`, `files` per OS | `actions/file_retrieval_details` |
| Forensic triage | `/public_api/v1/triage_endpoint` (presets: `get_triage_presets`) | R (touches the endpoint) | `agent_ids`, `collector_uuid` | |
| Run script | `/public_api/v1/scripts/run_script`, `run_snippet_code_script` | **D for agents** | `script_uid` or `snippet_code`, `filters`, `timeout` | Results via `action_id`. Arbitrary code: deny by default |
| Allowlist hash | `/public_api/v1/hash_exceptions/allowlist` | **deny** | | Weakens protection |
| Delete endpoints, exceptions, disable prevention, profile edits | `endpoints/delete`, `legacy_exceptions/*`, `disable_prevention/*`, `profiles/prevention/*` | **deny** | | Weakens protection |

Isolate example (only after approval):
```bash
curl -s -X POST "$CORTEX_API_URL/public_api/v1/endpoints/isolate" \
  -H "x-xdr-auth-id: $CORTEX_RESPOND_KEY_ID" -H "Authorization: $CORTEX_RESPOND_KEY" -H "Content-Type: application/json" \
  -d '{"request_data":{"endpoint_id":"<endpoint_id>","incident_id":"<incident_id>"}}'
# reply.action_id -> POST /public_api/v1/actions/get_action_status {"request_data":{"group_action_id":"<action_id>"}}
```

Kill process: no dedicated public endpoint was found. Use Live Terminal in the console, or a vetted library script
through `run_script` (`TODO-verify` the script name and UID in your tenant).

## Script
`scripts/palo_alto_cortex_xdr_api.py` (standard library only, not tested against a live tenant) covers
`incidents`, `incident`, `alerts`, `endpoints`, `xql`, `quota`, `audit`, `action-status`, and the gated
`isolate`, `unisolate` and `blocklist-hash` (each needs `--execute --confirm "<target>"`).
