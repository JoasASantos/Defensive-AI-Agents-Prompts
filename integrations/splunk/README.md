# Splunk integration pack

Status: `mcp-official` (Splunk MCP Server app, Splunkbase app 7931, preinstalled on recent Splunk Cloud) plus
`api` (Splunk REST, Enterprise Security notable/finding API, Splunk SOAR REST).

Vendor operating skill: [`skills/vendors/splunk/SKILL.md`](../../skills/vendors/splunk/SKILL.md)

## Products covered

- Splunk Enterprise and Splunk Cloud Platform (SPL / SPL2 search, saved searches, alerts, indexes, KV store).
- Splunk Enterprise Security (ES 7 notables; ES 8 findings, investigations, risk-based alerting, response plans).
- Splunk SOAR (containers, artifacts, playbook runs) — REST only, **no MCP server known**.
- Splunk Observability tools also ship in the MCP server (`o11y_*`); not mapped here.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Splunk MCP Server (app "MCP Server for Splunk platform") | official | Docs: https://help.splunk.com/en/splunk-enterprise/mcp-server-for-splunk-platform · Splunkbase app 7931 · tools: https://help.splunk.com/en/splunk-enterprise/mcp-server-for-splunk-platform/2.2/use-and-manage-mcp-server-tools | HTTP endpoint inside Splunk (app-provided URL on 443, or legacy `https://<host>:8089/services/mcp`); documented client bridge `npx -y mcp-remote` | **Encrypted MCP token** created in the app (per user; cannot call the normal REST API) as `Authorization: Bearer` | 2026-12 (v2.2 docs) |
| splunk/splunk-mcp-server2 | community/unofficial (repo in the `splunk` GitHub org, labelled "Unofficial"; ~39 stars, last push 2025-06) | https://github.com/splunk/splunk-mcp-server2 | stdio or SSE | Splunk credentials/token in `.env` | 2026-12 |
| livehybrid/splunk-mcp | community — **archived**, README points to the official server | https://github.com/livehybrid/splunk-mcp | — | — | 2026-12 |
| Splunk SOAR | none-known | — | — | — | 2026-12 |

The legacy Splunk-hosted "On-Cloud" (SCS) MCP endpoint is deprecated; use the app.

### Confirmed tool names (official server, docs v2.2, 2026-12)

Platform: `splunk_run_query`, `splunk_submit_query`, `splunk_get_query_results`, `splunk_cancel_query`,
`splunk_get_info`, `splunk_get_indexes`, `splunk_get_index_info`, `splunk_get_metadata`, `splunk_get_user_info`,
`splunk_get_user_list`, `splunk_get_kv_store_collections`, `splunk_get_knowledge_objects`,
`splunk_run_saved_search`, `splunk_list_alerts`, `splunk_get_alert_details`, `splunk_list_fired_alerts`,
`splunk_get_fired_alert_details`, `splunk_get_fired_alert_results`, `splunk_get_alert_throttle`,
`splunk_list_active_throttles`, `splunk_get_alert_action_status`, `splunk_find_silent_alerts`,
`splunk_get_sourcetypes`.

AI Assistant (needs Splunk AI Assistant with Agent Mode): `saia_find_data_source`, `saia_generate_spl`,
`saia_explain_spl`, `saia_optimize_spl`, `saia_ask_splunk_question`.

Enterprise Security 8 (read): `es_list_findings`, `es_get_finding`, `es_get_finding_fields`,
`es_list_investigations`, `es_get_investigation`, `es_get_investigation_findings`,
`es_get_investigation_artifacts`, `es_get_investigation_history`, `es_get_investigation_notes`,
`es_get_related_investigations`, `es_get_ai_analysis`, `es_get_risk_scores`, `es_list_queues`, `es_get_queue`,
`es_list_response_plans`, `es_get_response_plan`, `es_get_response_plan_task_notes`,
`es_list_splunk_owned_response_plans`, `es_get_splunk_owned_response_plan`, `es_list_finding_aggregation_rules`.

Federated / data lake promotion: `mdl_prepare_promotion`, `mdl_create_promotion_job`,
`mdl_get_or_list_promotion_jobs`, `mdl_manage_promotion`.

Older app versions (1.x) used `run_splunk_query` and other unprefixed names: run `/mcp` (Claude Code) or a
`tools/list` call to see what your version exposes. Community server tools (splunk-mcp-server2 README):
`validate_spl`, `search_oneshot`, `search_export`, `get_indexes`, `get_saved_searches`, `run_saved_search`.

## Setup

1. Install/upgrade the **MCP Server for Splunk platform** app (Splunk Cloud 10.6+ ships it). Admin (capability
   `mcp_tool_admin`) sets timeouts, row limits, rate limits, **allowed SPL commands** and enabled tools.
2. Each user creates their own **encrypted token** in the app; copy the endpoint URL shown by the app.
3. Store them as `SPLUNK_MCP_URL` and `SPLUNK_MCP_TOKEN` (env / secret manager). Do not reuse it for REST.

### Claude Code

```bash
# Documented pattern: mcp-remote bridge (needs Node.js; mcp-remote is not a Splunk component)
claude mcp add splunk -- npx -y mcp-remote "${SPLUNK_MCP_URL}" --header "Authorization: Bearer ${SPLUNK_MCP_TOKEN}"
# Direct HTTP transport (TODO-verify against your app version):
# claude mcp add --transport http splunk "${SPLUNK_MCP_URL}" --header "Authorization: Bearer ${SPLUNK_MCP_TOKEN}"
```
Project scope: copy [`mcp.json`](mcp.json) to `.mcp.json` (env placeholders are expanded by Claude Code).

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "splunk": {
      "type": "local",
      "command": ["npx", "-y", "mcp-remote", "{env:SPLUNK_MCP_URL}", "--header", "Authorization: Bearer {env:SPLUNK_MCP_TOKEN}"],
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.splunk]
command = "npx"
args = ["-y", "mcp-remote", "https://<MCP_SERVER_ENDPOINT>", "--header", "Authorization: Bearer ${SPLUNK_MCP_TOKEN}"]
env_vars = ["SPLUNK_MCP_TOKEN"]
```
Codex does not expand `${VAR}` inside `args` in every version (`TODO-verify`); if not, wrap the command in a
small shell script that reads the token from the environment.

Self-signed certificates (lab only): `NODE_TLS_REJECT_UNAUTHORIZED=0` in the server `env`, as documented.

## Least privilege

| Use | Credential | Splunk role / capability |
|---|---|---|
| MCP tools | Per-user encrypted MCP token | Role with `mcp_tool_execute` (`TODO-verify` exact name for your version) + search on the required indexes only; **no** `mcp_tool_admin` |
| REST read (`splunk_api.py search`, `indexes`, `saved-searches`) | Splunk auth token for a dedicated `svc_agent_read` user | Custom role: `search`, `rest_properties_get`, `srchIndexesAllowed` limited (e.g. `notable`, `risk`, security indexes), `srchJobsQuota` small, `srchMaxTime` capped; **no** `delete_by_keyword`, `edit_*`, `schedule_search` |
| ES notable/finding updates (R*) | Separate `svc_agent_triage` token | `ess_analyst` + `edit_notable_events` |
| SOAR reads | SOAR automation user token (`ph-auth-token`), IP allow-listed | Role with view on containers/artifacts |
| SOAR playbook runs (C) | Separate automation user | Role allowed to execute only the approved playbooks |
| Correlation search changes (C) | CI pipeline only | `edit_correlationsearches` / ES admin |

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.search` | R | `splunk_run_query` (short) · `splunk_submit_query` + `splunk_get_query_results` (long) · API `search` | Dialect `spl` |
| `siem.get_alert` | R | `es_get_finding`, `es_get_finding_fields` (ES 8) · API `notables` (`` `notable` `` macro, ES 7/8) · `splunk_get_fired_alert_results` | |
| `siem.update_alert` | R* | API `update-notable` (`/services/notable_update`) · ES 8 investigation update API `TODO-verify` path | No MCP write tool documented |
| `siem.list_rules` | R | `splunk_list_alerts`, `splunk_get_alert_details`, `splunk_find_silent_alerts` · API `saved-searches --filter action.correlationsearch.enabled=1` | |
| `siem.deploy_rule` | C | Manual / CI (savedsearches.conf, ES content management) | |
| `case.search` / `case.get` | R | `es_list_investigations`, `es_get_investigation`, `es_get_investigation_findings` · SOAR API `soar-containers`, `soar-container` | |
| `case.comment` / `case.update` | R* | API `update-notable --comment` · ES 8 notes API `TODO-verify` | |
| `idp.signin_logs`, `edr.search_telemetry`, `proxy.logs`, `dns.logs`, `fw.traffic_logs`, `cloud.audit_logs` | R | `splunk_run_query` on CIM data models (Authentication, Endpoint, Web, Network_Resolution, Network_Traffic, Change) | Use `tstats` on accelerated data models |
| `asset.lookup` / `user.lookup` | R | `splunk_run_query` on ES asset/identity lookups (`| inputlookup asset_lookup_by_str`, `identity_lookup_expanded`) | |
| `ti.lookup` | E | `splunk_run_query` on ES threat intel (`| inputlookup ip_intel` etc.) | Internal TI only |
| Response (`edr.isolate_host`, `idp.disable_user`, `fw.block_indicator`, …) | C/D | SOAR API `soar-run-playbook` (or ES adaptive response) | Tier = what the playbook does |

## Tier C/D and risky actions exposed by the MCP server — gate or deny

- `splunk_run_query` / `splunk_submit_query` run **arbitrary SPL**: commands such as `delete`, `outputlookup`,
  `collect`, `sendemail`, `sendalert`, `script`, `run`, `map` can change state or exfiltrate. Restrict them with
  the app's **allowed SPL commands** setting and the role (`delete_by_keyword` never granted).
- `splunk_run_saved_search` can trigger saved searches with alert actions (notifications, adaptive response).
- `mdl_create_promotion_job`, `mdl_manage_promotion`: create/cancel/pause data promotion jobs (cost, data
  movement) → treat as tier C; deny in client permissions unless needed.
- `splunk_cancel_query`: cancels and deletes a search's results (low risk; allow only for own searches).
- `o11y_execute_signalflow_program`: read-only analytics but consumes quota.
- All `es_*` tools are documented as read (get/list).

## Gotchas

- MCP encrypted tokens are MCP-only; REST calls need a separate Splunk auth token (Bearer) or session key.
- Splunk Cloud REST (port 8089) is closed by default: allow-list the agent's egress IP (ACS `search-api`).
- MCP admin settings enforce tool-call timeout, default/max row limit (≤ 5M) and global/per-tool rate limits;
  use `splunk_submit_query` + paged `splunk_get_query_results` for long searches.
- Search concurrency is per role (`srchJobsQuota`); skipped/queued searches look like empty results — check
  job `messages`.
- ES 8 renamed notables to **findings** and incidents to **investigations**; the `notable` index and
  `notable_update` still work for ES 7, and ES 8 documents `public/v2` investigation endpoints whose exact URL
  path is `TODO-verify` (the help pages render client-side).
- Retention is per index (`frozenTimePeriodInSecs`); absence of events older than retention is not absence
  of activity.
- Time: `_time` is UTC epoch; the UI shows the user's timezone. Always pass `earliest`/`latest` explicitly.
