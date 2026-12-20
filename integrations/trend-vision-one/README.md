# Trend Vision One integration pack

Connects the repository's capabilities to **Trend Vision One** (TrendAI Vision One): XDR Workbench alerts and
insights, Search (endpoint, network, email, identity, cloud, mobile, container activity and detections), Observed
Attack Techniques (OAT), endpoint inventory, Response Management (isolate, terminate, collect file, domain account
and email actions), Suspicious Object list, sandbox, case management, Cyber Risk Exposure Management (CREM) and
Container / Cloud security.

Vendor operating skill: [`skills/vendors/trend-vision-one/SKILL.md`](../../skills/vendors/trend-vision-one/SKILL.md).

## Products covered

| Product area | MCP toolset (`-toolsets`) | API path prefix |
|---|---|---|
| Workbench alerts, insights, OAT | `workbench` | `/v3.0/workbench/*`, `/v3.0/oat/*` |
| Search (activity data, detections) | `search` | `/v3.0/search/*` |
| Endpoint inventory / Endpoint Security | `eiqs`, `endpoint` | `/v3.0/eiqs/endpoints`, `/v3.0/endpointSecurity/*` |
| Response Management | `response` | `/v3.0/response/*` |
| Threat intelligence, Suspicious Objects, sweeps | `threatintel` | `/v3.0/threatintel/*` |
| Sandbox Analysis | `sandbox` | `/v3.0/sandbox/*` (TODO-verify exact paths) |
| Case management | `cases` | TODO-verify |
| CREM (attack surface, risk) | `crem` | TODO-verify |
| Email, container, cloud risk, file security, IAM, audit logs, playbooks | `email`, `container`, `cloudrisk`, `filesecurity`, `iam`, `audit`, `playbooks` | various |

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Trend Vision One MCP Server | official (Trend Micro) | https://github.com/trendmicro/vision-one-mcp-server (MIT, Go, ~42 stars, latest tag v0.9.0, image `ghcr.io/trendmicro/vision-one-mcp-server`) | stdio (Docker) | API key in `TREND_VISION_ONE_API_KEY`; `-region` flag | 2026-12 |

Server flags (from the README): `-region` (au, ca, eu, id, in, jp, mea, sg, uk, us, za), `-readonly` (default
`true`; write tools are registered only with `-readonly=false`), `-toolsets` (comma list or `all`), `-host` (custom
endpoint). Over 300 tools; restrict them with `-toolsets` to save context, e.g. `-toolsets workbench,search,eiqs,response,threatintel`.

Read tools used by this pack (names from the server source, `internal/v1mcp/tools`):
`workbench_alerts_list`, `workbench_alert_detail_get`, `workbench_alert_notes_list`, `workbench_insights_list`,
`workbench_insight_get`, `workbench_insight_impact_scope_entities_list`, `workbench_insight_indicators_list`,
`workbench_observed_attack_techniques_list`, `search_endpoint_activities_list`, `search_network_activities_list`,
`search_email_activities_list`, `search_identity_activities_list`, `search_cloud_activities_list`,
`search_container_activities_list`, `search_mobile_activities_list`, `search_detections_list`,
`search_activity_statistics_get`, `search_sensor_statistics_get`, `eiqs_endpoints_list`,
`endpoint_security_endpoints_list`, `endpoint_security_endpoint_get`, `threatintel_suspicious_objects_list`,
`threatintel_feed_indicators_list`, `threatintel_intelligence_reports_list`, `sandbox_analysis_results_list`,
`sandbox_analysis_result_get`, `response_tasks_list`, `response_task_get`, `case_management_cases_list`, `audit_logs_list`.

## Setup

Pin the image to a version tag or digest after review (tag format `TODO-verify` on ghcr.io); examples use `latest`
only for brevity.

### Claude Code
```bash
claude mcp add trend-vision-one -e TREND_VISION_ONE_API_KEY=${TREND_VISION_ONE_API_KEY} -- \
  docker run -i --rm -e TREND_VISION_ONE_API_KEY ghcr.io/trendmicro/vision-one-mcp-server \
  -region us -readonly=true -toolsets workbench,search,eiqs,response,threatintel,sandbox
```
Or merge [`mcp.json`](mcp.json) into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "trend-vision-one": {
      "type": "local",
      "command": ["docker", "run", "-i", "--rm", "-e", "TREND_VISION_ONE_API_KEY",
                  "ghcr.io/trendmicro/vision-one-mcp-server", "-region", "us", "-readonly=true",
                  "-toolsets", "workbench,search,eiqs,response,threatintel,sandbox"],
      "environment": { "TREND_VISION_ONE_API_KEY": "{env:TREND_VISION_ONE_API_KEY}" },
      "enabled": true
    }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.trend-vision-one]
command = "docker"
args = ["run", "-i", "--rm", "-e", "TREND_VISION_ONE_API_KEY", "ghcr.io/trendmicro/vision-one-mcp-server",
        "-region", "us", "-readonly=true", "-toolsets", "workbench,search,eiqs,response,threatintel,sandbox"]
env_vars = ["TREND_VISION_ONE_API_KEY"]
```

### Response-capable instance (separate, gated)
Run a **second** server entry, e.g. `trend-vision-one-response`, with `-readonly=false -toolsets response,threatintel`
and the response API key, and deny its write tools in client permissions except through an approval workflow.
Never flip the analyst's default instance to `-readonly=false`.

### API script
`skills/vendors/trend-vision-one/scripts/trend_vision_one_api.py` (stdlib). Env: `TREND_VISION_ONE_API_KEY`,
`TREND_VISION_ONE_REGION` (or `TREND_VISION_ONE_BASE_URL`), and `TREND_VISION_ONE_RESPONSE_API_KEY` for tier C only.

## Least privilege

API keys inherit the **user role** chosen when the key is created (Administration > User Roles / API Keys). Create
two custom roles:

| Role | Permissions (Automation Center authentication guide) | Tier |
|---|---|---|
| `ai-soc-read` | Workbench: view, filter, search; Observed Attack Techniques: view/search; Search: view/search; Endpoint Inventory: view; Suspicious Object Management: view/search; Response Management: view Task List; Intelligence Feeds and Sandbox Analysis: view/search; Audit Logs: view | R |
| `ai-soc-triage` (optional) | + Workbench: edit alert details (status, notes) | R* |
| `ai-soc-sandbox` (optional) | + Sandbox Analysis: submit objects | E (ask first for non-public files) |
| `ai-soc-response` | Response Management: isolate endpoints, collect files, terminate processes, delete / quarantine / restore messages; Suspicious Object Management: manage lists; domain account actions (TODO-verify permission name) | C/D |

Do not grant "run custom scripts" or "run remote shell" to agent keys unless a specific, reviewed playbook needs them.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.get_alert`, `edr.get_alert` | R | `workbench_alert_detail_get`; `workbench_alerts_list`; API `GET /v3.0/workbench/alerts/{id}` | Alert has impact scope, indicators, matched rules |
| `siem.update_alert` | R* | `workbench_alert_update`, `workbench_alert_notes_create` (write mode); API `PATCH /v3.0/workbench/alerts/{id}` | Requires write instance |
| `siem.search` | R | `search_*_activities_list`, `search_detections_list`; API `GET /v3.0/search/{source}` + `TMV1-Query` | Dialect: Trend Search syntax (`field:value and/or/not`) |
| `edr.search_telemetry` | R | `search_endpoint_activities_list` | |
| `edr.process_tree` | R | `search_endpoint_activities_list` on `processPid`/`parentPid`/`objectPid`; Workbench alert impact scope | Execution profile graph is console-only (manual) |
| `edr.host_info` | R | `eiqs_endpoints_list`, `endpoint_security_endpoint_get` | |
| `edr.file_prevalence` | R | `search_endpoint_activities_list` with `objectFileHashSha256:` + `mode=countOnly`; `search_detections_list` | No dedicated prevalence API known |
| `edr.collect_artifacts` | R | write: `response_endpoints_collect_file`; API `POST /v3.0/response/endpoints/collectFile` | Changes nothing on host but needs Response role |
| `edr.isolate_host` / `edr.release_host` | C | write: `response_endpoints_isolate` / `response_endpoints_restore` | |
| `edr.kill_process` | C | write: `response_endpoints_terminate_process` | By file SHA-1 or name |
| `edr.quarantine_file` | C | manual / TODO-verify (no direct quarantine tool; `response_endpoints_start_malware_scan` is related) | |
| `edr.add_ioc_block` | C | write: `response_suspicious_objects_create` or `threatintel_suspicious_objects_add` | Types: url, domain, ip, senderMailAddress, fileSha1, fileSha256 |
| `edr.remediate_host` | D | manual (`response_endpoints_run_script` exists; treat as D) | |
| `fw.block_indicator` | C | same Suspicious Object list (enforced by connected products) | |
| `idp.signin_logs` | R | `search_identity_activities_list` | Needs identity sensors / connectors |
| `idp.disable_user` / `idp.enable_user` | C | write: `response_domain_accounts_disable` / `_enable` | AD domain accounts |
| `idp.revoke_sessions` | C | write: `response_domain_accounts_sign_out` | |
| `idp.reset_credentials` | C | write: `response_domain_accounts_reset_password` | |
| `email.search` | R | `search_email_activities_list` | |
| `email.purge` | D | write: `response_emails_delete` (`response_emails_quarantine` = C, `response_emails_restore` = rollback) | |
| `cloud.audit_logs` | R | `search_cloud_activities_list` | CloudTrail / VPC flow from connected accounts |
| `k8s.audit_logs` | R | `search_container_activities_list` | |
| `ti.lookup`, `ti.reports` | E/R | `threatintel_feed_indicators_list`, `threatintel_intelligence_reports_list` | |
| `sandbox.submit` | E | write: `sandbox_files_analyze`, `sandbox_urls_analyze` | Ask first for non-public files |
| `case.search` / `case.get` | R | `case_management_cases_list` | |
| `vuln.findings`, `cspm.findings` | R | CREM tools (`crem_*`), cloud risk tools | Names in README of the server; TODO-verify per use |

## Tier C/D actions exposed by the MCP server (only when `-readonly=false`)

Gate or deny: `response_endpoints_isolate`, `response_endpoints_restore`, `response_endpoints_terminate_process`,
`response_endpoints_collect_file`, `response_endpoints_run_script`, `response_endpoints_run_osquery`,
`response_endpoints_run_yara_rules_create`, `response_endpoints_start_malware_scan`, `response_containers_isolate`,
`response_containers_terminate`, `response_domain_accounts_disable`, `response_domain_accounts_reset_password`,
`response_domain_accounts_sign_out`, `response_emails_delete` (D), `response_emails_quarantine`,
`response_suspicious_objects_create`, `response_suspicious_objects_delete`, `threatintel_suspicious_objects_add`,
`threatintel_exceptions_add` (allow-listing weakens detection), `threatintel_sweep_trigger`,
`security_playbooks_playbooks_run`, `response_custom_scripts_create`, `endpoint_security_endpoints_delete` (D),
all `iam_*` writes (D: keys, roles, accounts), all `cam_*` and `container_security_*` deletes (D),
`dmm_model_update` / `dmm_exceptions_*` (disables detections).

## Gotchas

- **Regions:** base URL is `https://api.xdr.trendmicro.com` (US), `https://api.xdr.trendmicro.co.jp` (JP), otherwise
  `https://api.<region>.xdr.trendmicro.com`. A key works only in its own region.
- **Rate limits:** per 60-second window, numbers not published and "subject to change"; `429 Too many API requests`.
  Request body max 1 MB (`413`), request timeout 60 s (`504`).
- **Headers:** filters go in `TMV1-Filter` (Workbench, inventories, lists); search statements in `TMV1-Query`.
  Paginate with `nextLink` (contains a skip token).
- **Search `top`:** 50, 100, 500, 1000 or 5000; `mode=countOnly` returns only the count (cheap prevalence checks).
- **Response actions are asynchronous:** each returns a task; poll `GET /v3.0/response/tasks/{id}` until it ends.
- **Credits:** some features (sandbox, data retention, sensors) consume Vision One credits.
- **Data retention** depends on the license and data source (`TODO-verify` for your tenant); search defaults to the last 24 h.
- The product was rebranded "TrendAI Vision One" in late 2026 tool descriptions; API hosts are unchanged.
