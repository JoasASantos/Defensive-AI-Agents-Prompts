# Darktrace ActiveAI Security Platform: integration pack

Status: `mcp-official` (Darktrace MCP Server, Platform Portal) + `manual` (API guide is login-gated)

## Products covered
- Darktrace / NETWORK (Threat Visualizer): model alerts (model breaches), devices, subnets, Advanced Search,
  Cyber AI Analyst investigations and incident groups, Autonomous Response (formerly Antigena / RESPOND) summary.
- Darktrace / EMAIL, / CLOUD (cloud assets and misconfiguration alerts), Forensic Acquisition & Investigation,
  / SECURE AI and Shadow AI: exposed by the same MCP server when licensed.

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Darktrace MCP Server | official (generally available to Darktrace Platform Portal users) | Announcement: https://www.darktrace.com/blog/introducing-darktrace-mcp-connect-your-ai-assistants-to-the-darktrace-behavioral-defense-platform ; setup guide (login): https://customerportal.darktrace.com/guides/platform-portal-mcp-server | `TODO-verify` (not stated publicly) | Credentials created in the Platform Portal (`TODO-verify` type) | 2026-12 |
| Google SecOps SOAR Darktrace integration (via `mcp-security`) | community (Google, runs through a SOAR instance) | https://google.github.io/mcp-security/soar_integrations/darktrace.html | through the SOAR MCP server | Darktrace public + private API tokens stored in SOAR | 2026-12 |

The official server offers a **read-only connection mode that hides tools that mutate data** (per the Darktrace
announcement). Use it by default. Tool availability depends on licensed products and the access level granted.

Tool names below are copied from the appendix of the Darktrace announcement (the list may change; confirm with
`/mcp` in Claude Code or `tools/list`):

| Product | Read tools | State-changing tools |
|---|---|---|
| General | `get_help`, `get_products` | `submit_feedback` |
| Threat Visualizer (NETWORK) | `count_devices`, `search_devices`, `query_devices`, `get_device_activity`, `get_detailed_events`, `get_subnets`, `get_model_alerts`, `get_model_alert_credentials`, `get_models`, `get_incident_groups`, `get_incident_events`, `get_ai_analyst_investigations`, `advanced_search`, `get_advanced_search_syntax`, `get_response_actions_summary`, `get_endpoint_information`, `get_cves`, `get_system_health`, `get_dam_alerts`, `get_module_statuses`, `get_tags`, `get_trusted_domains`, `get_watched_domains`, `get_workflow_integration_tickets` | `edit_device`, `update_subnet`, `update_model_alert`, `update_incident_group`, `create_ai_analyst_investigation`, `manage_tags`, `manage_trusted_domains`, `manage_watched_domains` |
| CLOUD | `get_cloud_accounts`, `get_cloud_architectures`, `get_cloud_assets`, `get_cloud_asset_filters`, `get_cloud_misconfiguration_alerts`, `get_cloud_misconfigured_assets`, `get_cloud_rule_information` | |
| Forensics | `get_forensic_investigations`, `get_forensic_evidences`, `get_forensic_evidence_file`, `browse_forensic_evidence_files`, `get_forensic_alarms`, `get_forensic_artifacts`, `get_forensic_detections`, `get_forensic_indicators`, `get_forensic_vulnerabilities`, `get_forensic_pipelines`, `get_forensic_timeline`, `get_forensic_search_syntax` | |
| EMAIL | `get_email`, `search_emails`, `get_email_search_filters`, `analyse_email_link`, `get_email_overview`, `get_email_lists`, `get_email_addin_records`, `get_email_audit_logs`, `get_email_audit_log_event_types` | `action_email`, `manage_email_lists` |
| SECURE AI | `get_secure_ai_overview`, `get_secure_ai_sessions`, `get_secure_ai_prompts`, `get_secure_ai_users`, `get_secure_ai_events`, `get_secure_ai_detections`, `get_secure_ai_response_actions`, `get_shadow_ai_dashboard`, `get_shadow_ai_detections` | `manage_secure_ai_response_action` |

The read/write split above is our classification from the tool descriptions; the read-only connection mode is the
authoritative filter.

## Setup

Follow the Platform Portal MCP Server guide (login required) to create credentials and get the connection details.
Because transport and auth are not public, the configs below are shapes to fill in, not confirmed values.

### Claude Code
```bash
# If the guide gives a remote HTTP endpoint (TODO-verify):
claude mcp add --transport http darktrace "${DARKTRACE_MCP_URL}" --header "Authorization: Bearer ${DARKTRACE_MCP_TOKEN}"
```

### OpenCode (`opencode.json`)
```json
{ "mcp": { "darktrace": { "type": "remote", "url": "{env:DARKTRACE_MCP_URL}",
  "headers": { "Authorization": "Bearer {env:DARKTRACE_MCP_TOKEN}" } } } }
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.darktrace]
url = "https://TODO-verify-from-platform-portal-guide"
bearer_token_env_var = "DARKTRACE_MCP_TOKEN"
```
`mcp.json` ships empty for this reason: fill it from the guide.

## Least privilege

| Profile | Darktrace setting | Used for |
|---|---|---|
| **Read (tiers R/E)** | MCP connection in **read-only mode**; Platform Portal user/credential limited to the needed products and visibility | Triage, hunting, dashboards |
| **Triage (R\*)** | Write mode limited to model alert / incident acknowledgement and comments (`update_model_alert`, `update_incident_group`) | Status and comments |
| **Response (tier C/D)** | Separate credential, only for `action_email`, `manage_secure_ai_response_action`, Autonomous Response changes (UI) | After approval |

For the classic Threat Visualizer API: create a dedicated API token pair (public + private) per integration in
System Config → Settings → API Token (`TODO-verify` menu path for your version), and restrict it to read
permissions where the version supports it.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `siem.get_alert` | R | `get_model_alerts`, `get_incident_groups`, `get_incident_events`, `get_ai_analyst_investigations` | Model alert = model breach |
| `siem.search` | R | `advanced_search` (+ `get_advanced_search_syntax`) | Advanced Search (Lucene-like) |
| `siem.update_alert` | R* | `update_model_alert`, `update_incident_group` | Acknowledge, comment |
| `siem.list_rules` | R | `get_models` | Darktrace models |
| `ndr.flows` | R | `get_detailed_events`, `get_device_activity`, `advanced_search` (`@type:conn`) | |
| `dns.logs` | R | `advanced_search` (`@type:dns`) | |
| `proxy.logs` | R | `advanced_search` (`@type:http`) | |
| `edr.host_info` / `asset.lookup` | R | `search_devices`, `query_devices`, `get_endpoint_information`, `get_subnets`, `get_tags` | |
| `vuln.findings` | R | `get_cves`, `get_forensic_vulnerabilities` | |
| `email.search` / `email.get_message` | R | `search_emails`, `get_email` | Darktrace / EMAIL |
| `email.purge` / `email.block_sender` | D / C | `action_email`, `manage_email_lists` | Gate |
| `cspm.findings` / `cloud.inventory` | R | `get_cloud_misconfiguration_alerts`, `get_cloud_assets` | Darktrace / CLOUD |
| `edr.collect_artifacts` | R | Forensic tools (`get_forensic_*`) | Darktrace Forensic Acquisition |
| `edr.isolate_host`, `fw.block_indicator` | C | manual: Autonomous Response (UI or Darktrace API); `get_response_actions_summary` reads state | Not exposed as an MCP tool |
| `case.comment` | R* | `update_model_alert` (comment) | `TODO-verify` comment parameter |

## Tier C/D and state-changing tools to gate
`action_email` (D: hold/move/delete email), `manage_email_lists` (C: allow/block lists), `manage_secure_ai_response_action` (C),
`manage_trusted_domains` (C: changes detection trust), `manage_watched_domains` (C: can drive blocking),
`edit_device`, `update_subnet`, `manage_tags` (R*/C: alter model behaviour and priorities),
`update_model_alert`, `update_incident_group` (R*), `create_ai_analyst_investigation` (R*), `submit_feedback` (sends data to Darktrace).

## Gotchas
- The API guide, MCP guide and endpoint list are behind the customer portal login; we could not confirm endpoints.
- Classic API auth (from third-party integration docs): HMAC-SHA1 signature with headers `DTAPI-Token`, `DTAPI-Date`,
  `DTAPI-Signature`; clock skew breaks signatures (use NTP). `TODO-verify` against your version's API guide.
- Adding a domain to trusted domains suppresses detections for it: treat as a detection change, not housekeeping.
- Advanced Search on large windows is slow; keep windows short and count first.

Sources (checked 2026-12): Darktrace MCP announcement (above); https://www.darktrace.com/blog/7-mcp-risks-cisos-should-consider-and-how-to-prepare ;
https://google.github.io/mcp-security/soar_integrations/darktrace.html
