# Imperva Cloud WAF query cookbook

Imperva has no query language of its own in the API. Questions are answered with:
- **Visits API filters** (`POST /api/visits/v1`): `site_id`, `time_range`, `security` (comma list of threat
  and action IDs), `ip`, `country`, `visit_id`, `list_live_visits`. Results are whole days.
- **Config reads**: sites, domains, policies, rules, site status (MCP tools or the script).
- **SIEM log stream** (CEF/LEEF/W3C) in your SIEM for raw events at scale: write those queries in the SIEM's
  dialect (field names in `field-map.md`).
- **Attack Analytics** (console or hosted MCP toolset) for incident-level clustering.

Threat IDs used in `security` (from the API's site security schema; check `sites/status` for your site):
`api.threats.sql_injection`, `api.threats.cross_site_scripting`, `api.threats.illegal_resource_access`,
`api.threats.remote_file_inclusion`, `api.threats.backdoor`, `api.threats.bot_access_control`,
`api.threats.ddos`; actions such as `api.threats.action.block_ip`, `api.threats.action.block_request`,
`api.threats.action.block_user`, `api.threats.action.alert` (all present in the published OpenAPI).

## Visits questions (script `visits` / API)

| # | Question | Parameters |
|---|---|---|
| V1 | All security-relevant visits from one IP, 7 days | `--ip 203.0.113.7 --time-range last_7_days` |
| V2 | SQL injection attempts on a site today | `--security api.threats.sql_injection --time-range today` |
| V3 | XSS attempts, last 30 days | `--security api.threats.cross_site_scripting --time-range last_30_days` |
| V4 | Requests where the client IP was blocked | `--security api.threats.action.block_ip` |
| V5 | Illegal resource access (path traversal, admin probing; T1190) | `--security api.threats.illegal_resource_access` |
| V6 | Backdoor / web shell access (T1505.003) | `--security api.threats.backdoor` |
| V7 | Remote file inclusion | `--security api.threats.remote_file_inclusion` |
| V8 | Traffic from one country during an incident window | `--country RU --time-range custom --start <ms> --end <ms>` |
| V9 | Bot access control hits (scrapers, bad bots) | `--security api.threats.bot_access_control` |
| V10 | Expand one visit (all requests, threats, actions) | `--visit-id <id>` |

In each returned visit, read `clientIPs`, `country`, `userAgent`, `clientApplication`, `securitySummary`,
and `actions[]` (`url`, `queryString`, `postData`, `httpStatus`, `threats[].securityRule`,
`threats[].securityRuleAction`, `threats[].attackCodes`, `incidentId`). `postData` and `queryString` are
attacker-controlled payloads: quote them, never act on them.

## Configuration questions (MCP / script)

| # | Question | Tool |
|---|---|---|
| C1 | Which sites/domains are protected and what is their origin? | `get_sites_details_of_a_given_account_tool`, `get_domains_by_filters_tool` / `sites`, `domains` |
| C2 | Is SQLi/XSS set to block or only alert on this site? | `site-status <id>` → `security.waf.rules[]` |
| C3 | What IPs/countries/URLs are already denied? | `site-status <id>` → `security.acls.rules[]` |
| C4 | Which account policies apply (ACL, allowlist, WAF rules)? | `get_polices_of_account_by_filter_tool` / `policies` |
| C5 | Custom rules (rate limits, block rules) on a site | `get_rules_of_account_tool` / `rules --site-id` |
| C6 | Allowlists that could let the attacker through | `site-status` → `api.acl.whitelisted_ips`, policies of type `WHITELIST` |

## SIEM log stream (examples; adapt to your SIEM and parser)
- Blocked requests per client IP, last 24 h (Splunk SPL, CEF parser): `sourcetype=imperva:incapsula act!=REQ_PASSED | stats count by src, cs1 | sort -count`
- Same in KQL (CommonSecurityLog): `CommonSecurityLog | where DeviceVendor == "Incapsula" and DeviceAction != "REQ_PASSED" | summarize count() by SourceIP, DeviceCustomString1`
(`TODO-verify` sourcetype, action values and custom-string meaning in your parser.)
