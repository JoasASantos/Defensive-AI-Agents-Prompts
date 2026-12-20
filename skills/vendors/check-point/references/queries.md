# Check Point query cookbook

Two query surfaces:
- **Log filters** (SmartConsole Logs & Monitor / SmartView syntax) for `show-logs` and the `run_logs_query` MCP
  tool. Field keywords confirmed in the official logs MCP filter builder: `severity`, `app_risk`, `protection`,
  `protection_type`, `confidence_level`, `action`, `blade`, `product`, `destination`/`dst`, `origin`/`orig`,
  `service`, `source`/`src`, `user`, `rule`. Boolean `AND`, `OR`, `NOT`, parentheses, quotes for phrases,
  wildcards `*` and `?`. Free text (an IP alone) searches all fields. Set the time range with `time-frame`
  (`last-hour`, `last-24-hours`, `last-7-days`, `custom` + `custom-start`/`custom-end`), not inside the filter.
- **Management API filters** (`filter` in `show-access-rulebase`, `show-objects`): free text that matches names,
  IPs and comments; `show-access-rulebase` also understands packet-mode search (`TODO-verify` exact syntax in
  your version; `simulate_packet` in the MCP server is the reliable way to ask "which rule matches").

Blade and action values vary by version and enabled blades (`Firewall`, `IPS`, `Anti-Bot`, `Anti-Virus`,
`Threat Emulation`, `URL Filtering`, `Application Control`, `HTTPS Inspection`; actions `Accept`, `Drop`,
`Reject`, `Prevent`, `Detect`, `Block`). **Check values against your logs first.**

## Log queries (`run_logs_query` / `show-logs`)

| # | Question | Filter | time-frame |
|---|---|---|---|
| L1 | Everything from one internal host | `src:10.1.2.3` | last-24-hours |
| L2 | Drops to one external IP (who tried to reach it) | `dst:203.0.113.7 AND action:Drop` | last-7-days |
| L3 | Any connection to or from an IOC IP | `203.0.113.7` (free text) | last-30-days |
| L4 | Threat Prevention events, high severity | `(blade:IPS OR blade:"Anti-Bot" OR blade:"Anti-Virus" OR blade:"Threat Emulation") AND (severity:High OR severity:Critical)` | last-24-hours |
| L5 | Anti-Bot detections (C2 / infected hosts, T1071) | `blade:"Anti-Bot"` | last-7-days |
| L6 | Allowed traffic to a suspicious domain (URL Filtering) | `blade:"URL Filtering" AND evil-domain.example` | last-7-days |
| L7 | One user's activity (Identity Awareness) | `user:"jdoe"` | last-24-hours |
| L8 | Inbound RDP/SMB/SSH from the internet that was accepted (T1021, T1133) | `(service:3389 OR service:445 OR service:22) AND action:Accept AND NOT src:10.*` | last-7-days |
| L9 | Hits on a specific rule | `rule:"<rule number or name>"` | last-24-hours |
| L10 | High-risk applications seen | `blade:"Application Control" AND (app_risk:High OR app_risk:Critical)` | last-7-days |
| L11 | IPS protections that fired for a CVE | `blade:IPS AND protection:"*CVE-2024-3400*"` | last-30-days |
| L12 | Admin changes (audit logs) | type `audit`, filter `user:"admin1"` (or use `check_user_changes`) | last-7-days |

Use the MCP `top` option (`count`, `field` = `sources`/`destinations`/`services`/`actions`/`blades`/`users`) to
aggregate before pulling raw logs. For more than 100 logs, follow `query-id` (`get_next_query_page`).

## Policy and object questions (Management API / MCP)

| # | Question | Tool / command |
|---|---|---|
| P1 | Which rules mention this IP? | `show_access_rulebase` (`filter: "10.1.2.3"`) |
| P2 | Which rule would match this flow? | `simulate_packet` (src, dst, service) |
| P3 | Rules never hit (cleanup, exposure review) | `find_zero_hits_rules` |
| P4 | Where is this object used? | `where_used` |
| P5 | Is the block group already enforced, and where? | `where_used {"name": "AI_Blocklist"}`, then `show_gateways_and_servers` |
| P6 | Is an IPS protection active for a CVE? | `check_cve_protection` / `show-threat-protections {"filter": "CVE-..."}` |
| P7 | Unused objects (hygiene) | `show_unused_objects` |

## Harmony Email (`@chkp/harmony-email-mcp`)
`query_events` / `query_entities` filter parameters are defined by the server (see its tool schema with
`tools/list`); common pivots: sender, subject, recipient, attachment hash, time window. Read the message with
`read_email_headers` before any action.

Never paste attacker-controlled strings into a filter unquoted; escape quotes.
