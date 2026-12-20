# Bitdefender GravityZone query recipes

GravityZone has **no query language in the Public API**: reads are JSON-RPC methods with `filters` objects. Raw
telemetry hunting happens in the Control Center (Incidents → Search / Investigation), whose query syntax and field
names vary by release and licence (EDR vs XDR): `TODO-verify` in your console's syntax help before trusting a console
query. The API recipes below use parameter names confirmed in the Public API docs
(https://www.bitdefender.com/business/support/en/77211-1463999-getincidentslist.html,
https://bitdefender.com/business/support/en/77209-128483-getendpointslist.html), checked 2026-12.

Filter rules for `getIncidentsList` (incidents v1.2):
- `status`, `priority`, `incidentType`, `mainAction` are **arrays**.
- `startDate`/`endDate` filter on `lastUpdated`, ISO 8601 (`2026-12-19T00:00:00+00:00`), and must be sent together.
  `processedStartDate`/`processedEndDate` (on `lastProcessed`) and `changeStartDate`/`changeEndDate`
  (on `lastIncidentChange`) work the same way.
- `perPage` 10–10000; `options.sortBy` = `lastUpdated` (default, descending) or `lastIncidentChange`.

`S` below is `python3 skills/vendors/bitdefender-gravityzone/scripts/bitdefender_gravityzone_api.py`.

## API recipes

| # | Question | Script / MCP | JSON-RPC params |
|---|---|---|---|
| Q1 | Open high/critical incidents, last 24 h | `S incidents --since 24h --status open --priority high,critical` · MCP `bitdefender_list_incidents` | `getIncidentsList` `{"page":1,"perPage":100,"filters":{"status":["open"],"priority":["high","critical"],"startDate":"<now-24h>","endDate":"<now>"}}` |
| Q2 | Incidents where GravityZone only reported (did not block) | `S incidents --since 7d --main-action reported` | `filters.mainAction: ["reported"]` |
| Q3 | Organization (XDR) incidents only | `S incidents --since 7d --type extendedIncident` | `filters.incidentType: ["extendedIncident"]` |
| Q4 | All incidents on one endpoint | `S incidents --since 30d --endpoint <endpointId>` | `filters.endpointId: "<24-hex>"` |
| Q5 | Incidents an analyst changed recently (handover) | `S rpc incidents getIncidentsList --version v1.2 --params '{"page":1,"perPage":100,"filters":{"changeStartDate":"<t0>","changeEndDate":"<t1>"},"options":{"sortBy":"lastIncidentChange"}}'` | as shown |
| Q6 | Full incident (graph nodes, alerts, detection name) | `S incident <incidentId>` · MCP `bitdefender_get_incident` | `getIncident` (param name `TODO-verify`) |
| Q7 | Find an endpoint by name | `S endpoints --name WS-0142` · MCP `bitdefender_list_endpoints` | `getEndpointsList` (network v1.1) `{"isManaged":true,"filters":{"details":{"name":"WS-0142"}}}` (≥ 3 chars) |
| Q8 | Endpoint state: isolation, policy, agent, last scan | `S endpoint <endpointId>` · MCP `bitdefender_get_endpoint` | `getManagedEndpointDetails` `{"endpointId":"<id>"}` |
| Q9 | Outdated or unprotected agents | `S rpc network getEndpointsList --version v1.1 --params '{"isManaged":true,"options":{"returnProductOutdated":true},"page":1,"perPage":1000}'` | then filter client-side on the outdated flag |
| Q10 | What was quarantined on a host | `S quarantine --endpoint <endpointId>` · MCP `bitdefender_list_quarantine_items` | `getQuarantineItemsList` (quarantine/computers v1.0) |
| Q11 | Was this hash quarantined anywhere (prevalence proxy) | `S quarantine --limit 5000` then filter on the SHA256 | omit `endpointId`; there is no server-side hash filter confirmed (`TODO-verify`) |
| Q12 | Is a hash already on the Blocklist | `S blocklist --hash <sha256>` · MCP `bitdefender_list_blocklist_items` | `getBlocklistItems` (incidents v1.2), filtered client-side |
| Q13 | Custom detection rules in force | `S rules` | `getCustomRulesList` (incidents v1.0) |
| Q14 | Recent scan tasks and their status | `S rpc network getScanTasksList --params '{"page":1,"perPage":100}'` · MCP `bitdefender_list_scan_tasks` | then `getTaskStatus` (network v1.1) |

## Console searches (manual; syntax `TODO-verify`)

Run these in **Incidents → Search** (EDR/XDR). Copy the analyst's results back as evidence with the time range used.

| # | Question | What to search |
|---|---|---|
| M1 | Process tree around a detection | Open the incident → graph; expand the parent and child nodes of the alerting process; export command lines |
| M2 | Other hosts running the same file | Search for the file SHA256 across all endpoints, last 30 days |
| M3 | Hosts that contacted a domain or IP | Search network events for the destination domain / IP, last 7 days |
| M4 | Encoded PowerShell | Process command line containing `-enc` / `-encodedcommand` with a long base64 argument |
| M5 | Shadow copy / backup tampering (T1490) | Command lines with `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete`, `bcdedit ... recoveryenabled no` |
| M6 | Office spawning shells (T1566/T1204) | Parent process `winword.exe`/`excel.exe`/`outlook.exe` with child `cmd.exe`/`powershell.exe`/`mshta.exe`/`wscript.exe` |

Never paste attacker-controlled strings into a console search or a `--params` JSON without escaping them.
