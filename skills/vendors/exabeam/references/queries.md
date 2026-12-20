# Exabeam search cookbook (New-Scale / Fusion)

Syntax confirmed in Exabeam docs: `field:"value"`, `AND`/`OR`/`NOT`, parentheses (examples: `product:"Audit Log"`,
`NOT stage:"CLOSED"`). Field names follow the Exabeam Common Information Model (CIM); **`activity_type` values and
some field names vary by parser and release: check a sample event in Search before trusting an empty result.**
Aggregation is done with the API body (`groupBy`, `orderBy`, `distinct`), not inside the filter.

API body template (`POST /search/v2/events`):
```json
{"filter": "<query>", "fields": ["*"], "startTime": "2026-12-01T00:00:00Z", "endTime": "2026-12-02T00:00:00Z", "limit": 1000}
```
Script: `python3 scripts/exabeam_api.py search '<query>' --since 24h [--fields a,b] [--group-by a,b] [--order-by "count DESC"]`

| # | Question | Filter | Suggested `groupBy` / fields |
|---|---|---|---|
| 1 | Failed logons for a user (password spray / brute force) | `activity_type:"authenticate" AND outcome:"fail" AND user:"jdoe"` | groupBy `src_ip`, `host` |
| 2 | Password spray: one source, many users | `activity_type:"authenticate" AND outcome:"fail"` | groupBy `src_ip`, `user`; look for one `src_ip` with many distinct `user` |
| 3 | Successful logon after failures | `activity_type:"authenticate" AND user:"jdoe"` | fields `time,outcome,src_ip,host,country`; sort ascending, look for fail→success |
| 4 | Encoded PowerShell | `activity_type:"process-create" AND process_name:"powershell.exe" AND (process_command_line:"-enc" OR process_command_line:"-EncodedCommand")` | fields `host,user,process_command_line,parent_process_name` (substring matching behaviour: verify) |
| 5 | Office spawning a shell | `activity_type:"process-create" AND (parent_process_name:"winword.exe" OR parent_process_name:"excel.exe" OR parent_process_name:"outlook.exe") AND (process_name:"cmd.exe" OR process_name:"powershell.exe" OR process_name:"wscript.exe" OR process_name:"mshta.exe")` | groupBy `host`, `process_name` |
| 6 | Hash prevalence | `hash_sha256:"<sha256>"` | groupBy `host`; distinct hosts = prevalence |
| 7 | Everything a host talked to | `src_ip:"10.0.0.5" AND (activity_type:"network-session" OR activity_type:"http-session")` | groupBy `dest_ip`, `dest_port` |
| 8 | Who touched a suspicious IP | `dest_ip:"203.0.113.10" OR src_ip:"203.0.113.10"` | groupBy `user`, `host` |
| 9 | DNS lookups of a domain | `activity_type:"dns-query" AND domain:"evil.example"` (`query` field name: verify) | groupBy `src_ip`, `host` |
| 10 | Privileged group changes | `activity_type:"group-member-add"` (value: verify) | fields `user,dest_user,group_name,host` |
| 11 | Audit trail of Exabeam itself (who searched/exported) | `product:"Audit Log"` | groupBy `user`, `activity` |
| 12 | Cloud console logins without MFA | `activity_type:"authenticate" AND (product:"AWS CloudTrail" OR product:"Azure AD") AND outcome:"success"` | fields include MFA field from the parser (name: verify) |

Threat Center case filters (`POST /threat-center/v1/search/cases`, field names from Exabeam examples):
- Open cases, highest risk first: `NOT stage:"CLOSED"` with `orderBy: ["riskScore DESC"]`.
- Field list example: `["caseId","caseNumber","alertId","alertName","riskScore","stage","priority"]` (use `["*"]` to see all).

Tips
- Always pass both `startTime` and `endTime`; the API rejects bodies without them.
- `limit` default is 3,000 rows and there is no cursor: for large windows loop over time slices (the script's
  `--slice` option) and report truncation.
- Validate a new query in the Search UI on a 1-hour window first; then widen.
