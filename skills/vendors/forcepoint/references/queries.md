# Forcepoint query cookbook

Forcepoint DLP has **no query language** over the REST API: Get Incidents takes a JSON body with a time window
(`from_date`/`to_date`, `dd/MM/yyyy HH:mm:ss`, Manager time zone) and flat equality filters (`status`, `severity`,
`action`, `policies`, `channel`, `source`, `destination`, `detected_by`, `analyzed_by`, `event_id`, `endpoint_type`,
`assigned_to`, `tag`). Aggregation is client-side (pipe the script's JSON to `jq`) or in the SIEM.
Filter values below come from the official examples (`BLOCKED`, `NEW`, `MEDIUM`, `LAPTOP`, `ENDPOINT_REMOVABLE_MEDIA`);
other enum values (channels, actions) are `TODO-verify` against your Manager.

Run: `python3 scripts/forcepoint_api.py incidents --since 7d [filters]` (or MCP `forcepoint_get_incidents`).

| # | Question | Script call / post-processing |
|---|---|---|
| 1 | High-severity DLP incidents in the last 24 h | `incidents --since 24h --severity HIGH` |
| 2 | Everything one user triggered (insider / exfil review) | `incidents --since 30d --source "<DOMAIN\\user or email>"` → group by `channel`, `destination` |
| 3 | Data copied to USB / removable media | `incidents --since 7d --channel ENDPOINT_REMOVABLE_MEDIA` |
| 4 | Blocked transfers (attempted exfiltration that was stopped) | `incidents --since 7d --action BLOCKED` → `jq` count by `source` |
| 5 | Incidents for one policy (e.g. PCI, PII) | `incidents --since 7d --policies "PCI"` |
| 6 | Untriaged queue | `incidents --since 14d --status NEW` → sort by `severity`, `maximum_matches` |
| 7 | Volume spike: top senders by matches | `incidents --since 24h` → `jq 'group_by(.source)…'` sum `maximum_matches`, `transaction_size` |
| 8 | Incidents tied to an EDR/SIEM event | `incident --event-ids 5121411628328991975` |
| 9 | Discovery (data at rest) findings | `incidents --since 30d --type DISCOVERY` |
| 10 | What does policy X enforce, and where? | `policy-rules --policyName X`, `severity-action --policyName X`, `source-destination --policyName X` |
| 11 | Exceptions that might hide exfiltration | `exceptions --type DLP` then `exception --type DLP --policyName X --ruleName Y` |
| 12 | Web DLP hits on SWG (Forcepoint ONE SSE) | `sse-logs --type swgwebdlp --since 24h` or `insights --pp SSE --collection DLP` |
| 13 | Uploads to unsanctioned cloud apps (CASB inline) | `sse-logs --type cloudaudit --since 24h` or `insights --collection CASBInline` → filter upload activity |
| 14 | SSE admin changes (policy tampering) | `sse-logs --type admin --since 7d` or `insights --collection Admin` |
| 15 | Cloud DLP incidents (Data Security Cloud) | `insights --pp DS --collection DLPIncidents --since 24h` |

`jq` helpers:
```bash
python3 scripts/forcepoint_api.py incidents --since 7d --action BLOCKED \
 | jq '.incidents | group_by(.source|tostring) | map({source: .[0].source, n: length, channels: (map(.channel)|unique)}) | sort_by(-.n) | .[:20]'
```

## SIEM equivalents (Forcepoint DLP syslog / CEF forwarded)
Field names depend on the add-on/connector (`TODO-verify` against your schema).

Splunk (CEF via a Forcepoint DLP add-on; sourcetype varies):
```spl
index=dlp sourcetype=*forcepoint* (act="Blocked" OR act="Permitted") earliest=-7d
| stats count dc(fname) as files values(cs1) as policies by suser, app | sort - count
```
Microsoft Sentinel (CEF via AMA → `CommonSecurityLog`):
```kql
CommonSecurityLog
| where DeviceVendor has "Forcepoint" and DeviceProduct has "DLP"
| where TimeGenerated > ago(7d)
| summarize incidents=count(), files=dcount(FileName) by SourceUserName, ApplicationProtocol, DeviceAction
| order by incidents desc
```
