# Elastic Security query cookbook (ES|QL, EQL, KQL)

Check index patterns and field names against your mappings first (`platform.core.get_index_mapping` or
*Stack Management → Data views*). Elastic Defend writes ECS fields to `logs-endpoint.events.*`; Windows
event logs come from `logs-system.security-*` / `logs-windows.*`; Sysmon from `logs-windows.sysmon_operational-*`.
Replace `<…>` placeholders. All times are UTC.

## ES|QL

### Q1. Open high/critical alerts in the last 24 h, grouped by rule and host
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 24 hours AND kibana.alert.workflow_status == "open"
  AND kibana.alert.severity IN ("high", "critical")
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY kibana.alert.rule.name, kibana.alert.severity
| SORT alerts DESC
| LIMIT 50
```

### Q2. Children of a process (descendants, one level)
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND event.action == "start"
  AND process.parent.entity_id == "<entity_id>"
| KEEP @timestamp, host.name, user.name, process.entity_id, process.name, process.command_line, process.hash.sha256
| SORT @timestamp ASC
| LIMIT 200
```
Repeat with each child `process.entity_id` to go deeper. For ancestors, query `process.entity_id == "<parent_entity_id>"`
or read `process.Ext.ancestry`.

### Q3. Office or browser spawning a script host or shell
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND event.action == "start"
  AND TO_LOWER(process.parent.name) IN ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msedge.exe", "chrome.exe")
  AND TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| STATS n = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY process.parent.name, process.name, process.command_line
| SORT n ASC
| LIMIT 100
```

### Q4. Encoded PowerShell
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe")
  AND TO_LOWER(process.command_line) RLIKE ".*\\s-(e|en|enc|enco|encod|encode|encoded|encodedcommand)\\s.*"
| KEEP @timestamp, host.name, user.name, process.parent.name, process.command_line
| LIMIT 200
```

### Q5. Hash prevalence over 30 days
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND process.hash.sha256 == "<sha256>"
| STATS hosts = COUNT_DISTINCT(host.id), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), execs = COUNT(*)
  BY process.hash.sha256, process.executable
```

### Q6. Fleet scope: same command-line fragment on other hosts
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND process.command_line LIKE "*<fragment>*"
| STATS execs = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY host.name, user.name
| SORT first ASC
```

### Q7. Rare outbound destinations from a host (possible C2)
```esql
FROM logs-endpoint.events.network-*
| WHERE @timestamp > NOW() - 24 hours AND host.name == "<host>" AND network.direction IN ("egress", "outgoing")
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS conns = COUNT(*), procs = VALUES(process.name) BY destination.ip, destination.port
| SORT conns DESC
| LIMIT 100
```

### Q8. Persistence: Run keys, services and scheduled tasks (Windows)
```esql
FROM logs-endpoint.events.registry-*
| WHERE @timestamp > NOW() - 7 days AND event.action == "modification"
  AND (registry.path LIKE "*\\CurrentVersion\\Run*" OR registry.path LIKE "*\\Services\\*\\ImagePath"
       OR registry.path LIKE "*\\Schedule\\TaskCache\\Tasks\\*")
| KEEP @timestamp, host.name, process.name, registry.path, registry.data.strings
| LIMIT 200
```

### Q9. Brute force followed by success (Windows logons)
```esql
FROM logs-system.security-*
| WHERE @timestamp > NOW() - 24 hours AND event.code IN ("4625", "4624")
| EVAL failed = CASE(event.code == "4625", 1, 0), ok = CASE(event.code == "4624", 1, 0)
| STATS failures = SUM(failed), successes = SUM(ok), hosts = COUNT_DISTINCT(host.name) BY source.ip, user.name
| WHERE failures > 20 AND successes > 0
| SORT failures DESC
```

### Q10. LSASS access (credential dumping)
```esql
FROM logs-endpoint.events.api-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 7 days AND TO_LOWER(Target.process.name) == "lsass.exe"
| STATS n = COUNT(*) BY host.name, process.name, process.executable
| SORT n DESC
```
Field names for API/handle events differ by Defend version and Sysmon (EID 10 uses `winlog.event_data.TargetImage`): TODO-verify against your mapping.

## EQL

### Q11. Download then execution within 5 minutes
```eql
sequence by host.id with maxspan=5m
  [file where event.action == "creation" and file.extension in ("exe", "dll", "ps1", "js", "hta")]
    by file.path
  [process where event.action == "start"] by process.executable
```

### Q12. Shell spawned by a web server, then network connection
```eql
sequence by host.id, process.entity_id with maxspan=2m
  [process where event.type == "start" and
     process.parent.name in ("w3wp.exe", "httpd", "nginx", "tomcat9", "java", "php-cgi.exe") and
     process.name in ("cmd.exe", "powershell.exe", "sh", "bash")]
  [network where event.type == "start"]
```

### Q13. Ransomware precursors: shadow copy deletion
```eql
process where event.type == "start" and
  (
    (process.name : "vssadmin.exe" and process.args : "delete" and process.args : "shadows") or
    (process.name : "wmic.exe" and process.args : "shadowcopy" and process.args : "delete") or
    (process.name : "bcdedit.exe" and process.args : "recoveryenabled") or
    (process.name : "wbadmin.exe" and process.args : "delete")
  )
```

## KQL (Kibana query bar / rule exceptions)

### Q14. Defend alerts for a host, excluding building blocks
```kql
host.name : "<host>" and event.kind : "signal" and not kibana.alert.building_block_type : *
```

## Notes
- ES|QL returns at most the `LIMIT` you set (default 1,000; hard cap 10,000 rows per query, TODO-verify for your version). Aggregate first.
- EQL `:` is case-insensitive equality; `==` is case-sensitive.
- From 9.4, Agent Builder ES|QL tools exclude the frozen tier by default.
