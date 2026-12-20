# Query Pack: Rule Review Data Checks

Table, index and field names are examples. **Validate against your local schema** before use.

## 1. Field population (does the rule's field actually have data?)

KQL
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| summarize total=count(),
            cmdline=countif(isnotempty(ProcessCommandLine)),
            orig_name=countif(isnotempty(ProcessVersionInfoOriginalFileName)),
            parent_cmd=countif(isnotempty(InitiatingProcessCommandLine))
| extend pct_cmdline=round(100.0*cmdline/total,1), pct_orig=round(100.0*orig_name/total,1), pct_parent_cmd=round(100.0*parent_cmd/total,1)
```

SPL
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-7d
| stats count AS total count(CommandLine) AS cmdline count(OriginalFileName) AS orig count(ParentCommandLine) AS parent_cmd
| eval pct_cmdline=round(100*cmdline/total,1), pct_orig=round(100*orig/total,1), pct_parent_cmd=round(100*parent_cmd/total,1)
```

ES|QL
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND event.type == "start"
| STATS total = COUNT(*), cmdline = COUNT(process.command_line), orig = COUNT(process.pe.original_file_name),
        parent_cmd = COUNT(process.parent.command_line)
| EVAL pct_cmdline = ROUND(100.0 * cmdline / total, 1), pct_orig = ROUND(100.0 * orig / total, 1)
```

## 2. Variant discovery (evasions or FP sources already in your data)

Example: PowerShell encoded-command flag spellings, including renamed copies.

KQL
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessVersionInfoOriginalFileName in~ ("PowerShell.EXE", "pwsh.dll") or FileName in~ ("powershell.exe", "pwsh.exe")
| extend flag = extract(@"(?i)\s([-/\x{2013}\x{2014}\x{2015}]e[a-z]*)\s", 1, ProcessCommandLine)
| where isnotempty(flag)
| summarize hits=count(), hosts=dcount(DeviceName), renamed=countif(FileName !in~ ("powershell.exe","pwsh.exe")) by tolower(flag)
| order by hits desc
```

SPL
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-30d
  (OriginalFileName="PowerShell.EXE" OR OriginalFileName="pwsh.dll" OR Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| rex field=CommandLine "(?i)\s(?<flag>[-/–—―]e[a-z]*)\s"
| where isnotnull(flag)
| eval renamed=if(match(lower(Image),"\\\\(powershell|pwsh)\.exe$"),0,1)
| stats count AS hits dc(host) AS hosts sum(renamed) AS renamed BY flag
| sort - hits
```

ES|QL
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days
  AND (TO_LOWER(process.pe.original_file_name) IN ("powershell.exe", "pwsh.dll") OR TO_LOWER(process.name) IN ("powershell.exe", "pwsh.exe"))
| GROK process.command_line "%{DATA}\\s(?<flag>[-/]e[a-zA-Z]*)\\s%{GREEDYDATA}"
| WHERE flag IS NOT NULL
| STATS hits = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY flag = TO_LOWER(flag)
| SORT hits DESC
```

## 3. Before/after comparison of a rule change

Run original and suggested predicates over the same window and compare:

KQL
```kql
let window = 30d;
let base = DeviceProcessEvents | where Timestamp > ago(window);
let original = base | where <original predicate> | extend v="original";
let suggested = base | where <suggested predicate> | extend v="suggested";
union original, suggested
| summarize hits=count(), hosts=dcount(DeviceName) by v
```

SPL
```spl
<base search> earliest=-30d
| eval original=if(<original eval predicate>,1,0), suggested=if(<suggested eval predicate>,1,0)
| stats sum(original) AS original_hits sum(suggested) AS suggested_hits
        dc(eval(if(original=1,host,null()))) AS original_hosts dc(eval(if(suggested=1,host,null()))) AS suggested_hosts
```

ES|QL
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days
| EVAL original = CASE(<original predicate>, 1, 0), suggested = CASE(<suggested predicate>, 1, 0)
| STATS original_hits = SUM(original), suggested_hits = SUM(suggested)
```

Also list the events matched by only one version (`original=1 AND suggested=0` and vice versa) and review them
by hand: these are the regression and the new coverage.

## 4. Rule firing history (never fires / fires constantly)

KQL
```kql
SecurityAlert
| where TimeGenerated > ago(90d) and AlertName == "<rule name>"
| summarize alerts=count(), entities=dcount(CompromisedEntity) by bin(TimeGenerated, 1d)
```

SPL
```spl
`notable` search_name="<rule name>" earliest=-90d | timechart span=1d count
```

ES|QL
```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 90 days AND kibana.alert.rule.name == "<rule name>"
| STATS alerts = COUNT(*) BY day = DATE_TRUNC(1 day, @timestamp)
```
