# Query Pack: Telemetry Validation and FP Measurement

Field and table names are examples. **Validate them against your local schema** (Sentinel/Defender tables,
Splunk CIM vs raw sourcetypes, Elastic ECS data streams) before relying on results.

## 1. Does the log source exist? (run before trusting "0 hits")

KQL (Defender XDR / Sentinel)
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| summarize events=count(), hosts=dcount(DeviceName) by bin(Timestamp, 1d)
```

SPL (Sysmon process creation)
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 earliest=-30d
| timechart span=1d count dc(host) AS hosts
```

ES|QL
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND event.type == "start"
| STATS events = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY day = DATE_TRUNC(1 day, @timestamp)
```

## 2. FP measurement template (fill the selection from the converted rule)

KQL
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where <converted rule predicate>
| summarize hits=count(), hosts=dcount(DeviceName), users=dcount(AccountName),
            first=min(Timestamp), last=max(Timestamp)
          by InitiatingProcessFileName, FileName, ProcessCommandLine
| top 50 by hits desc
```

SPL
```spl
<converted rule search> earliest=-30d
| stats count AS hits dc(host) AS hosts dc(user) AS users min(_time) AS first max(_time) AS last
        BY ParentImage Image CommandLine
| sort - hits | head 50
```

ES|QL
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND <converted predicate>
| STATS hits = COUNT(*), hosts = COUNT_DISTINCT(host.name), users = COUNT_DISTINCT(user.name)
        BY process.parent.executable, process.executable, process.command_line
| SORT hits DESC
| LIMIT 50
```

## 3. Command-line variant discovery (find flag spellings and renamed binaries in your data)

KQL
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessVersionInfoOriginalFileName =~ "rundll32.exe"
| extend renamed = FileName !~ "rundll32.exe"
| summarize count(), dcount(DeviceName) by renamed, FileName, FolderPath
```

SPL
```spl
index=* sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 OriginalFileName="RUNDLL32.EXE" earliest=-30d
| eval renamed=if(lower(mvindex(split(Image,"\\"),-1))!="rundll32.exe","yes","no")
| stats count dc(host) BY renamed Image
```

ES|QL
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND TO_LOWER(process.pe.original_file_name) == "rundll32.exe"
| EVAL renamed = TO_LOWER(process.name) != "rundll32.exe"
| STATS c = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY renamed, process.executable
```
