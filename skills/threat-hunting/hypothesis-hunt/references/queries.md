# Hypothesis hunt query pack

Generic building blocks for PEAK hunts: readiness checks, stack counting, long tail, and baseline diffing.
Table and field names are **examples** from common default schemas (Microsoft Defender XDR / Sentinel,
Splunk CIM + Sysmon TA, Elastic ECS). **Validate every table, index and field against your local schema
before running.** Replace `<…>` placeholders. Use `query-translator` for other dialects.

## 1. Data readiness

### 1a. Coverage: which in-scope hosts send process telemetry (last 24 h)

**KQL (Defender XDR)**
```kql
let inscope = DeviceInfo | where Timestamp > ago(7d) | summarize by DeviceName;  // or your asset list
let reporting = DeviceProcessEvents | where Timestamp > ago(24h) | summarize events=count(),
    with_cmdline = countif(isnotempty(ProcessCommandLine)) by DeviceName;
inscope | join kind=leftouter reporting on DeviceName
| summarize total=count(), reporting=countif(events > 0), cmdline_ok=countif(with_cmdline > 0)
| extend coverage_pct = round(100.0 * reporting / total, 1)
```

**SPL**
```spl
| inputlookup <asset_inventory>.csv | fields host
| join type=left host [ search index=<sysmon_index> EventCode=1 earliest=-24h
    | stats count AS events count(eval(isnotnull(CommandLine))) AS with_cmdline BY host ]
| stats count AS total count(eval(events>0)) AS reporting count(eval(with_cmdline>0)) AS cmdline_ok
| eval coverage_pct=round(100*reporting/total,1)
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 24 hours AND event.type == "start"
| STATS events = COUNT(*), with_cmdline = COUNT(process.command_line) BY host.name
| STATS reporting = COUNT(*), cmdline_ok = COUNT(*) WHERE with_cmdline > 0
```
(Compare `reporting` with the asset count from your CMDB; ES|QL has no lookup to an external list without an enrich policy or LOOKUP JOIN index.)

### 1b. Gaps in a log source over the window (silent outages)

**KQL**
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| summarize n=count() by Computer, bin(TimeGenerated, 1h)
| make-series n=sum(n) default=0 on TimeGenerated from ago(30d) to now() step 1h by Computer
| mv-expand TimeGenerated to typeof(datetime), n to typeof(long)
| where n == 0
| summarize empty_hours=count(), first_gap=min(TimeGenerated), last_gap=max(TimeGenerated) by Computer
| where empty_hours > 6
```

**SPL**
```spl
| tstats count WHERE index=<wineventlog_index> earliest=-30d BY host _time span=1h
| makecontinuous _time span=1h
| fillnull value=0 count
| stats count(eval(count=0)) AS empty_hours min(eval(if(count=0,_time,null()))) AS first_gap BY host
| where empty_hours > 6
```
(`makecontinuous` fills per-series poorly with BY; for many hosts prefer `timechart span=1h limit=0 count BY host` then `untable`.)

**ES|QL**
```esql
FROM logs-system.security-*
| WHERE @timestamp > NOW() - 30 days
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS n = COUNT(*) BY host.name, hour
| STATS hours_with_data = COUNT(*), first = MIN(hour), last = MAX(hour) BY host.name
| EVAL expected = DATE_DIFF("hours", first, last) + 1, missing = expected - hours_with_data
| WHERE missing > 6
```

### 1c. Retention check
Run `min(timestamp)` per source. If oldest event is newer than the hunt window start, shrink the window
and record it as a gap.

## 2. Stack counting (baseline hunts)

Pattern: normalize → group by key → count distinct hosts → sort ascending → keep the long tail.

### 2a. Process image paths by distinct host (normalize user profile)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| extend path = tolower(FolderPath)
| extend path = replace_regex(path, @"c:\\users\\[^\\]+\\", @"c:\users\%user%\")
| extend path = replace_regex(path, @"\d+(\.\d+){1,3}", "<ver>")
| summarize hosts=dcount(DeviceName), execs=count(), first_seen=min(Timestamp), last_seen=max(Timestamp),
    signers=make_set(InitiatingProcessVersionInfoCompanyName, 5), sample_cmd=any(ProcessCommandLine) by path, SHA256
| where hosts <= 3
| order by hosts asc, first_seen desc
```

**SPL**
```spl
index=<sysmon_index> EventCode=1 earliest=-30d
| eval path=lower(Image)
| rex mode=sed field=path "s/c:\\\\users\\\\[^\\\\]+\\\\/c:\\\\users\\\\%user%\\\\/"
| rex mode=sed field=path "s/\d+(\.\d+){1,3}/<ver>/g"
| stats dc(host) AS hosts count AS execs min(_time) AS first_seen max(_time) AS last_seen
        values(Company) AS signers first(CommandLine) AS sample_cmd BY path, sha256
| where hosts<=3 | sort hosts, -first_seen
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND event.type == "start"
| EVAL path = TO_LOWER(process.executable)
| EVAL path = REPLACE(path, """c:\\users\\[^\\]+\\""", "c:\\\\users\\\\%user%\\\\")
| STATS hosts = COUNT_DISTINCT(host.name), execs = COUNT(*), first_seen = MIN(@timestamp),
        last_seen = MAX(@timestamp), signer = VALUES(process.code_signature.subject_name)
        BY path, process.hash.sha256
| WHERE hosts <= 3
| SORT hosts ASC, first_seen DESC
| LIMIT 500
```

### 2b. Parent → child pairs (rare relationships)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| summarize hosts=dcount(DeviceName), n=count(), sample=any(ProcessCommandLine)
    by parent=tolower(InitiatingProcessFileName), child=tolower(FileName)
| where hosts <= 2 and n < 20
| order by hosts asc
```

**SPL**
```spl
index=<sysmon_index> EventCode=1 earliest=-30d
| eval parent=lower(mvindex(split(ParentImage,"\\"),-1)), child=lower(mvindex(split(Image,"\\"),-1))
| stats dc(host) AS hosts count AS n first(CommandLine) AS sample BY parent child
| where hosts<=2 AND n<20 | sort hosts
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND event.type == "start"
| STATS hosts = COUNT_DISTINCT(host.name), n = COUNT(*) BY parent = TO_LOWER(process.parent.name), child = TO_LOWER(process.name)
| WHERE hosts <= 2 AND n < 20
| SORT hosts ASC
```

### 2c. Frequency over time (first-seen in comparison window)

Baseline = days −37 to −7; comparison = last 7 days. Keys present only in comparison window are "new".

**KQL**
```kql
let key_of = (T:(FolderPath:string, SHA256:string)) { T | extend key = strcat(tolower(FolderPath), "|", SHA256) };
let baseline = DeviceProcessEvents | where Timestamp between (ago(37d) .. ago(7d))
    | invoke key_of() | summarize by key;
DeviceProcessEvents | where Timestamp > ago(7d)
| invoke key_of()
| summarize hosts=dcount(DeviceName), first=min(Timestamp) by key
| join kind=leftanti baseline on key
| order by hosts desc
```

**SPL**
```spl
index=<sysmon_index> EventCode=1 earliest=-37d
| eval key=lower(Image)."|".sha256, period=if(_time>=relative_time(now(),"-7d"),"cmp","base")
| stats values(period) AS periods dc(host) AS hosts min(_time) AS first BY key
| where mvcount(periods)=1 AND periods="cmp"
| sort - hosts
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 37 days AND event.type == "start"
| EVAL key = CONCAT(TO_LOWER(process.executable), "|", process.hash.sha256),
       in_cmp = CASE(@timestamp > NOW() - 7 days, 1, 0)
| STATS first = MIN(@timestamp), cmp_hits = SUM(in_cmp), total = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY key
| WHERE cmp_hits == total
| SORT hosts DESC
```

## 3. Recurring hunt: diff against stored baseline

Store the baseline as a lookup/watchlist (`hunt_<ID>_baseline` with `key, host_count, first_seen`).

**KQL (Sentinel watchlist)**
```kql
let baseline = _GetWatchlist('hunt_<ID>_baseline') | project key=tostring(SearchKey), base_hosts=toint(host_count);
<current stack query producing key, hosts>
| join kind=leftouter baseline on key
| extend status = case(isempty(base_hosts), "new", hosts > 3 * base_hosts, "spread", "known")
| where status != "known"
```

**SPL**
```spl
<current stack search producing key, hosts>
| lookup hunt_<ID>_baseline key OUTPUT host_count AS base_hosts
| eval status=case(isnull(base_hosts),"new", hosts>3*base_hosts,"spread", true(),"known")
| where status!="known"
```

**ES|QL (lookup index `hunt_<id>_baseline` in lookup mode, ES 8.18+/9.x)**
```esql
<current stack query producing key, hosts>
| LOOKUP JOIN hunt_<id>_baseline ON key
| EVAL status = CASE(base_hosts IS NULL, "new", hosts > 3 * base_hosts, "spread", "known")
| WHERE status != "known"
```

## 4. Volume drift between runs

Compare total rows and distinct hosts of the core source this run vs the stored previous run. A change
> 50 % without a known cause (agent rollout, policy change) is a finding: investigate logging health first.

## 5. Sigma (pivot format for detection candidates)

When a hunt query becomes a detection candidate, express its core logic in Sigma for `sigma-rule-author`:
```yaml
title: <behavior> (from HUNT-<ID>)
status: experimental
logsource: {product: windows, category: process_creation}
detection:
  selection: {ParentImage|endswith: '\w3wp.exe', Image|endswith: ['\cmd.exe', '\powershell.exe']}
  condition: selection
falsepositives: [<from hunt exclusions, with justification>]
level: high
tags: [attack.persistence, attack.t1505.003]
```
