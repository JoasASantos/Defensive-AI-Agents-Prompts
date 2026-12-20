# Log source health and validation query pack

Same logic in KQL (Microsoft Sentinel / Log Analytics), SPL (Splunk) and ES|QL (Elastic). Table, index and field
names are **examples** from default schemas. **Validate every name against your local schema before running.**
Replace `<…>` placeholders. Run these during onboarding (pilot) and as a recurring routine (daily/weekly).

## 1. Arrival: is the source sending anything, from how many emitters?

**KQL**
```kql
<Table>                                  // e.g. CommonSecurityLog, SecurityEvent, SigninLogs, Syslog
| where TimeGenerated > ago(24h)
| summarize events = count(), emitters = dcount(Computer), first = min(TimeGenerated), last = max(TimeGenerated)
    by Type
```

**SPL**
```spl
| tstats count AS events dc(host) AS emitters min(_time) AS first max(_time) AS last
    WHERE index=<index> sourcetype=<sourcetype> earliest=-24h BY index, sourcetype
| convert ctime(first) ctime(last)
```

**ES|QL**
```esql
FROM <index-pattern>
| WHERE @timestamp > NOW() - 24 hours
| STATS events = COUNT(*), emitters = COUNT_DISTINCT(host.name), first = MIN(@timestamp), last = MAX(@timestamp)
    BY data_stream.dataset
```

## 2. Silent sources: emitters that stopped (per host/device)

Threshold: high-volume sources 15–60 min; low-volume 24 h. Baseline window: 7 days.

**KQL** (generic; for Windows/Linux agents also use the `Heartbeat` table)
```kql
let lookback = 7d; let silence = 1h;
<Table>
| where TimeGenerated > ago(lookback)
| summarize last_seen = max(TimeGenerated), events_7d = count() by Computer
| where last_seen < ago(silence)
| extend silent_for_min = datetime_diff('minute', now(), last_seen)
| order by silent_for_min desc
```

**SPL**
```spl
| tstats latest(_time) AS last_seen count AS events_7d WHERE index=<index> sourcetype=<sourcetype> earliest=-7d BY host
| eval silent_for_min = round((now() - last_seen)/60, 0)
| where silent_for_min > 60
| sort - silent_for_min
| convert ctime(last_seen)
```

**ES|QL**
```esql
FROM <index-pattern>
| WHERE @timestamp > NOW() - 7 days
| STATS last_seen = MAX(@timestamp), events_7d = COUNT(*) BY host.name
| EVAL silent_for_min = DATE_DIFF("minute", last_seen, NOW())
| WHERE silent_for_min > 60
| SORT silent_for_min DESC
```

## 3. Field population (field validation)

List every minimum field from `minimum-events.md`. Target ≥ 99% for time/identity/host, ≥ 95% for others.

**KQL**
```kql
<Table>
| where TimeGenerated > ago(24h)
| summarize total = count(),
    user_pct    = round(100.0 * countif(isnotempty(<UserField>)) / count(), 2),
    src_ip_pct  = round(100.0 * countif(isnotempty(<SrcIpField>)) / count(), 2),
    action_pct  = round(100.0 * countif(isnotempty(<ActionField>)) / count(), 2),
    cmdline_pct = round(100.0 * countif(isnotempty(<CommandLineField>)) / count(), 2)
    by <EventTypeField>
```

**SPL**
```spl
index=<index> sourcetype=<sourcetype> earliest=-24h
| eval has_user=if(isnotnull(user) AND user!="", 1, 0), has_src=if(isnotnull(src_ip), 1, 0),
       has_action=if(isnotnull(action), 1, 0)
| stats count AS total sum(has_user) AS u sum(has_src) AS s sum(has_action) AS a BY signature_id
| eval user_pct=round(100*u/total,2), src_ip_pct=round(100*s/total,2), action_pct=round(100*a/total,2)
```
(Splunk `fieldsummary` is a quick alternative: `index=<index> sourcetype=<st> earliest=-1h | fieldsummary | table field count distinct_count`.)

**ES|QL**
```esql
FROM <index-pattern>
| WHERE @timestamp > NOW() - 24 hours
| EVAL has_user = CASE(user.name IS NOT NULL, 1, 0),
       has_src  = CASE(source.ip IS NOT NULL, 1, 0),
       has_act  = CASE(event.action IS NOT NULL, 1, 0)
| STATS total = COUNT(*), u = SUM(has_user), s = SUM(has_src), a = SUM(has_act) BY event.code
| EVAL user_pct = ROUND(100.0 * u / total, 2), src_ip_pct = ROUND(100.0 * s / total, 2), action_pct = ROUND(100.0 * a / total, 2)
```

Also check value sanity: distinct values of outcome/action (should be a small enum), max length of command
line (a hard cap at 1024/2048/4096 suggests truncation), IP fields that fail IP parsing.

**KQL (truncation check)**
```kql
<Table> | where TimeGenerated > ago(24h)
| summarize max_len = max(strlen(<CommandLineField>)), p99_len = percentile(strlen(<CommandLineField>), 99)
```

## 4. Time skew and ingest latency

**KQL**
```kql
<Table>
| where TimeGenerated > ago(24h)
| extend lag_s = datetime_diff('second', ingestion_time(), TimeGenerated)
| summarize p50 = percentile(lag_s, 50), p95 = percentile(lag_s, 95), min_lag = min(lag_s), max_lag = max(lag_s) by Computer
| where p95 > 600 or min_lag < -60        // >10 min late, or events from the "future" (clock/TZ bug)
```

**SPL**
```spl
index=<index> sourcetype=<sourcetype> earliest=-24h
| eval lag_s = _indextime - _time
| stats perc50(lag_s) AS p50 perc95(lag_s) AS p95 min(lag_s) AS min_lag max(lag_s) AS max_lag BY host
| where p95 > 600 OR min_lag < -60
```

**ES|QL** (requires `event.ingested` set by the ingest pipeline)
```esql
FROM <index-pattern>
| WHERE @timestamp > NOW() - 24 hours AND event.ingested IS NOT NULL
| EVAL lag_s = DATE_DIFF("second", @timestamp, event.ingested)
| STATS p50 = PERCENTILE(lag_s, 50), p95 = PERCENTILE(lag_s, 95), min_lag = MIN(lag_s), max_lag = MAX(lag_s) BY host.name
| WHERE p95 > 600 OR min_lag < -60
```

A constant offset of a whole number of hours almost always means a time-zone mapping error.

## 5. Volume drift (hourly vs 4-week same-hour baseline)

**KQL**
```kql
let current = <Table> | where TimeGenerated > ago(1h) | summarize now_count = count();
let baseline = <Table>
| where TimeGenerated between (ago(28d) .. ago(1h))
| where hourofday(TimeGenerated) == hourofday(now())
| summarize hourly = count() by bin(TimeGenerated, 1h)
| summarize base_avg = avg(hourly);
current | extend dummy = 1 | join kind=inner (baseline | extend dummy = 1) on dummy
| extend ratio = round(todouble(now_count) / base_avg, 2)
| where ratio < 0.5 or ratio > 3.0
```

**SPL**
```spl
| tstats count WHERE index=<index> sourcetype=<sourcetype> earliest=-28d@h latest=@h BY _time span=1h
| eval hour=strftime(_time,"%H"), is_last=if(_time >= relative_time(now(),"-1h@h"),1,0)
| eventstats avg(eval(if(is_last=0,count,null()))) AS base_avg BY hour
| where is_last=1
| eval ratio=round(count/base_avg,2)
| where ratio < 0.5 OR ratio > 3
```

**ES|QL**
```esql
FROM <index-pattern>
| WHERE @timestamp > NOW() - 28 days
| EVAL hour_bucket = DATE_TRUNC(1 hour, @timestamp), hod = DATE_EXTRACT("hour_of_day", @timestamp)
| STATS hourly = COUNT(*) BY hour_bucket, hod
| WHERE hod == DATE_EXTRACT("hour_of_day", NOW())
| STATS base_avg = AVG(hourly), latest = MAX(hour_bucket)
```
(ES|QL lacks easy self-joins; compute the last full hour count in a second query, or implement as a
threshold/ML rule in Elastic Security.)

## 6. Coverage vs inventory

Export the expected list from `asset.lookup` (CMDB) and compare.

**KQL** (inventory uploaded as a watchlist named `ExpectedHosts` with column `Hostname`)
```kql
let reporting = <Table> | where TimeGenerated > ago(24h) | distinct Computer | extend h = tolower(Computer);
_GetWatchlist('ExpectedHosts') | extend h = tolower(Hostname)
| join kind=leftanti reporting on h
| project missing_host = Hostname
```

**SPL** (inventory as lookup `expected_hosts.csv` with field `host`)
```spl
| inputlookup expected_hosts.csv | eval host=lower(host)
| join type=left host [| tstats count WHERE index=<index> earliest=-24h BY host | eval host=lower(host)]
| where isnull(count) | table host
```

**ES|QL** (inventory indexed as a lookup index `expected_hosts` with `host.name`)
```esql
FROM expected_hosts
| LOOKUP JOIN <reporting-hosts-lookup-index> ON host.name
| WHERE last_seen IS NULL
```
(If LOOKUP JOIN is unavailable in your version, export distinct `host.name` for 24 h and diff offline.)

## 7. Parse failures / unparsed events

**KQL** (CEF/Syslog example)
```kql
Syslog
| where TimeGenerated > ago(24h)
| summarize total = count(), unparsed = countif(isempty(ProcessName) or SyslogMessage startswith "CEF:" ) by HostName
| extend unparsed_pct = round(100.0 * unparsed / total, 2) | where unparsed_pct > 1
```
(CEF lines landing in `Syslog` instead of `CommonSecurityLog` indicate a collector/parsing misconfiguration.)

**SPL**
```spl
index=<index> earliest=-24h (sourcetype=*too_small OR sourcetype=syslog OR sourcetype=<generic_sourcetype>)
| stats count BY host, sourcetype
```
(`*-too_small` and generic `syslog` sourcetypes for a product that has an add-on indicate missing sourcetyping;
also review `index=_internal sourcetype=splunkd component=DateParserVerbose` for timestamp parse warnings.)

**ES|QL**
```esql
FROM <index-pattern>
| WHERE @timestamp > NOW() - 24 hours
| EVAL failed = CASE(error.message IS NOT NULL OR tags == "_grokparsefailure", 1, 0)
| STATS total = COUNT(*), failed = SUM(failed) BY data_stream.dataset
| EVAL failed_pct = ROUND(100.0 * failed / total, 2)
| WHERE failed_pct > 1
```

## 8. Audit-tampering events (route to triage as alerts)

**KQL**
```kql
union isfuzzy=true
  (SecurityEvent | where EventID in (1102, 4719)),
  (Event | where EventLog == "System" and EventID == 104),
  (Syslog | where SyslogMessage has_any ("CONFIG_CHANGE", "DAEMON_END") and ProcessName has "audit"),
  (AWSCloudTrail | where EventName in ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors")),
  (AzureActivity | where OperationNameValue =~ "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE")
| where TimeGenerated > ago(24h)
```

**SPL**
```spl
(index=wineventlog (EventCode=1102 OR EventCode=4719 OR (source="WinEventLog:System" EventCode=104)))
OR (index=linux sourcetype=linux_audit (type=CONFIG_CHANGE OR type=DAEMON_END))
OR (index=aws sourcetype=aws:cloudtrail eventName IN ("StopLogging","DeleteTrail","UpdateTrail","PutEventSelectors"))
earliest=-24h
| table _time host user EventCode type eventName
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours
  AND ( (event.code IN ("1102", "4719", "104"))
     OR (auditd.log.record_type IN ("CONFIG_CHANGE", "DAEMON_END"))
     OR (event.provider == "cloudtrail.amazonaws.com" AND event.action IN ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors")) )
| KEEP @timestamp, host.name, user.name, event.code, event.action
```

## 9. Sigma: log cleared (deploy as health + security rule)

```yaml
title: Windows Security Event Log Cleared
id: 087e2b86-6a53-434a-808e-0fcd5ad6b5ae
status: stable
description: Security log was cleared; possible anti-forensics (T1070.001) or broken retention process.
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 1102}
  condition: selection
falsepositives: [Documented maintenance on lab systems]
level: high
tags: [attack.defense-evasion, attack.t1070.001]
```
