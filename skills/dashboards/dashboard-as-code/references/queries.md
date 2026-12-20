# Dashboard query patterns (KQL, SPL, ES|QL)

Reusable building blocks for panels. Table and field names are **examples** from common default schemas
(Sentinel `SecurityAlert`/`SecurityIncident`, Splunk ES notables / CIM, Elastic Security alerts / ECS).
**Validate every field name and index against your local schema before compiling a dashboard.**

## 0. Field check (run first, per data source)

**KQL**
```kql
SecurityIncident | where TimeGenerated > ago(1d) | getschema | project ColumnName, ColumnType
```
**SPL**
```spl
`notable` earliest=-24h | fieldsummary maxvals=3 | table field count distinct_count values
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default | WHERE @timestamp > NOW() - 1 day | LIMIT 5
```
(Inspect the returned columns; ES|QL returns every mapped field for `LIMIT` without `KEEP`.)

## 1. Time-bucketed count by category (time series)

**KQL**
```kql
SecurityAlert
| where TimeGenerated between (startofday(ago(7d)) .. now())
| summarize n = count() by bin(TimeGenerated, 1h), AlertSeverity
```
**SPL**
```spl
`notable` earliest=-7d@d | timechart span=1h count BY urgency
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 7 days
| STATS n = COUNT(*) BY bucket = DATE_TRUNC(1 hour, @timestamp), kibana.alert.severity
| SORT bucket
```

## 2. Duration percentiles (median and P90) with n

**KQL**
```kql
SecurityIncident
| where CreatedTime > ago(30d)
| summarize arg_max(LastModifiedTime, *) by IncidentNumber
| where Status == "Closed"
| extend ttr_h = datetime_diff('minute', ClosedTime, CreatedTime) / 60.0
| summarize p50 = percentile(ttr_h, 50), p90 = percentile(ttr_h, 90), n = count() by Severity
```
**SPL**
```spl
`notable` earliest=-30d | search status_label="Closed"
| eval ttr_h=(status_end-_time)/3600
| stats median(ttr_h) AS p50 perc90(ttr_h) AS p90 count AS n BY urgency
```
(`status_end` is an example; use the field your ES version stores for the close time, or join the
`incident_review` lookup on `rule_id` and take the latest closing `time`.)

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.workflow_status == "closed"
| EVAL ttr_h = DATE_DIFF("minute", @timestamp, kibana.alert.workflow_status_updated_at) / 60.0
| STATS p50 = MEDIAN(ttr_h), p90 = PERCENTILE(ttr_h, 90), n = COUNT(*) BY kibana.alert.severity
```

## 3. Rate with denominator and minimum sample

**KQL**
```kql
| summarize n = count(), hits = countif(<condition>) by <group>
| extend rate_pct = iff(n < 20, real(null), round(100.0 * hits / n, 1))
```
**SPL**
```spl
| stats count AS n count(eval(<condition>)) AS hits BY <group>
| eval rate_pct=if(n<20, null(), round(100*hits/n,1))
```
**ES|QL**
```esql
| EVAL hit = CASE(<condition>, 1, 0)
| STATS n = COUNT(*), hits = SUM(hit) BY <group>
| EVAL rate_pct = CASE(n < 20, NULL, ROUND(100.0 * hits / n, 1))
```

## 4. Current vs previous period (KPI tile delta)

**KQL**
```kql
let cur = SecurityAlert | where TimeGenerated > ago(7d) | count | extend k = 1;
let prev = SecurityAlert | where TimeGenerated between (ago(14d) .. ago(7d)) | count | extend k = 1;
cur | join kind=inner (prev) on k
| project current = Count, previous = Count1,
          delta_pct = iff(Count1 == 0, real(null), round(100.0 * (Count - Count1) / Count1, 1))
```
**SPL**
```spl
`notable` earliest=-14d@d latest=now
| eval period=if(_time >= relative_time(now(), "-7d@d"), "current", "previous")
| stats count(eval(period="current")) AS current count(eval(period="previous")) AS previous
| eval delta_pct=if(previous=0, null(), round(100*(current-previous)/previous,1))
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 14 days
| EVAL is_cur = CASE(@timestamp > NOW() - 7 days, 1, 0)
| STATS current = SUM(is_cur), total = COUNT(*)
| EVAL previous = total - current,
       delta_pct = CASE(previous == 0, NULL, ROUND(100.0 * (current - previous) / previous, 1))
| KEEP current, previous, delta_pct
```

## 5. Top N + "Other" (ranked bar)

**KQL**
```kql
| summarize n = count() by key = <field>
| order by n desc
| extend rank = row_number()
| summarize n = sum(n) by key = iff(rank <= 10, key, "Other")
| order by n desc
```
**SPL**
```spl
| top limit=10 useother=true otherstr="Other" <field>
```
**ES|QL**
```esql
| STATS n = COUNT(*) BY <field>
| SORT n DESC
| LIMIT 10
```
(ES|QL has no built-in "Other": compute total separately and show `Other = total − sum(top10)` in a tile.)

## 6. Silence check (panel returns zero because the source stopped)

**KQL**
```kql
union withsource=Table SecurityAlert, SigninLogs, DeviceProcessEvents
| where TimeGenerated > ago(24h)
| summarize last_seen = max(TimeGenerated), n = count() by Table
| extend hours_silent = datetime_diff('hour', now(), last_seen)
```
**SPL**
```spl
| tstats latest(_time) AS last_seen count WHERE index=* earliest=-24h BY index sourcetype
| eval hours_silent=round((now()-last_seen)/3600,1)
```
**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours
| STATS last_seen = MAX(@timestamp), n = COUNT(*) BY data_stream.dataset
| EVAL hours_silent = DATE_DIFF("hour", last_seen, NOW())
```
Add this as a small "data freshness" table on every operational dashboard so a quiet panel is never read as
"no threats".
