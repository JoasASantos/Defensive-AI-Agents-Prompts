# Export queries for offline dashboards (KQL, SPL, ES|QL)

Produce **small, pre-aggregated** exports (one CSV/JSON per panel), not raw events. Table and field names are
examples from common default schemas; **validate field names against your schema** before running. Export with
the platform UI ("Export → CSV") or its API, then feed the files to `build_dashboard.py` or to the agent.

## 1. KPI with previous period and n (one row per KPI)

**KQL (Sentinel)**
```kql
let cur = SecurityIncident | where CreatedTime > ago(7d)
  | summarize arg_max(LastModifiedTime, *) by IncidentNumber
  | where isnotempty(FirstModifiedTime)
  | summarize value = percentile(datetime_diff('minute', FirstModifiedTime, CreatedTime), 90), n = count();
let prev = SecurityIncident | where CreatedTime between (ago(14d) .. ago(7d))
  | summarize arg_max(LastModifiedTime, *) by IncidentNumber
  | where isnotempty(FirstModifiedTime)
  | summarize previous = percentile(datetime_diff('minute', FirstModifiedTime, CreatedTime), 90);
cur | extend k = 1 | join kind=inner (prev | extend k = 1) on k
| project id = "mtta_p90", value, previous, n
```
**SPL (Splunk ES)**
```spl
`notable` earliest=-14d@d
| eval period=if(_time >= relative_time(now(), "-7d@d"), "cur", "prev"), tta=(review_time-_time)/60
| stats perc90(eval(if(period="cur",tta,null()))) AS value perc90(eval(if(period="prev",tta,null()))) AS previous
        count(eval(period="cur" AND isnotnull(tta))) AS n
| eval id="mtta_p90"
```
**ES|QL (Elastic Security)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 14 days AND kibana.alert.workflow_status_updated_at IS NOT NULL
| EVAL tta = DATE_DIFF("minute", @timestamp, kibana.alert.workflow_status_updated_at),
       period = CASE(@timestamp > NOW() - 7 days, "cur", "prev")
| STATS p90 = PERCENTILE(tta, 90), n = COUNT(*) BY period
```
(Pivot the two ES|QL rows into `value` / `previous` when building the JSON.)

## 2. Daily series by category (line chart)

**KQL**
```kql
SecurityAlert | where TimeGenerated > ago(7d)
| summarize n = count() by day = format_datetime(startofday(TimeGenerated), 'yyyy-MM-dd'), AlertSeverity
| order by day asc
```
**SPL**
```spl
`notable` earliest=-7d@d | bin _time span=1d
| stats count BY _time urgency | eval day=strftime(_time, "%Y-%m-%d") | table day urgency count
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 7 days
| STATS n = COUNT(*) BY day = DATE_TRUNC(1 day, @timestamp), kibana.alert.severity
| SORT day
```
Fill missing days with `null` (gap) only when the source was down; with `0` when the source was healthy and
nothing fired. Check source freshness first (`dashboard-as-code` → `references/queries.md` §6).

## 3. Ranked bars with n (top 10)

**KQL**
```kql
SecurityIncident | where CreatedTime > ago(30d)
| summarize arg_max(LastModifiedTime, *) by IncidentNumber
| where Status == "Closed"
| summarize n = count(), value = countif(Classification == "FalsePositive") by label = Title
| top 10 by value desc
```
**SPL**
```spl
`notable` earliest=-30d | search status_label="Closed"
| stats count AS n count(eval(match(disposition_label,"(?i)false"))) AS value BY rule_name
| sort - value | head 10 | rename rule_name AS label
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.workflow_status == "closed"
| EVAL fp = CASE(kibana.alert.workflow_reason == "false_positive", 1, 0)
| STATS n = COUNT(*), value = SUM(fp) BY label = kibana.alert.rule.name
| SORT value DESC | LIMIT 10
```
(`kibana.alert.workflow_reason` exists in recent Elastic versions only; otherwise use tags.)

## 4. Drill-down table (oldest open)

**KQL**
```kql
SecurityIncident | summarize arg_max(LastModifiedTime, *) by IncidentNumber
| where Status != "Closed"
| project id = strcat("INC-", IncidentNumber), severity = tolower(Severity), rule = Title,
          age_h = round(datetime_diff('minute', now(), CreatedTime) / 60.0, 1), owner = tostring(Owner.assignedTo)
| top 50 by age_h desc
```
**SPL**
```spl
`notable` | search status_label!="Closed"
| eval age_h=round((now()-_time)/3600,1), severity=urgency
| table event_id severity rule_name age_h owner | sort - age_h | head 50
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE kibana.alert.workflow_status == "open"
| EVAL age_h = ROUND(DATE_DIFF("minute", @timestamp, NOW()) / 60.0, 1)
| KEEP kibana.alert.uuid, kibana.alert.severity, kibana.alert.rule.name, age_h
| SORT age_h DESC | LIMIT 50
```
Pseudonymize or drop the owner/user columns before sharing the file outside the SOC.
