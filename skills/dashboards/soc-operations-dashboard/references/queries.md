# SOC Operations Dashboard: Query Pack

> **Validate field names against your schema before use.** Status values, classification labels and
> table/index names differ per deployment. Run §0 first; adjust names, then paste into panels.
> All queries are read-only. Time range comes from the dashboard picker unless stated.

## §0 Schema and population checks

**KQL (Microsoft Sentinel)**
```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| summarize n=count(),
    owner_pct = round(100.0*countif(isnotempty(tostring(Owner.assignedTo)))/count(),1),
    firstmod_pct = round(100.0*countif(isnotnull(FirstModifiedTime))/count(),1),
    closed_pct = round(100.0*countif(isnotnull(ClosedTime))/count(),1),
    class_pct = round(100.0*countif(isnotempty(Classification))/count(),1)
```
**SPL (Splunk ES)**
```spl
`notable` earliest=-30d | stats count dc(rule_id) AS rules
  count(eval(isnotnull(owner) AND owner!="unassigned")) AS owned
  count(eval(isnotnull(status_label))) AS with_status
| eval owned_pct=round(100*owned/count,1)
```
**ES|QL (Elastic Security)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days
| STATS n = COUNT(*), with_status = COUNT(kibana.alert.workflow_status),
        with_assignee = COUNT(kibana.alert.workflow_assignee_ids)
```

## §1 Open queue and oldest open by severity
**KQL**
```kql
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status in ("New","Active")
| summarize open=count(), oldest_open_min = datetime_diff('minute', now(), min(CreatedTime)) by Severity
```
**SPL**
```spl
`notable` | search status_end="false"
| stats count AS open min(_time) AS oldest BY urgency
| eval oldest_open_min=round((now()-oldest)/60,0) | fields urgency open oldest_open_min
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE kibana.alert.workflow_status == "open"
| STATS open = COUNT(*), oldest = MIN(@timestamp) BY kibana.alert.severity
| EVAL oldest_open_min = DATE_DIFF("minute", oldest, NOW())
```

## §2 MTTA / MTTR median and P90 by severity
**KQL**
```kql
SecurityIncident
| where CreatedTime > ago(7d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Classification != "Undetermined" or isnull(Classification)   // adjust exclusions
| extend tta_min = datetime_diff('minute', FirstModifiedTime, CreatedTime),
         ttr_hr  = datetime_diff('minute', ClosedTime, CreatedTime) / 60.0
| summarize n=count(), mtta_p50=percentile(tta_min,50), mtta_p90=percentile(tta_min,90),
            mttr_p50=percentile(ttr_hr,50), mttr_p90=percentile(ttr_hr,90) by Severity
```
**SPL** (ES `incident_review` holds review times; its `rule_id` holds the notable's `event_id`, verify on your ES version)
```spl
`notable` earliest=-7d
| join type=left event_id [| `incident_review` | rename rule_id AS event_id
    | stats min(_time) AS first_ack max(eval(if(status_end="true",_time,null()))) AS closed BY event_id]
| eval tta_min=(first_ack-_time)/60, ttr_hr=(closed-_time)/3600
| stats count AS n median(tta_min) AS mtta_p50 perc90(tta_min) AS mtta_p90 median(ttr_hr) AS mttr_p50 perc90(ttr_hr) AS mttr_p90 BY urgency
```
**ES|QL** (requires a lifecycle index; Elastic alerts do not store first-ack time natively; export case
timestamps to e.g. `soc-case-lifecycle` with `created`, `first_ack`, `closed`, `severity`)
```esql
FROM soc-case-lifecycle
| WHERE created > NOW() - 7 days
| EVAL tta_min = DATE_DIFF("minute", created, first_ack), ttr_hr = DATE_DIFF("hour", created, closed)
| STATS n = COUNT(*), mtta_p50 = MEDIAN(tta_min), mtta_p90 = PERCENTILE(tta_min, 90),
        mttr_p50 = MEDIAN(ttr_hr), mttr_p90 = PERCENTILE(ttr_hr, 90) BY severity
```

## §3 SLA breaches
**KQL**
```kql
let ack_sla = datatable(Severity:string, ack_min:int, res_min:int)
  ["High",30,1440, "Medium",240,4320, "Low",1440,10080, "Informational",1440,10080];
SecurityIncident
| where CreatedTime > ago(7d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| lookup ack_sla on Severity
| extend ack_breach = coalesce(FirstModifiedTime, now()) - CreatedTime > ack_min * 1m,
         res_breach = coalesce(ClosedTime, now()) - CreatedTime > res_min * 1m
| summarize n=count(), ack_breaches=countif(ack_breach), res_breaches=countif(res_breach) by Severity
```
(Sentinel has no `Critical` incident severity; map your critical tier, e.g. a tag, if used.)

**SPL**
```spl
`notable` earliest=-7d
| lookup soc_sla_lookup urgency OUTPUT ack_min res_min
| eval age_min=(now()-_time)/60, ack_breach=if(isnull(owner_time) AND age_min>ack_min,1,0)
| stats count AS n sum(ack_breach) AS ack_breaches BY urgency
```
**ES|QL**
```esql
FROM soc-case-lifecycle
| WHERE created > NOW() - 7 days
| EVAL ack_min = CASE(severity == "critical", 15, severity == "high", 30, severity == "medium", 240, 1440)
| EVAL tta = DATE_DIFF("minute", created, COALESCE(first_ack, NOW()))
| STATS n = COUNT(*), ack_breaches = SUM(CASE(tta > ack_min, 1, 0)) BY severity
```

## §4 FP rate per rule (with n)
**KQL**
```kql
SecurityIncident
| where ClosedTime > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | project AlertId=SystemAlertId, AlertName) on AlertId
| summarize n=dcount(IncidentNumber), fp=dcountif(IncidentNumber, Classification=="FalsePositive") by AlertName
| extend fp_pct = round(100.0*fp/n,1) | where n >= 20 | top 15 by fp desc
```
**SPL**
```spl
`notable` earliest=-30d | search status_end="true"
| stats count AS n count(eval(disposition="disposition:2")) AS fp BY rule_name
| eval fp_pct=round(100*fp/n,1) | where n>=20 | sort - fp | head 15
```
(Check your disposition IDs: `disposition:2` is "False Positive" in default ES, but verify.)

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.workflow_status == "closed"
| STATS n = COUNT(*), fp = SUM(CASE(kibana.alert.workflow_reason == "false_positive", 1, 0)) BY kibana.alert.rule.name
| EVAL fp_pct = ROUND(100.0 * fp / n, 1) | WHERE n >= 20 | SORT fp DESC | LIMIT 15
```

## §5 Volume by severity per day
**KQL** `SecurityAlert | summarize count() by bin(TimeGenerated, 1d), AlertSeverity | render columnchart`
**SPL** `` `notable` | timechart span=1d count BY urgency ``
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS n = COUNT(*) BY day, kibana.alert.severity | SORT day
```

## §6 Automation and escalation rate
Define the flags locally: Sentinel `ModifiedBy` / automation-rule comments or a `touchless` tag; Splunk SOAR
`container` closed by an automation user; Elastic case closed by the service account.
**KQL**
```kql
SecurityIncident
| where ClosedTime > ago(7d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend touchless = ModifiedBy has "Automation rule" and isempty(tostring(Owner.assignedTo))
| summarize n=count(), touchless_pct=round(100.0*countif(touchless)/count(),1)
```
**SPL** `` `notable` status_end="true" | eval touchless=if(owner="automation",1,0) | stats count AS n sum(touchless) AS t | eval touchless_pct=round(100*t/n,1) ``
**ES|QL**
```esql
FROM soc-case-lifecycle | WHERE closed > NOW() - 7 days
| STATS n = COUNT(*), t = SUM(CASE(closed_by == "automation", 1, 0)), esc = SUM(CASE(escalated, 1, 0))
| EVAL touchless_pct = ROUND(100.0 * t / n, 1), escalation_pct = ROUND(100.0 * esc / n, 1)
```

## Cost notes
- Wallboard (5 min refresh): only §1 and §3 over ≤ 24 h. Run §2/§4 on 1 h+ refresh or from a summary
  (Sentinel summary rules, Splunk summary index / `tstats` on accelerated data, Elastic transforms).
