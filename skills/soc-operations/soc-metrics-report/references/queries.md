# SOC metrics query pack

Tables/fields are **examples** (Microsoft Sentinel `SecurityIncident`/`SecurityAlert`, Splunk ES notables and
incident review audit, Elastic Security alerts). **Validate against your local schema.** `<start>`/`<end>` =
period boundaries in UTC. Time metrics always report median, P90 and n.

## 0. Manual mode: CSV columns to request
`case_id, alert_id, rule_name, source, severity, created_utc, first_event_utc (TP only), first_action_utc,
verdict_utc, contained_utc, closed_utc, verdict, escalated(yes/no), escalated_to, owner, closed_by_automation(yes/no),
enriched_by_automation(yes/no), handling_minutes, is_test(yes/no)`.

## 1. MTTA / MTTT / MTTR by severity

**KQL (Sentinel)**
```kql
let s = datetime(<start>); let e = datetime(<end>);
SecurityIncident
| where CreatedTime between (s .. e)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where not(Labels has "test")      // exclude simulations if labelled
| extend mtta_min = datetime_diff('minute', FirstModifiedTime, CreatedTime),
         mttr_h   = iff(Status == "Closed", datetime_diff('minute', ClosedTime, CreatedTime) / 60.0, real(null))
| summarize n = count(),
            mtta_median = percentile(mtta_min, 50), mtta_p90 = percentile(mtta_min, 90),
            mttr_median = percentile(mttr_h, 50), mttr_p90 = percentile(mttr_h, 90),
            closed = countif(Status == "Closed")
  by Severity
```
Note: `FirstModifiedTime` may be set by automation rules; if so, compute acknowledgement from the first
change made by a human or SOAR playbook (check `ModifiedBy` in the incident history).

**SPL (Splunk ES)**
```spl
| `notable` | search earliest="<start>" latest="<end>"
| join type=left rule_id [ | `incident_review` | stats min(_time) AS first_action max(eval(if(status_label="Closed",_time,null()))) AS closed_time BY rule_id ]
| eval mtta_min=round((first_action-_time)/60,1), mttr_h=round((closed_time-_time)/3600,2)
| stats count AS n median(mtta_min) AS mtta_median perc90(mtta_min) AS mtta_p90 median(mttr_h) AS mttr_median perc90(mttr_h) AS mttr_p90 BY urgency
```

**ES|QL (Elastic: alerts as units of work)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp < "<end>" AND kibana.alert.workflow_status == "closed"
| EVAL ttr_h = DATE_DIFF("minute", @timestamp, kibana.alert.workflow_status_updated_at) / 60.0
| STATS n = COUNT(*), mttr_median = MEDIAN(ttr_h), mttr_p90 = PERCENTILE(ttr_h, 90) BY kibana.alert.severity
```
(`kibana.alert.workflow_status_updated_at` exists on recent versions; otherwise use case timestamps.)

## 2. MTTD (true positives only)

Needs the first malicious event time recorded during investigation (custom field / tag / case field).
**KQL**
```kql
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>)) and Classification == "TruePositive"
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend first_bad = todatetime(column_ifexists("FirstMaliciousEventTime", FirstActivityTime))
| extend mttd_h = datetime_diff('minute', CreatedTime, first_bad) / 60.0
| summarize n = count(), mttd_median = percentile(mttd_h, 50), mttd_p90 = percentile(mttd_h, 90) by Severity
```
`FirstActivityTime` (first event in the alert) underestimates MTTD; prefer the investigated first-known-bad time.

## 3. Verdict mix, FP rate per rule, TP yield

**KQL**
```kql
let s = datetime(<start>); let e = datetime(<end>);
SecurityIncident
| where CreatedTime between (s .. e)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | where TimeGenerated between (s .. e) | project AlertId = SystemAlertId, AlertName) on AlertId
| summarize closed = dcount(AlertId),
            tp = dcountif(AlertId, Classification == "TruePositive"),
            fp = dcountif(AlertId, Classification == "FalsePositive"),
            btp = dcountif(AlertId, Classification == "BenignPositive"),
            unlabeled = dcountif(AlertId, isempty(Classification) or Classification == "Undetermined")
  by AlertName
| extend fp_rate = round(1.0 * fp / (closed - unlabeled), 2), noise_rate = round(1.0 * (fp + btp) / (closed - unlabeled), 2),
         tp_yield = round(1.0 * tp / (closed - unlabeled), 2)
| where closed >= 20
| order by closed desc
```

**SPL**
```spl
| `notable` | search earliest="<start>" latest="<end>" status_label="Closed"
| eval v=lower(coalesce(disposition_label,"unlabeled"))
| stats count AS closed count(eval(match(v,"true positive"))) AS tp count(eval(match(v,"false positive"))) AS fp
        count(eval(match(v,"benign"))) AS btp count(eval(v="unlabeled" OR match(v,"undetermined"))) AS unlabeled BY search_name
| eval labeled=closed-unlabeled, fp_rate=round(fp/labeled,2), noise_rate=round((fp+btp)/labeled,2), tp_yield=round(tp/labeled,2)
| where closed>=20 | sort - closed
```

**ES|QL** (verdict from closing tags)
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp < "<end>" AND kibana.alert.workflow_status == "closed"
| EVAL verdict = CASE(MV_CONTAINS(tags, "true_positive"), "tp", MV_CONTAINS(tags, "false_positive"), "fp",
                      MV_CONTAINS(tags, "benign"), "btp", "unlabeled")
| STATS closed = COUNT(*), tp = COUNT(CASE(verdict == "tp", 1, null)), fp = COUNT(CASE(verdict == "fp", 1, null)),
        btp = COUNT(CASE(verdict == "btp", 1, null)), unlabeled = COUNT(CASE(verdict == "unlabeled", 1, null))
  BY kibana.alert.rule.name
| WHERE closed >= 20
| SORT closed DESC
```
(`MV_CONTAINS` requires a recent ES|QL version; otherwise use `tags == "…"` which matches any value of a
multi-valued field in WHERE, or pre-compute in an ingest pipeline.)

## 4. Escalation rate and precision

**KQL** (escalation = incident moved to N2/IR owner group or tagged `escalated`)
```kql
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>))
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend escalated = Labels has "escalated" or tostring(Owner.assignedTo) in~ (<n2_ir_members>)
| summarize triaged = count(), escalated = countif(escalated),
            esc_tp = countif(escalated and Classification == "TruePositive")
| extend escalation_rate = round(1.0 * escalated / triaged, 3), escalation_precision = round(1.0 * esc_tp / escalated, 2)
```

**SPL**
```spl
| `notable` | search earliest="<start>" latest="<end>"
| eval escalated=if(match(owner,"<n2_ir_regex>") OR match(comment,"(?i)\[ESCALATION\]"),1,0)
| stats count AS triaged sum(escalated) AS escalated sum(eval(if(escalated=1 AND match(disposition_label,"(?i)true"),1,0))) AS esc_tp
| eval escalation_rate=round(escalated/triaged,3), escalation_precision=round(esc_tp/escalated,2)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp < "<end>"
| EVAL esc = MV_CONTAINS(tags, "escalated"), tp = MV_CONTAINS(tags, "true_positive")
| STATS triaged = COUNT(*), escalated = COUNT(CASE(esc, 1, null)), esc_tp = COUNT(CASE(esc AND tp, 1, null))
```

## 5. SLA compliance

**KQL**
```kql
let sla = datatable(Severity:string, ack_min:int, resolve_min:int)
  ["High", 30, 1440, "Medium", 240, 4320, "Low", 1440, 10080, "Informational", 1440, 10080];
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>))
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| lookup sla on Severity
| extend ack_ok = datetime_diff('minute', FirstModifiedTime, CreatedTime) <= ack_min,
         res_ok = Status == "Closed" and datetime_diff('minute', ClosedTime, CreatedTime) <= resolve_min
| summarize n = count(), ack_pct = round(100.0 * countif(ack_ok) / count(), 1), resolve_pct = round(100.0 * countif(res_ok) / count(), 1) by Severity
```

**SPL**
```spl
| `notable` | search earliest="<start>" latest="<end>"
| lookup soc_sla.csv urgency OUTPUT ack_min resolve_min
| join type=left rule_id [ | `incident_review` | stats min(_time) AS first_action max(eval(if(status_label="Closed",_time,null()))) AS closed_time BY rule_id ]
| eval ack_ok=if((first_action-_time)/60<=ack_min,1,0), res_ok=if(isnotnull(closed_time) AND (closed_time-_time)/60<=resolve_min,1,0)
| stats count AS n avg(ack_ok) AS ack_pct avg(res_ok) AS resolve_pct BY urgency
| eval ack_pct=round(100*ack_pct,1), resolve_pct=round(100*resolve_pct,1)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp < "<end>" AND kibana.alert.workflow_status == "closed"
| EVAL resolve_min = CASE(kibana.alert.severity == "critical", 240, kibana.alert.severity == "high", 1440,
                          kibana.alert.severity == "medium", 4320, 10080),
       ok = DATE_DIFF("minute", @timestamp, kibana.alert.workflow_status_updated_at) <= resolve_min
| STATS n = COUNT(*), resolved_in_sla = COUNT(CASE(ok, 1, null)) BY kibana.alert.severity
| EVAL resolve_pct = ROUND(100.0 * resolved_in_sla / n, 1)
```

## 6. Analyst workload and automation rate

**KQL**
```kql
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>))
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend owner = tostring(Owner.assignedTo), closer = tostring(ModifiedBy)
| extend auto_closed = Status == "Closed" and (closer has "Automation" or closer has "<soar_identity>")
| summarize total = count(), auto_closed = countif(auto_closed), analysts = dcount(owner)
| extend auto_closed_pct = round(100.0 * auto_closed / total, 1)
```
Per-analyst distribution:
```kql
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>))
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| summarize handled = count() by owner = tostring(Owner.assignedTo), day = startofday(CreatedTime)
| summarize median_per_day = percentile(handled, 50), max_per_day = max(handled) by owner
```

**SPL**
```spl
| `notable` | search earliest="<start>" latest="<end>"
| eval auto=if(match(owner,"<soar_user>") OR match(comment,"(?i)auto-?closed"),1,0)
| stats count AS total sum(auto) AS auto_closed dc(owner) AS analysts
| eval auto_closed_pct=round(100*auto_closed/total,1), per_analyst=round(total/analysts,1)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp < "<end>"
| EVAL auto = MV_CONTAINS(tags, "auto_closed")
| STATS total = COUNT(*), auto_closed = COUNT(CASE(auto, 1, null))
| EVAL auto_closed_pct = ROUND(100.0 * auto_closed / total, 1)
```

## 7. Silent rules (0 alerts in 90 days)

**KQL**
```kql
let firing = SecurityAlert | where TimeGenerated > ago(90d) | distinct AlertName;
// Rule inventory from siem.list_rules (export), loaded as a watchlist:
_GetWatchlist('enabled_rules') | project RuleName = SearchKey
| join kind=leftanti firing on $left.RuleName == $right.AlertName
```

**SPL**
```spl
| rest /servicesNS/-/-/saved/searches splunk_server=local | search action.correlationsearch.enabled=1 disabled=0
| fields title | rename title AS search_name
| join type=left search_name [ search index=notable earliest=-90d | stats count BY search_name ]
| where isnull(count)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 90 days
| STATS alerts = COUNT(*) BY kibana.alert.rule.name
```
(Compare with the enabled-rule list from the rules API; rules missing from the result are silent.)

## 8. Volume by source and severity (trend)

**KQL**
```kql
SecurityAlert
| where TimeGenerated between (datetime(<start>) - 84d .. datetime(<end>))
| summarize alerts = count() by week = startofweek(TimeGenerated), ProductName, AlertSeverity
| order by week asc
```
**SPL**
```spl
index=notable earliest="<start-12w>" latest="<end>" | timechart span=1w count BY source_product
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start-12w>" AND @timestamp < "<end>"
| STATS alerts = COUNT(*) BY week = DATE_TRUNC(1 week, @timestamp), kibana.alert.severity
| SORT week
```
