# Shift handover query pack

Tables/fields are **examples** (Microsoft Sentinel incidents, Splunk ES notables, Elastic Security alerts and
cases). **Validate against your local schema.** `<start>`/`<end>` are the shift window in UTC.

## 0. Manual export columns (when no case API is available)
Ask for a CSV of open + shift-closed cases with:
`case_id, title, severity, status, type(alert|incident), owner, created_utc, first_ack_utc, last_update_utc,
closed_utc, verdict, rule_name, pending_action, pending_approver, restricted(yes/no)`.

## 1. Open incidents/cases with age and staleness

**KQL (Sentinel)**
```kql
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status != "Closed"
| extend age_h = datetime_diff('hour', now(), CreatedTime),
         since_update_min = datetime_diff('minute', now(), LastModifiedTime),
         owner = tostring(Owner.assignedTo)
| extend stale = (Severity == "High" and since_update_min > 240) or (Severity == "Critical" and since_update_min > 120)
| project IncidentNumber, Title, Severity, Status, owner, CreatedTime, FirstActivityTime, LastModifiedTime, age_h, since_update_min, stale
| order by Severity asc, age_h desc
```
(Sentinel severities are High/Medium/Low/Informational; map "critical" via tags or a custom field if used.)

**SPL (Splunk ES)**
```spl
| `notable` | search status_label!="Closed" status_label!="Resolved"
| eval age_h=round((now()-_time)/3600,1), owner=coalesce(owner_realname, owner)
| eval last_update=coalesce(review_time,_time), since_update_min=round((now()-last_update)/60)
| eval stale=if((urgency="critical" AND since_update_min>120) OR (urgency="high" AND since_update_min>240),1,0)
| table event_id rule_name urgency status_label owner _time age_h since_update_min stale
| sort urgency -age_h
```

**ES|QL (Elastic alerts)**
```esql
FROM .alerts-security.alerts-default
| WHERE kibana.alert.workflow_status != "closed"
| EVAL age_h = DATE_DIFF("hour", @timestamp, NOW())
| STATS open = COUNT(*), oldest_h = MAX(age_h) BY kibana.alert.severity, kibana.alert.rule.name
| SORT kibana.alert.severity, open DESC
```
Elastic Cases are read through the Cases API/UI rather than ES|QL; use the export columns above if needed.

## 2. SLA computation (acknowledge + resolve)

**KQL**
```kql
let sla = datatable(Severity:string, ack_min:int, resolve_min:int)
  ["High", 30, 1440, "Medium", 240, 4320, "Low", 1440, 10080, "Informational", 1440, 10080];
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status != "Closed"
| lookup sla on Severity
| extend ack_time = iff(isnotempty(FirstModifiedTime), FirstModifiedTime, datetime(null))
| extend resolve_left_min = resolve_min - datetime_diff('minute', now(), CreatedTime)
| extend state = case(resolve_left_min < 0, "breached",
                      resolve_left_min <= 120 or resolve_left_min <= resolve_min * 0.25, "at_risk", "ok")
| where state != "ok"
| project IncidentNumber, Title, Severity, state, resolve_left_min, Owner = tostring(Owner.assignedTo)
```

**SPL**
```spl
| `notable` | search status_label!="Closed"
| lookup soc_sla.csv urgency OUTPUT ack_min resolve_min
| eval resolve_left_min=resolve_min - round((now()-_time)/60)
| eval state=case(resolve_left_min<0,"breached", resolve_left_min<=120 OR resolve_left_min<=resolve_min*0.25,"at_risk", true(),"ok")
| where state!="ok"
| table event_id rule_name urgency state resolve_left_min owner
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE kibana.alert.workflow_status != "closed"
| EVAL resolve_min = CASE(kibana.alert.severity == "critical", 240, kibana.alert.severity == "high", 1440,
                          kibana.alert.severity == "medium", 4320, 10080),
       left_min = resolve_min - DATE_DIFF("minute", @timestamp, NOW())
| EVAL state = CASE(left_min < 0, "breached", left_min <= 120 OR left_min <= resolve_min / 4, "at_risk", "ok")
| WHERE state != "ok"
| KEEP kibana.alert.uuid, kibana.alert.rule.name, kibana.alert.severity, state, left_min
```

## 3. Unassigned and stale alerts

**KQL**
```kql
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "New"
| summarize unassigned = countif(isempty(tostring(Owner.assignedTo))),
            stale_24h = countif(CreatedTime < ago(24h)) by Severity
```

**SPL**
```spl
| `notable` | search status_label="New"
| stats count(eval(isnull(owner) OR owner="unassigned")) AS unassigned count(eval(_time<relative_time(now(),"-24h"))) AS stale_24h BY urgency
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE kibana.alert.workflow_status == "open"
| STATS unassigned = COUNT(*), stale_24h = COUNT(CASE(@timestamp < NOW() - 24 hours, 1, null)) BY kibana.alert.severity
```
(Elastic alert assignment lives in `kibana.alert.workflow_assignee_ids` on recent versions; validate.)

## 4. Noisy detections in the shift vs same shift last week

**KQL**
```kql
let s = datetime(<start>); let e = datetime(<end>);
let cur = SecurityAlert | where TimeGenerated between (s .. e) | summarize cur = count() by AlertName;
let prev = SecurityAlert | where TimeGenerated between ((s - 7d) .. (e - 7d)) | summarize prev = count() by AlertName;
cur | join kind=leftouter prev on AlertName
| extend ratio = round(todouble(cur) / iff(isnull(prev) or prev == 0, 1, prev), 1)
| top 5 by cur desc
```

**SPL**
```spl
index=notable earliest="<start>" latest="<end>" | stats count AS cur BY search_name
| join type=left search_name [ search index=notable earliest="<start-7d>" latest="<end-7d>" | stats count AS prev BY search_name ]
| eval ratio=round(cur/if(isnull(prev) OR prev=0,1,prev),1) | sort - cur | head 5
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp < "<end>"
| STATS cur = COUNT(*) BY kibana.alert.rule.name
| SORT cur DESC | LIMIT 5
```
(Run again with the window shifted by 7 days for `prev`.)

## 5. Silent log sources and ingestion delay

**KQL**
```kql
union withsource = TableName *
| where TimeGenerated > ago(7d)
| summarize last_event = max(TimeGenerated), avg_delay_min = avg(datetime_diff('minute', ingestion_time(), TimeGenerated))
  by TableName, Computer = column_ifexists("Computer", "")
| extend silent_min = datetime_diff('minute', now(), last_event)
| where silent_min > 60 or avg_delay_min > 15
```
(Heavy on large workspaces: restrict `union` to the tables that feed critical detections.)

**SPL**
```spl
| tstats latest(_time) AS last_event latest(_indextime) AS last_index WHERE index=* earliest=-7d BY index sourcetype host
| eval silent_min=round((now()-last_event)/60), delay_min=round((last_index-last_event)/60)
| where silent_min>60 OR delay_min>15
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
| STATS last_event = MAX(@timestamp) BY data_stream.dataset, host.name
| EVAL silent_min = DATE_DIFF("minute", last_event, NOW())
| WHERE silent_min > 60
```
Tune thresholds per source: firewalls/EDR are high-volume (60 min), some SaaS audit feeds legitimately lag hours.
