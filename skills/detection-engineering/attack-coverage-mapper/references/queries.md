# Query Pack: Rule Inventory, Firing History, Log-Source Health

Field, table and index names are examples. **Validate against your local schema and product version.**
Rule inventories are often only available through the platform's management API; the queries below cover
what is reachable from the search language, with API pointers where needed.

## 1. Rule inventory with ATT&CK tags

**Microsoft Sentinel**: analytics rules are exposed via the management API
(`Microsoft.SecurityInsights/alertRules`) or exported as ARM/JSON from the portal; `tactics` and
`techniques` properties hold the mapping. From KQL you can see what fired and its mapping:
```kql
SecurityAlert
| where TimeGenerated > ago(90d)
| extend techniques = todynamic(Techniques)
| mv-expand technique = techniques to typeof(string)
| summarize fires=count(), last_fired=max(TimeGenerated) by AlertName, ProductName, technique
```

**Splunk Enterprise Security** (correlation searches with ATT&CK annotations):
```spl
| rest /servicesNS/-/-/saved/searches splunk_server=local count=0
| search action.correlationsearch.enabled=1
| eval disabled=if(disabled=1,"yes","no")
| spath input=action.correlationsearch.annotations path=mitre_attack{} output=techniques
| table title eai:acl.app disabled cron_schedule techniques search
```

**Elastic Security**: full inventory via Kibana API `GET /api/detection_engine/rules/_find?per_page=1000`
(fields `enabled`, `threat[].technique[].id`, `threat[].technique[].subtechnique[].id`, `index`, `query`).
Fired-rule mapping from alerts:
```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 90 days
| STATS fires = COUNT(*), last_fired = MAX(@timestamp)
        BY kibana.alert.rule.name, kibana.alert.rule.threat.technique.id
| SORT fires DESC
```

**Sigma repository** (offline):
```bash
grep -rhoE "attack\.t[0-9]{4}(\.[0-9]{3})?" rules/ | sort | uniq -c | sort -rn
```

## 2. Log-source presence and volume (last 30 days, daily)

KQL (Sentinel)
```kql
Usage
| where TimeGenerated > ago(30d) and IsBillable == true
| summarize GB=sum(Quantity)/1024 by DataType, bin(TimeGenerated, 1d)
| summarize avg_GB=avg(GB), min_GB=min(GB), last_day_GB=arg_max(TimeGenerated, GB) by DataType
```
Per-host reporting for endpoint telemetry:
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| summarize hosts=dcount(DeviceName) by bin(Timestamp, 1d)
```

SPL
```spl
| tstats count dc(host) AS hosts WHERE index=* earliest=-30d BY _time span=1d index sourcetype
| stats avg(count) AS avg_daily min(count) AS min_daily latest(count) AS last_daily avg(hosts) AS avg_hosts BY index sourcetype
| eval degraded=if(last_daily < 0.5*avg_daily, "yes", "no")
```

ES|QL
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
| STATS events = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY data_stream.dataset, day = DATE_TRUNC(1 day, @timestamp)
| STATS avg_daily = AVG(events), min_daily = MIN(events), avg_hosts = AVG(hosts) BY data_stream.dataset
```

## 3. Specific Windows event types needed by common techniques

KQL (SecurityEvent / Sysmon via Event table)
```kql
union
 (SecurityEvent | where TimeGenerated > ago(7d) | summarize c=count() by Source="Security", Id=tostring(EventID)),
 (Event | where TimeGenerated > ago(7d) and Source == "Microsoft-Windows-Sysmon" | summarize c=count() by Source, Id=tostring(EventID))
| where Id in ("4624","4688","4698","4769","5140","5145","7045","1","3","7","10","11","13")
```

SPL
```spl
index=* (sourcetype=*WinEventLog:Security* OR sourcetype=*Sysmon*) earliest=-7d
  EventCode IN (4624,4688,4698,4769,5140,5145,7045,1,3,7,10,11,13)
| stats count dc(host) AS hosts BY sourcetype EventCode
```

ES|QL
```esql
FROM logs-system.security-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 7 days
  AND event.code IN ("4624","4688","4698","4769","5140","5145","7045","1","3","7","10","11","13")
| STATS c = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY data_stream.dataset, event.code
```

## 4. Noisy rules (fire a lot, closed as FP) — count as weak coverage

KQL
```kql
SecurityIncident
| where TimeGenerated > ago(90d)
| summarize arg_max(TimeGenerated, Status, Classification) by IncidentNumber, Title
| summarize total=count(), fp=countif(Classification == "FalsePositive") by Title
| extend fp_rate = round(100.0 * fp / total, 1)
| where total > 50
| order by fp_rate desc
```

SPL (ES notables)
```spl
`notable` earliest=-90d
| stats count AS total count(eval(status_label="Closed" AND disposition_label="False Positive")) AS fp BY rule_name
| eval fp_rate=round(100*fp/total,1) | where total>50 | sort - fp_rate
```
(Disposition field names vary by ES version; adjust.)

ES|QL
```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > NOW() - 90 days
| STATS total = COUNT(*), closed = COUNT_DISTINCT(CASE(kibana.alert.workflow_status == "closed", kibana.alert.uuid, null))
        BY kibana.alert.rule.name
| WHERE total > 50
| SORT total DESC
```
