# Tabletop design query pack

Used to make injects realistic and to check that previous AAR items were fixed. Table and field names are
**examples** (Sentinel / Defender XDR, Splunk ES, Elastic Security). **Validate field names and indexes against
your local schema before running.** Never paste real user names, customer data or live IOCs into injects:
sanitize every artifact.

## 1. Past incidents by category, last 12 months (pick a relevant scenario, measure baseline times)

**KQL (Sentinel)**
```kql
SecurityIncident
| where CreatedTime > ago(365d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| summarize incidents=count(), high_plus=countif(Severity in ("High")),
            median_hours_to_close=percentile(datetime_diff('hour', ClosedTime, CreatedTime), 50)
            by Classification, tostring(AdditionalData.tactics)
```

**SPL (Splunk ES)**
```spl
| `incident_review` | search earliest=-365d
| stats dc(rule_id) AS incidents median(eval(time_to_close/3600)) AS median_hours BY urgency, rule_name
| sort - incidents
```

**ES|QL (Elastic Security alerts as proxy)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 365 days AND kibana.alert.severity IN ("high", "critical")
| STATS alerts = COUNT(*) BY kibana.alert.rule.name, threat.tactic.name
| SORT alerts DESC | LIMIT 25
```

## 2. Sample alert shape for a technical inject (then sanitize)

**KQL (Defender XDR)**
```kql
AlertInfo | where Timestamp > ago(90d) and Title has "<ransomware|credential|inbox rule>" | take 1
| join kind=inner AlertEvidence on AlertId | project Title, Severity, Category, EntityType, EvidenceRole
```
**SPL**
```spl
`notable` search_name="*<keyword>*" earliest=-90d | head 1 | table search_name urgency src dest user
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default | WHERE kibana.alert.rule.name LIKE "*<keyword>*" | KEEP kibana.alert.rule.name, kibana.alert.severity, host.name, user.name | LIMIT 1
```
Replace host/user names with fictitious ones (`WS-EX-001`, `jdoe-ex`) before using in an inject card.

## 3. Open improvement items from previous exercises / incidents
Use `case.search` with filters `type=improvement OR label=AAR`, `status!=closed`. Every open P1 from the last
TTX should become a test point in the new scenario.
