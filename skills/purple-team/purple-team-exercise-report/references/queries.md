# Exercise reconciliation query pack

Match each activity-log row (host, executed_at, marker) to telemetry, alerts and cases. Names are
**examples** (Defender XDR / Sentinel, Splunk ES, Elastic Security). **Validate field names and indexes against
your local schema before running.** For per-test telemetry checks, reuse `detection-validation/references/queries.md`.

## 1. All alerts on exercise hosts during the window, with first-alert time per host

**KQL (Defender XDR)**
```kql
let hosts = dynamic([<"LAB-WIN11-01","LAB-WIN11-02">]);
AlertEvidence
| where Timestamp between (datetime(<start>) .. datetime(<end>)) and DeviceName in~ (hosts)
| join kind=inner (AlertInfo | project AlertId, Title, Severity, AttackTechniques, DetectionSource) on AlertId
| summarize first_alert=min(Timestamp), alerts=dcount(AlertId), titles=make_set(Title) by DeviceName, AttackTechniques
```

**SPL (Splunk ES)**
```spl
`notable` earliest=<start> latest=<end> dest IN (<host1>,<host2>)
| stats min(_time) AS first_alert dc(event_id) AS alerts values(search_name) AS rules values(annotations.mitre_attack) AS techniques BY dest
| convert ctime(first_alert)
```

**ES|QL (Elastic Security)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND host.name IN ("<host1>", "<host2>")
| STATS first_alert = MIN(@timestamp), alerts = COUNT(*), rules = VALUES(kibana.alert.rule.name) BY host.name, threat.technique.id
```

## 2. SOC response: incidents/cases touching exercise hosts (TTR, chain linking)

**KQL (Sentinel)**
```kql
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>))
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | project AlertId = SystemAlertId, CompromisedEntity, AlertName) on AlertId
| where CompromisedEntity has_any (<"LAB-WIN11-01","LAB-WIN11-02">)
| summarize alerts=dcount(AlertId), names=make_set(AlertName), created=min(CreatedTime),
            first_modified=min(FirstModifiedTime), status=any(Status) by IncidentNumber
| extend ttr_min = datetime_diff('minute', first_modified, created)
```
(An incident containing alerts from ≥ 2 phases = chain linked.)

**SPL (Splunk ES incident review)**
```spl
| `incident_review` | search dest IN (<host1>,<host2>) earliest=<start>
| stats min(_time) AS first_action values(status_label) AS statuses values(owner) AS owners BY rule_id
```

**ES|QL**: cases are not in an index by default; use the Cases API (`GET /api/cases/_find`) and compute TTR from `created_at` and the first status change / comment.

## 3. Telemetry presence for all markers in one pass

**KQL**
```kql
DeviceProcessEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where ProcessCommandLine has "<MARKER_PREFIX>"
| extend marker = extract(@"(<MARKER_PREFIX>-[A-Za-z0-9\-]+)", 1, ProcessCommandLine)
| summarize first=min(Timestamp), events=count() by marker, DeviceName
```
**SPL**
```spl
index=<edr_index> "<MARKER_PREFIX>" earliest=<start> latest=<end>
| rex field=_raw "(?<marker><MARKER_PREFIX>-[A-Za-z0-9\-]+)" | stats min(_time) AS first count BY marker host
```
**ES|QL**
```esql
FROM logs-endpoint.events.*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND process.command_line LIKE "*<MARKER_PREFIX>*"
| GROK process.command_line "%{DATA}(?<marker><MARKER_PREFIX>-[A-Za-z0-9-]+)%{GREEDYDATA}"
| STATS first = MIN(@timestamp), events = COUNT(*) BY marker, host.name
```
