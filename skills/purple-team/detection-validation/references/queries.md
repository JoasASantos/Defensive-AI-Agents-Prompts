# Detection validation query pack

Table and field names are **examples** from common default schemas (Microsoft Defender XDR / Sentinel,
Splunk CIM/ES, Elastic ECS). **Validate every field name, index and table against your local schema before
running.** Replace `<…>` placeholders. Window: execution time − 2 min to execution time + alert SLO.

## 1. Layer 1: telemetry for a test marker

**KQL (Defender XDR advanced hunting)**
```kql
union DeviceProcessEvents, DeviceRegistryEvents, DeviceFileEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where DeviceName =~ "<host>"
| where ProcessCommandLine has "<MARKER>" or RegistryValueName has "<MARKER>"
    or FileName has "<MARKER>" or FolderPath has "<MARKER>"
| project Timestamp, $table, ActionType, FileName, ProcessCommandLine, InitiatingProcessFileName,
          RegistryKey, RegistryValueName, FolderPath
| order by Timestamp asc
```

**SPL (Splunk, CIM Endpoint)**
```spl
| tstats summariesonly=false count min(_time) AS first max(_time) AS last
    FROM datamodel=Endpoint.Processes
    WHERE Processes.dest="<host>" Processes.process="*<MARKER>*" earliest=<start> latest=<end>
    BY Processes.process_name Processes.parent_process_name Processes.process
| `drop_dm_object_name(Processes)`
```
(Repeat with `Endpoint.Registry` and `Endpoint.Filesystem` if your data models are populated.)

**ES|QL (Elastic)**
```esql
FROM logs-endpoint.events.*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND host.name == "<host>"
| WHERE process.command_line LIKE "*<MARKER>*" OR registry.path LIKE "*<MARKER>*" OR file.path LIKE "*<MARKER>*"
| KEEP @timestamp, event.category, event.action, process.name, process.parent.name, process.command_line, registry.path, file.path
| SORT @timestamp ASC
```

Field check: for each test, confirm the fields the rule needs are populated (not null), for example
`process.command_line`, `process.parent.name`, `process.hash.sha256`, `user.name`, `registry.data.strings`.

## 2. Layer 2: alerts on the test host in the window

**KQL (Defender XDR)**
```kql
AlertEvidence
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where DeviceName =~ "<host>"
| join kind=inner (AlertInfo | project AlertId, Title, Severity, Category, AttackTechniques, DetectionSource, Timestamp) on AlertId
| summarize alert_time=min(Timestamp1) by AlertId, Title, Severity, AttackTechniques, DetectionSource
| extend latency_s = datetime_diff('second', alert_time, datetime(<executed_at>))
```

**KQL (Sentinel)**
```kql
SecurityAlert
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where Entities has "<host>" or ExtendedProperties has "<MARKER>"
| project TimeGenerated, AlertName, AlertSeverity, ProviderName, Tactics, Techniques, SystemAlertId
```

**SPL (Splunk ES notables)**
```spl
`notable` earliest=<start> latest=<end> (dest="<host>" OR src="<host>" OR orig_raw="*<MARKER>*")
| eval latency_s=_time-strptime("<executed_at>","%Y-%m-%dT%H:%M:%SZ")
| table _time search_name urgency annotations.mitre_attack latency_s
```

**ES|QL (Elastic Security alerts)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND host.name == "<host>"
| KEEP @timestamp, kibana.alert.rule.name, kibana.alert.severity, kibana.alert.risk_score, threat.technique.id, kibana.alert.original_time
| SORT @timestamp ASC
```
Latency = alert creation time − original event time (`kibana.alert.original_time` in Elastic).

## 3. Expected rules for a technique (pre-flight)

**KQL (Sentinel analytics via API export):** filter exported rules where `techniques` contains `<T-ID>` and `enabled == true`.
**SPL:** `| rest /servicesNS/-/-/saved/searches | search action.correlationsearch.enabled=1 "action.correlationsearch.annotations"="*<T-ID>*" | table title disabled cron_schedule`
**ES|QL:** not applicable; use the Detection Engine API (`GET /api/detection_engine/rules/_find?filter=alert.attributes.params.threat.technique.id:"<T-ID>"`) or export rules.

## 4. Cleanup verification (marker must be gone)

**KQL**
```kql
DeviceRegistryEvents | where Timestamp > datetime(<cleanup_time>) | where DeviceName =~ "<host>" and RegistryValueName has "<MARKER>" and ActionType == "RegistryValueSet"
```
**SPL**
```spl
index=* host="<host>" "<MARKER>" earliest=<cleanup_time> | stats count by sourcetype, EventCode
```
**ES|QL**
```esql
FROM logs-* | WHERE @timestamp > "<cleanup_time>" AND host.name == "<host>" AND (process.command_line LIKE "*<MARKER>*" OR file.path LIKE "*<MARKER>*") | STATS n = COUNT(*) BY event.action
```
Telemetry proves deletion events happened; for state, also check the host directly (e.g. `schtasks /query`,
`reg query`, `crontab -l`) via `edr.collect_artifacts` or the operator.
