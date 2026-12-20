# Alert triage query pack

Same logic in several dialects. Table and field names are **examples** from common default schemas
(Microsoft Sentinel/Defender XDR, Splunk CIM/ES, Elastic ECS). **Validate every field name and index against
your local schema before running.** Replace `<…>` placeholders. Default lookbacks: 30 d for history, 24 h for
related alerts, ±30 min for surrounding activity.

## 1. Rule history: how was this rule closed before? (question 4)

**KQL (Sentinel)**
```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | where TimeGenerated > ago(30d) | where AlertName == "<rule name>"
    | project AlertId = SystemAlertId, AlertName, CompromisedEntity) on AlertId
| summarize total = dcount(IncidentNumber),
            fp = dcountif(IncidentNumber, Classification == "FalsePositive"),
            btp = dcountif(IncidentNumber, Classification == "BenignPositive"),
            tp = dcountif(IncidentNumber, Classification == "TruePositive")
            by AlertName, CompromisedEntity
| extend fp_rate = round(todouble(fp + btp) / total, 2)
| order by total desc
```

**SPL (Splunk ES)**
```spl
| `notable` | search search_name="<rule name>" earliest=-30d
| eval disposition=coalesce(disposition_label, status_label)
| stats count AS total
        count(eval(match(disposition,"(?i)false"))) AS fp
        count(eval(match(disposition,"(?i)benign"))) AS btp
        count(eval(match(disposition,"(?i)true"))) AS tp
        BY search_name, dest, user
| eval fp_rate=round((fp+btp)/total,2) | sort - total
```

**ES|QL (Elastic Security)**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.rule.name == "<rule name>"
| STATS total = COUNT(*) BY host.name, user.name, kibana.alert.workflow_status
| SORT total DESC
```
(Elastic alert documents carry workflow status, not always a verdict. Take the close reason from tags
such as `false_positive` / `benign` if your team uses them, or from the linked case notes.)

## 2. Related alerts on the same entity, last 24 h (step 2: clustering)

**KQL (Defender XDR advanced hunting)**
```kql
AlertEvidence
| where Timestamp > ago(24h)
| where DeviceName =~ "<host>" or AccountName =~ "<user>" or SHA256 == "<sha256>" or RemoteIP == "<ip>"
| join kind=inner (AlertInfo | project AlertId, Title, Severity, Category, DetectionSource) on AlertId
| summarize first=min(Timestamp), last=max(Timestamp), rules=make_set(Title), n=dcount(AlertId) by DeviceName, AccountName
| extend distinct_rules = array_length(rules)
```

**SPL**
```spl
index=notable earliest=-24h (dest="<host>" OR user="<user>" OR file_hash="<sha256>" OR dest_ip="<ip>")
| stats min(_time) AS first max(_time) AS last dc(search_name) AS distinct_rules values(search_name) AS rules BY dest, user
| convert ctime(first) ctime(last)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 24 hours
  AND (host.name == "<host>" OR user.name == "<user>" OR file.hash.sha256 == "<sha256>" OR destination.ip == "<ip>")
| STATS first = MIN(@timestamp), last = MAX(@timestamp), distinct_rules = COUNT_DISTINCT(kibana.alert.rule.name),
        rules = VALUES(kibana.alert.rule.name) BY host.name, user.name
```

## 3. Prevalence of hash / process / destination (question 3)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where SHA256 == "<sha256>"   // or: FileName =~ "<name>" and InitiatingProcessFileName =~ "<parent>"
| summarize hosts = dcount(DeviceId), first = min(Timestamp), last = max(Timestamp),
            sample_cmd = any(ProcessCommandLine), signers = make_set(InitiatingProcessVersionInfoCompanyName, 5)
```
Destination prevalence:
```kql
DeviceNetworkEvents
| where Timestamp > ago(30d) and (RemoteUrl has "<domain>" or RemoteIP == "<ip>")
| summarize hosts = dcount(DeviceId), first = min(Timestamp), procs = make_set(InitiatingProcessFileName, 10)
```

**SPL (Sysmon / Endpoint data model)**
```spl
| tstats dc(Processes.dest) AS hosts min(_time) AS first max(_time) AS last
  FROM datamodel=Endpoint.Processes WHERE Processes.process_hash="*<sha256>*" earliest=-30d
  BY Processes.process_name Processes.parent_process_name
| convert ctime(first) ctime(last)
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND process.hash.sha256 == "<sha256>"
| STATS hosts = COUNT_DISTINCT(host.id), first = MIN(@timestamp), last = MAX(@timestamp)
        BY process.name, process.parent.name, process.code_signature.subject_name
```

Interpretation: `hosts ≤ 5` = rare (suspicious if unsigned); `hosts > 50` and `first` > 30 days ago = likely
established software (still verify signer and path).

## 4. Surrounding activity ±30 min on host (question 5)

**KQL**
```kql
let t = datetime(<alert_time>); let h = "<host>";
union DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceLogonEvents
| where Timestamp between ((t - 30m) .. (t + 30m)) and DeviceName =~ h
| project Timestamp, ActionType, FileName, ProcessCommandLine, InitiatingProcessFileName,
          RemoteIP, RemoteUrl, FolderPath, RegistryKey, AccountName, LogonType
| order by Timestamp asc
```

**SPL**
```spl
index=* host="<host>" earliest="<alert_time - 30m>" latest="<alert_time + 30m>"
  (sourcetype=*sysmon* OR sourcetype=WinEventLog* OR sourcetype=*edr*)
| table _time sourcetype EventCode Image ParentImage CommandLine DestinationIp DestinationHostname TargetFilename user
| sort _time
```

**EQL (Elastic) — anything executed after the alerted process**
```eql
sequence by host.id with maxspan=30m
  [process where process.entity_id == "<entity_id>"]
  [any where process.parent.entity_id == "<entity_id>"]
```

## 5. Identity context: recent sign-ins for the user

**KQL (Entra ID)**
```kql
SigninLogs
| where TimeGenerated > ago(7d) and UserPrincipalName =~ "<upn>"
| summarize n = count(), fails = countif(ResultType != "0"), ips = make_set(IPAddress, 20),
            countries = make_set(tostring(LocationDetails.countryOrRegion)), apps = make_set(AppDisplayName, 20)
```

**SPL (Authentication data model)**
```spl
| tstats count AS n count(eval(Authentication.action="failure")) AS fails values(Authentication.src) AS ips
  FROM datamodel=Authentication WHERE Authentication.user="<user>" earliest=-7d BY Authentication.app
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND event.category == "authentication" AND user.name == "<user>"
| STATS n = COUNT(*), fails = COUNT(CASE(event.outcome == "failure", 1, null)), ips = VALUES(source.ip),
        countries = VALUES(source.geo.country_iso_code) BY event.dataset
```
