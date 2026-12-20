# Control evidence query pack

Table and field names are **examples** from common default schemas (Microsoft Sentinel / Entra ID / Defender
XDR, Splunk CIM, Elastic ECS). **Validate every field name, index and table against your local schema before
running.** Replace `<…>` placeholders. Set the time range to the **full audit period**, not a default lookback,
and save the query text with the export.

## 1. Privileged sign-ins without MFA (MFA control, operating effectiveness)

**KQL (Sentinel, Entra ID sign-in logs)**
```kql
let admins = dynamic(["<admin1@corp.example>", "<admin2@corp.example>"]); // or join a watchlist
SigninLogs
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where ResultType == 0
| where UserPrincipalName in~ (admins)
| extend mfa = tostring(AuthenticationRequirement)
| summarize total=count(), single_factor=countif(mfa == "singleFactorAuthentication") by UserPrincipalName, AppDisplayName
| order by single_factor desc
```

**SPL (Splunk CIM Authentication)**
```spl
| tstats count AS total FROM datamodel=Authentication WHERE Authentication.action=success
    Authentication.user IN (<admin list>) earliest=<start> latest=<end>
    BY Authentication.user Authentication.app Authentication.authentication_method
| rename Authentication.* AS *
| eval single_factor=if(match(authentication_method,"(?i)password$|single"),1,0)
```

**ES|QL (Elastic, Okta/Entra integration)**
```esql
FROM logs-*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>"
  AND event.category == "authentication" AND event.outcome == "success"
  AND user.name IN ("<admin1>", "<admin2>")
| STATS total = COUNT(*) BY user.name, event.dataset, okta.authentication_context.authentication_step
```
(Elastic MFA fields vary by integration; find the field that records the factor before filtering.)

## 2. Leavers: time from termination to account disable (JML)

**KQL**
```kql
AuditLogs
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where OperationName in ("Disable account", "Delete user")
| extend upn = tostring(TargetResources[0].userPrincipalName)
| project disabled_at=TimeGenerated, upn, actor=tostring(InitiatedBy.user.userPrincipalName)
| join kind=leftouter (_GetWatchlist('<hr_terminations>') | project upn=tolower(UPN), terminated_at=todatetime(TerminationDate)) on upn
| extend hours_to_disable = datetime_diff('hour', disabled_at, terminated_at)
| order by hours_to_disable desc
```

**SPL**
```spl
index=<idp> (action="user.lifecycle.deactivate" OR eventtype="account_disabled") earliest=<start> latest=<end>
| stats min(_time) AS disabled_at BY user
| lookup hr_terminations.csv user OUTPUT termination_time
| eval hours_to_disable=round((disabled_at-strptime(termination_time,"%Y-%m-%dT%H:%M:%SZ"))/3600,1)
| sort - hours_to_disable
```

**ES|QL**
```esql
FROM logs-okta*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND event.action == "user.lifecycle.deactivate"
| STATS disabled_at = MIN(@timestamp) BY user.target.name
| SORT disabled_at
```
(Join with the HR termination export offline or with an ENRICH policy.)

## 3. Log source health over the period (logging / monitoring)

**KQL**
```kql
union withsource=Table *
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| summarize events=count() by Table, Computer, bin(TimeGenerated, 1d)
| summarize days_with_data=dcount(TimeGenerated), first=min(TimeGenerated), last=max(TimeGenerated) by Table, Computer
| extend expected_days = datetime_diff('day', datetime(<end>), datetime(<start>)) + 1
| where days_with_data < expected_days
```

**SPL**
```spl
| tstats count WHERE index=* earliest=<start> latest=<end> BY index sourcetype host _time span=1d
| stats dc(_time) AS days_with_data min(_time) AS first max(_time) AS last BY index sourcetype host
| where days_with_data < <expected_days>
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>"
| EVAL day = DATE_TRUNC(1 day, @timestamp)
| STATS days_with_data = COUNT_DISTINCT(day) BY data_stream.dataset, host.name
| WHERE days_with_data < <expected_days>
```

## 4. Retention proof
- Sentinel: workspace and table retention settings export (`Tables` blade or `az monitor log-analytics workspace table show`) plus the oldest record: `<Table> | summarize min(TimeGenerated)`.
- Splunk: `| rest /services/data/indexes | table title frozenTimePeriodInSecs maxTotalDataSizeMB` plus `| tstats min(_time) WHERE index=<idx>`.
- Elastic: ILM policy export (`GET _ilm/policy/<name>`) plus `FROM <index> | STATS MIN(@timestamp)`.

## 5. EDR coverage vs inventory
Export `edr.host_info` (hostname, sensor version, last_seen, prevention mode, tamper protection) and
`asset.lookup` (in-scope hosts). Compare on normalized hostname (lowercase, strip domain). Report:
in CMDB but no sensor; sensor last_seen > 7 days; prevention disabled.

**KQL (Defender XDR)**
```kql
DeviceInfo
| where Timestamp > ago(7d)
| summarize arg_max(Timestamp, OnboardingStatus, SensorHealthState, OSPlatform) by DeviceName
| summarize total=count(), onboarded=countif(OnboardingStatus=="Onboarded"), healthy=countif(SensorHealthState=="Active")
```

## 6. Alert triage within SLA (monitoring control)

**KQL**
```kql
SecurityIncident
| where CreatedTime between (datetime(<start>) .. datetime(<end>))
| summarize arg_max(LastModifiedTime, *) by IncidentNumber
| extend ack_minutes = datetime_diff('minute', FirstModifiedTime, CreatedTime)
| summarize total=count(), within_sla=countif(ack_minutes <= <sla_minutes>) by Severity
```

**SPL**
```spl
| `notable` | search earliest=<start> latest=<end>
| eval ack_minutes=round((review_time-_time)/60,0)
| stats count AS total count(eval(ack_minutes<=<sla_minutes>)) AS within_sla BY urgency
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>"
| STATS total = COUNT(*) BY kibana.alert.severity, kibana.alert.workflow_status
```

## 7. Unauthorized changes (change management)
Pull control-plane changes from `cloud.audit_logs` (CloudTrail `eventName` like `Put*`, `Create*`, `Delete*`,
`Update*`; Azure Activity `OperationNameValue` endswith `/write` or `/delete`) for in-scope accounts, then
match each to a change ticket by time window and actor. Unmatched changes = exceptions.
