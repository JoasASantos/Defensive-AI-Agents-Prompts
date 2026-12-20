# Microsoft Sentinel KQL cookbook

Dialect: **KQL**. Check table names and columns against the workspace (`search_tables`,
`FetchAdvancedHuntingTablesDetailedSchema`, or `<Table> | getschema`) before running. Analytics-tier tables use
`TimeGenerated`; Defender advanced-hunting tables use `Timestamp`. Replace `<...>` placeholders.

## KQL essentials

| Need | KQL |
|---|---|
| Time filter | `| where TimeGenerated > ago(24h)` or `between (datetime(2026-12-01) .. datetime(2026-12-02))` |
| Case-insensitive match | `=~`, `has` (term, fast), `contains` (substring, slow), `in~ (...)` |
| Aggregate | `summarize count(), dcount(DeviceName), make_set(IPAddress, 20) by UserPrincipalName` |
| Time buckets | `summarize count() by bin(TimeGenerated, 1h)` then `render timechart` (UI only) |
| Parse JSON column | `extend d = parse_json(AdditionalFields) | extend x = tostring(d.key)` |
| Join | `T1 | join kind=inner (T2) on $left.Account == $right.UserPrincipalName` |
| Watchlist | `_GetWatchlist('<alias>') | project SearchKey, ...` |
| Threat intel | `ThreatIntelIndicators` (new) or `ThreatIntelligenceIndicator` (legacy) |
| Limit output | always end with `| take 100` or a `summarize` |

## Ready queries

1. **Open high-severity incidents, last 7 days**
```kql
SecurityIncident
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status != "Closed" and Severity in ("High", "Medium")
| project IncidentNumber, Title, Severity, Status, Owner = tostring(Owner.assignedTo), CreatedTime, AlertIds
| order by CreatedTime desc
```

2. **Alerts and entities behind an incident**
```kql
SecurityIncident
| where IncidentNumber == <n>
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | summarize arg_max(TimeGenerated, *) by SystemAlertId) on $left.AlertId == $right.SystemAlertId
| project AlertName, ProductName, AlertSeverity, Tactics, Techniques, Entities, StartTime, EndTime
```

3. **Password spray / brute force (Entra ID)**
```kql
SigninLogs
| where TimeGenerated > ago(1d) and ResultType in ("50126", "50053", "50057")
| summarize Failures = count(), Users = dcount(UserPrincipalName), SampleUsers = make_set(UserPrincipalName, 10)
    by IPAddress, AutonomousSystemNumber = tostring(AutonomousSystemNumber)
| where Users >= 10
| order by Users desc
```

4. **Successful sign-in after many failures (same user + IP)**
```kql
let window = 1h;
SigninLogs
| where TimeGenerated > ago(1d)
| summarize Fails = countif(ResultType != "0"), Success = countif(ResultType == "0"),
    FirstSuccess = minif(TimeGenerated, ResultType == "0") by UserPrincipalName, IPAddress, bin(TimeGenerated, window)
| where Fails >= 10 and Success > 0
```

5. **Impossible travel / new country for a user**
```kql
let user = "<upn>";
SigninLogs
| where TimeGenerated > ago(30d) and UserPrincipalName =~ user and ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion)
| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Logins = count(), IPs = make_set(IPAddress, 20) by Country
| order by FirstSeen desc
```

6. **MFA registration or method change after risky sign-in**
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has_any ("User registered security info", "User changed default security info", "Admin registered security info")
| extend Target = tostring(TargetResources[0].userPrincipalName), Actor = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, OperationName, Actor, Target, Result
```

7. **Privileged role assignments**
```kql
AuditLogs
| where TimeGenerated > ago(7d) and OperationName has "Add member to role"
| extend Role = tostring(TargetResources[0].modifiedProperties[1].newValue),
         Target = tostring(TargetResources[0].userPrincipalName), Actor = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, Actor, Target, Role
```

8. **Inbox forwarding rules (Office 365)**
```kql
OfficeActivity
| where TimeGenerated > ago(7d) and Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "UpdateInboxRules")
| where Parameters has_any ("ForwardTo", "RedirectTo", "ForwardingSmtpAddress", "DeleteMessage")
| project TimeGenerated, UserId, Operation, ClientIP, Parameters
```

9. **Process tree around a process (Defender data, advanced hunting)**
```kql
let host = "<devicename>"; let t = datetime(<iso>);
DeviceProcessEvents
| where Timestamp between ((t - 1h) .. (t + 4h)) and DeviceName =~ host
| project Timestamp, InitiatingProcessParentFileName, InitiatingProcessFileName, InitiatingProcessCommandLine,
          FileName, ProcessCommandLine, AccountName, SHA256, ProcessId, InitiatingProcessId
| order by Timestamp asc
```

10. **Encoded PowerShell across the fleet**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s-(e|en|enc|enco|encodedcommand)\s"
| summarize Hosts = dcount(DeviceName), Count = count(), Sample = any(ProcessCommandLine) by InitiatingProcessFileName
| order by Hosts desc
```

11. **IOC sweep across common tables (IP / domain)**
```kql
let iocs = dynamic(["<ip-or-domain>", "<ip-or-domain>"]);
union isfuzzy=true
  (CommonSecurityLog | where TimeGenerated > ago(14d) | where DestinationIP in (iocs) or DestinationHostName has_any (iocs) | extend Src="CommonSecurityLog"),
  (DnsEvents        | where TimeGenerated > ago(14d) | where Name has_any (iocs) | extend Src="DnsEvents"),
  (DeviceNetworkEvents | where TimeGenerated > ago(14d) | where RemoteIP in (iocs) or RemoteUrl has_any (iocs) | extend Src="DeviceNetworkEvents"),
  (SigninLogs       | where TimeGenerated > ago(14d) | where IPAddress in (iocs) | extend Src="SigninLogs")
| summarize Hits = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by Src
```

12. **Matches against Sentinel threat intelligence (network)**
```kql
ThreatIntelIndicators
| where TimeGenerated > ago(30d) and IsActive == true
| summarize arg_max(TimeGenerated, *) by Id
| extend IOC = tostring(ObservableValue)
| join kind=inner (CommonSecurityLog | where TimeGenerated > ago(1d) | project TimeGenerated, DestinationIP, SourceIP, DeviceVendor) on $left.IOC == $right.DestinationIP
| project TimeGenerated, SourceIP, DestinationIP, DeviceVendor, Confidence
```
(Column names of `ThreatIntelIndicators` vary by connector version: check with `getschema`.)

13. **Azure control-plane: risky operations by a principal**
```kql
AzureActivity
| where TimeGenerated > ago(7d) and ActivityStatusValue == "Success"
| where OperationNameValue has_any ("roleAssignments/write", "listKeys/action", "virtualMachines/runCommand", "networkSecurityGroups/securityRules/write")
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, _ResourceId
```

14. **Data-source health: tables that stopped ingesting**
```kql
union withsource=Table *
| where TimeGenerated > ago(3d)
| summarize LastEvent = max(TimeGenerated) by Table
| where LastEvent < ago(6h)
| order by LastEvent asc
```

15. **SOC metrics: MTTA/MTTR by severity, last 30 days (dashboard tile)**
```kql
SecurityIncident
| where CreatedTime > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend TTA = datetime_diff('minute', FirstModifiedTime, CreatedTime), TTR = datetime_diff('minute', ClosedTime, CreatedTime)
| summarize Incidents = count(), MTTA_min = avg(TTA), MTTR_min = avg(TTR), Closed = countif(Status == "Closed") by Severity
```
Use this in a Sentinel **workbook** (Azure Monitor workbook JSON) for dashboards.
