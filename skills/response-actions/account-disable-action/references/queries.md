# Account disable: pre-state and verification queries

> **Validate field names** against your schema before running: tables, fields and result codes differ by
> tenant, connector and parser version. Replace `<UPN>`, `<SAM>`, `<T0>` (disable time, UTC).

## 1. Successful sign-ins after the disable (expected: zero)

**KQL (Entra ID / Sentinel)**
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > datetime(<T0>) + 5m
| where UserPrincipalName =~ "<UPN>"
| summarize Success=countif(ResultType == "0"), Disabled=countif(ResultType == "50057"), Other=countif(ResultType !in ("0","50057"))
    by AppDisplayName, IPAddress, ClientAppUsed
```

**SPL (Splunk, CIM Authentication)**
```spl
| tstats count from datamodel=Authentication
  where (Authentication.user="<UPN>" OR Authentication.user="<SAM>") earliest="<T0>"
  by Authentication.action, Authentication.app, Authentication.src, Authentication.signature
| rename Authentication.* as *
```
Windows: `index=wineventlog (EventCode=4624 OR EventCode=4625 OR EventCode=4768 OR EventCode=4769) TargetUserName="<SAM>"`.
A 4625 with Sub_Status `0xC0000072` = "account disabled" confirms the block.

**ES|QL (Elastic, ECS)**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>") + 5 minutes
| WHERE user.name == "<SAM>" OR user.email == "<UPN>"
| WHERE event.category == "authentication"
| STATS n = COUNT(*) BY event.outcome, event.provider, source.ip, event.code
```

## 2. Disable / enable events (audit trail; also catches unauthorized re-enable)

**KQL**
```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName in ("Disable account", "Enable account", "Update user")
| mv-expand Target = TargetResources
| where tostring(Target.userPrincipalName) =~ "<UPN>"
| project TimeGenerated, OperationName, InitiatedBy, Result, Target.modifiedProperties
```
On-prem (Defender for Identity / SecurityEvent): `SecurityEvent | where EventID in (4725, 4722) and TargetUserName =~ "<SAM>"`.

**SPL**
```spl
(index=wineventlog (EventCode=4725 OR EventCode=4722) TargetUserName="<SAM>")
OR (index=o365 OR index=azuread) ("Disable account" OR "Enable account") "<UPN>"
| table _time, EventCode, operationName, SubjectUserName, initiatedBy, result
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
| WHERE event.code IN ("4725", "4722") OR event.action IN ("Disable account", "Enable account", "user.lifecycle.suspend", "user.lifecycle.unsuspend")
| WHERE user.target.name == "<SAM>" OR user.target.email == "<UPN>"
| KEEP @timestamp, event.action, event.code, user.name, event.outcome
```

## 3. Service-account dependency map (last 30 days, run before disabling)

**KQL**
```kql
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4624 and TargetUserName =~ "<SAM>"
| summarize Logons=count(), LastSeen=max(TimeGenerated) by Computer, LogonType, IpAddress
```

**SPL**
```spl
index=wineventlog EventCode=4624 TargetUserName="<SAM>" earliest=-30d
| stats count latest(_time) as last by host, Logon_Type, Source_Network_Address
```

**ES|QL**
```esql
FROM logs-system.security-*
| WHERE @timestamp > NOW() - 30 days AND event.code == "4624" AND user.name == "<SAM>"
| STATS logons = COUNT(*), last = MAX(@timestamp) BY host.name, winlog.logon.type, source.ip
```
Logon type 5 = service, 4 = batch (scheduled task), 3 = network: each host is a dependency to confirm with the owner.
