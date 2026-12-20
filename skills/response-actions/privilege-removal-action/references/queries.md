# Privilege removal: grant-origin and verification queries

> **Validate field names** against your schema before running: tables, fields and event IDs differ by
> tenant, connector and parser version. Replace `<UPN>`, `<SAM>`, `<T0>` (removal time, UTC), `<ACTOR>`
> (identity that granted the privilege).

## 1. Who granted the privilege, and what else did that actor grant?

**KQL (Entra ID)**
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
    "Add member to group", "Add owner to service principal", "Add app role assignment to service principal")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| where TargetResources has "<UPN>" or Actor =~ "<ACTOR>"
| project TimeGenerated, OperationName, Actor, IP=tostring(InitiatedBy.user.ipAddress), TargetResources
```
On-prem: `SecurityEvent | where EventID in (4728, 4732, 4756) and (MemberName has "<SAM>" or SubjectUserName =~ "<ACTOR>")`.

**SPL**
```spl
(index=wineventlog EventCode IN (4728,4732,4756,4729,4733,4757) (MemberName="*<SAM>*" OR SubjectUserName="<ACTOR>"))
OR (index=azuread operationName IN ("Add member to role","Add eligible member to role","Add member to group") "<UPN>")
| table _time, EventCode, operationName, SubjectUserName, initiatedBy, Group_Name, MemberName
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
| WHERE event.code IN ("4728", "4732", "4756") OR event.action IN ("Add member to role", "Add eligible member to role", "Add member to group")
| WHERE user.target.name == "<SAM>" OR user.target.email == "<UPN>" OR user.name == "<ACTOR>"
| KEEP @timestamp, event.action, event.code, user.name, user.target.name, group.name, source.ip
```

## 2. Verification: privileged operations by the identity after removal (expected: none)

**KQL**
```kql
AuditLogs
| where TimeGenerated > datetime(<T0>) + 15m
| where tostring(InitiatedBy.user.userPrincipalName) =~ "<UPN>"
| summarize Ops=count() by OperationName, Result
```

**SPL**
```spl
(index=azuread OR index=wineventlog OR index=aws) earliest="<T0>" ("<UPN>" OR "<SAM>")
  (operationName="Add*" OR operationName="Update*" OR EventCode IN (4720,4728,4732,4756,4738) OR eventName IN ("Attach*","Put*Policy","Create*"))
| stats count by index, operationName, EventCode, eventName, result
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>") + 15 minutes
| WHERE user.name == "<SAM>" OR user.email == "<UPN>"
| WHERE event.category == "iam" OR event.type == "admin"
| STATS n = COUNT(*) BY event.action, event.outcome
```

## 3. Recursive AD membership check (operator, PowerShell)
```powershell
foreach ($g in "Domain Admins","Enterprise Admins","Administrators","Schema Admins","Account Operators","Backup Operators","Server Operators") {
  if (Get-ADGroupMember -Identity $g -Recursive | Where-Object SamAccountName -eq "<SAM>") { "Still member (recursive): $g" }
}
```
Empty output = no remaining recursive path.
