# Credential reset: attacker-artifact and verification queries

> **Validate field names** against your schema before running: tables, fields and event names differ by
> tenant, connector and parser version. Replace `<UPN>`, `<T0>` (reset time, UTC), `<WINDOW_START>`
> (start of compromise window), `<ATTACKER_IP>`.

## 1. MFA methods and devices registered during the compromise window

**KQL (Entra ID)**
```kql
AuditLogs
| where TimeGenerated between (datetime(<WINDOW_START>) .. now())
| where OperationName in ("User registered security info", "User registered all required security info",
    "Admin registered security info", "Register device", "Add registered owner to device", "Update user")
| where TargetResources has "<UPN>" or InitiatedBy has "<UPN>"
| extend IP = tostring(InitiatedBy.user.ipAddress)
| project TimeGenerated, OperationName, ResultDescription, IP, AdditionalDetails
```
Compare `IP` with attacker IPs and with the user's normal sign-in IPs.

**SPL (Okta / Entra)**
```spl
(index=okta OR index=azuread) "<UPN>" earliest="<WINDOW_START>"
  (eventType IN ("user.mfa.factor.activate","user.mfa.factor.update","device.enrollment.create","system.mfa.factor.reset_all")
   OR operationName IN ("User registered security info","Register device"))
| table _time, eventType, operationName, client.ipAddress, src_ip, outcome.result, target{}.displayName
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= TO_DATETIME("<WINDOW_START>")
| WHERE user.email == "<UPN>" OR user.target.email == "<UPN>"
| WHERE event.action IN ("User registered security info", "Register device",
    "user.mfa.factor.activate", "device.enrollment.create")
| KEEP @timestamp, event.action, source.ip, source.as.organization.name, event.outcome
```

## 2. Verification: sign-ins after the reset

**KQL**
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > datetime(<T0>) and UserPrincipalName =~ "<UPN>"
| summarize Count=count() by ResultType, ResultDescription, IPAddress, tostring(DeviceDetail.deviceId), AppDisplayName
```
Reset/removal events: `AuditLogs | where OperationName in ("Reset password (by admin)", "Admin deleted security info", "Delete device") and TargetResources has "<UPN>"`.

**SPL**
```spl
| tstats count from datamodel=Authentication where Authentication.user="<UPN>" earliest="<T0>"
  by Authentication.action, Authentication.src, Authentication.app
| rename Authentication.* as *
| eval from_attacker=if(src="<ATTACKER_IP>","yes","no")
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE (user.email == "<UPN>" OR user.name == "<UPN>") AND event.category == "authentication"
| STATS n = COUNT(*) BY event.outcome, source.ip, event.reason
```
Expected: successes only from the user's verified device/location after the callback time.
