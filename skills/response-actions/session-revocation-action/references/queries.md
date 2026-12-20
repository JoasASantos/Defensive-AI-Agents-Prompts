# Session revocation: verification queries

> **Validate field names** against your schema before running: tables, fields and result codes differ by
> tenant, connector and parser version. Replace `<UPN>`, `<T0>` (revoke time, UTC), `<ATTACKER_IP>`,
> `<ROLE_ARN>`.

## 1. Sign-ins / token refresh after T0 (expected: no success from attacker IPs/devices)

**KQL (Entra ID)**
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > datetime(<T0>)
| where UserPrincipalName =~ "<UPN>"
| extend DeviceId = tostring(DeviceDetail.deviceId)
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated)
    by ResultType, IPAddress, AutonomousSystemNumber, AppDisplayName, DeviceId, IncomingTokenType
| order by Last desc
```
`IncomingTokenType` shows refresh-token or PRT use; success after T0 from an attacker IP = failed revocation.
Revoke event: `AuditLogs | where OperationName has "Revoke" | where TargetResources has "<UPN>"`.

**SPL**
```spl
| tstats count min(_time) as first max(_time) as last from datamodel=Authentication
  where Authentication.user="<UPN>" earliest="<T0>"
  by Authentication.action, Authentication.src, Authentication.app
| rename Authentication.* as *
| eval attacker=if(src="<ATTACKER_IP>","yes","no")
```
Okta: `index=okta user="<UPN>" (eventType=user.session.start OR eventType=app.oauth2.token.grant.refresh_token) earliest="<T0>" | stats count by eventType, outcome.result, client.ipAddress`.

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE user.email == "<UPN>" OR user.name == "<UPN>"
| WHERE event.category == "authentication" OR event.action LIKE "*token*"
| STATS n = COUNT(*), last = MAX(@timestamp) BY event.action, event.outcome, source.ip, source.as.number
| SORT last DESC
```

## 2. Cloud role sessions issued before T0 still in use (AWS)

**KQL (AWSCloudTrail in Sentinel)**
```kql
AWSCloudTrail
| where TimeGenerated > datetime(<T0>)
| where UserIdentityArn has "<ROLE_ARN_NAME>"
| extend IssuedAt = todatetime(SessionCreationDate)
| where IssuedAt < datetime(<T0>)
| summarize Calls=count(), Denied=countif(ErrorCode == "AccessDenied") by SourceIpAddress, EventName
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.arn="*<ROLE_ARN_NAME>*" earliest="<T0>"
| eval issued=strptime('userIdentity.sessionContext.attributes.creationDate',"%Y-%m-%dT%H:%M:%SZ")
| where issued < strptime("<T0>","%Y-%m-%dT%H:%M:%SZ")
| stats count by sourceIPAddress, eventName, errorCode
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE aws.cloudtrail.user_identity.arn LIKE "*<ROLE_ARN_NAME>*"
| WHERE TO_DATETIME(aws.cloudtrail.user_identity.session_context.creation_date) < TO_DATETIME("<T0>")
| STATS calls = COUNT(*) BY source.ip, event.action, aws.cloudtrail.error_code
```
Expected after the deny policy: only `AccessDenied` for old sessions.

## 3. Attacker artifacts the revoke does not remove (input for `credential-reset-action`)

**KQL**
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("User registered security info", "Register device", "Add registered owner to device", "Consent to application", "Add app role assignment grant to user")
| where InitiatedBy has "<UPN>" or TargetResources has "<UPN>"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, AdditionalDetails
```
**SPL**
```spl
(index=azuread OR index=okta) earliest=-30d "<UPN>"
  (operationName IN ("User registered security info","Register device","Consent to application")
   OR eventType IN ("user.mfa.factor.activate","device.enrollment.create","app.oauth2.as.consent.grant"))
| table _time, operationName, eventType, initiatedBy, client.ipAddress, target{}.displayName
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
| WHERE event.action IN ("User registered security info", "Register device", "Consent to application",
    "user.mfa.factor.activate", "device.enrollment.create", "app.oauth2.as.consent.grant")
| WHERE user.email == "<UPN>" OR user.target.email == "<UPN>"
| KEEP @timestamp, event.action, user.name, source.ip, event.outcome
```
