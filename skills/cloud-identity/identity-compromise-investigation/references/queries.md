# Identity compromise query pack

Same logic in several dialects. Table and field names are **examples** from common default schemas
(Microsoft Sentinel / Entra diagnostic tables, Splunk with the Microsoft/Okta add-ons, Elastic ECS with the
Azure/Okta/Google Workspace integrations). **Validate every table, index and field against your local schema
before running.** Replace `<…>` placeholders. Times are UTC.

## 1. Sign-in baseline vs suspect window (workflow steps 2–3)

**KQL (Sentinel: interactive + non-interactive)**
```kql
let user = "<upn>";
let suspectStart = datetime(<T0 - 48h>);
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d) and UserPrincipalName =~ user
| extend Period = iff(TimeGenerated >= suspectStart, "suspect", "baseline"),
         DeviceId = tostring(parse_json(DeviceDetail).deviceId),
         Country = tostring(parse_json(LocationDetails).countryOrRegion)
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated),
            Results=make_set(ResultType), Apps=make_set(AppDisplayName)
            by Period, IPAddress, AutonomousSystemNumber, Country, DeviceId, UserAgent, ClientAppUsed
| order by Period desc, First asc
```
Then flag suspect rows whose `AutonomousSystemNumber`, `Country`, `DeviceId` or `UserAgent` never appears in baseline.

**SPL**
```spl
index=<azuread> sourcetype IN ("azure:monitor:aad","ms:aad:signin") user="<upn>" earliest=-30d
| eval period=if(_time>=strptime("<T0-48h>","%Y-%m-%dT%H:%M:%SZ"),"suspect","baseline")
| eval device_id=coalesce('properties.deviceDetail.deviceId','deviceDetail.deviceId')
| stats count min(_time) AS first max(_time) AS last values(status.errorCode) AS results
        values(appDisplayName) AS apps BY period src_ip properties.autonomousSystemNumber location.countryOrRegion device_id http_user_agent
| convert ctime(first) ctime(last)
```

**ES|QL (Elastic Azure sign-in integration)**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 30 days AND user.name == "<upn>"
| EVAL period = CASE(@timestamp >= TO_DATETIME("<T0-48h>"), "suspect", "baseline")
| STATS n = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp)
    BY period, source.ip, source.as.number, source.geo.country_iso_code,
       azure.signinlogs.properties.device_detail.device_id, user_agent.original
| SORT period DESC, first ASC
```

## 2. AiTM: same session reused from different IPs/ASNs

**KQL**
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(14d) and ResultType == 0
| where isnotempty(SessionId)
| summarize IPs=make_set(IPAddress), ASNs=make_set(AutonomousSystemNumber),
            Countries=make_set(tostring(parse_json(LocationDetails).countryOrRegion)),
            UAs=make_set(UserAgent), First=min(TimeGenerated), Last=max(TimeGenerated)
            by UserPrincipalName, SessionId
| where array_length(ASNs) > 1
| order by First desc
```
Expect benign hits from users switching Wi-Fi → mobile (two ISP/mobile ASNs, same country, same UA). Prioritize
pairs where one ASN is hosting/VPS and UA or country changes.

**KQL: MFA-satisfied sign-in to OfficeHome from non-corporate ASN without device ID**
```kql
SigninLogs
| where TimeGenerated > ago(14d) and ResultType == 0
| where AppDisplayName in ("OfficeHome", "Office 365", "Microsoft Office") 
| extend DeviceId = tostring(parse_json(DeviceDetail).deviceId)
| where isempty(DeviceId)
| where AuthenticationRequirement == "multiFactorAuthentication"
| where AutonomousSystemNumber !in (<corporate ASNs>)
| project TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber, UserAgent, SessionId, CorrelationId
```

**SPL**
```spl
index=<azuread> sourcetype IN ("azure:monitor:aad","ms:aad:signin") status.errorCode=0 earliest=-14d
| eval sid=coalesce('properties.sessionId', sessionId)
| where isnotnull(sid)
| stats dc(properties.autonomousSystemNumber) AS asns values(src_ip) AS ips values(location.countryOrRegion) AS countries
        values(http_user_agent) AS uas min(_time) AS first BY user sid
| where asns>1
```

**ES|QL**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 14 days AND azure.signinlogs.properties.status.error_code == 0
| WHERE azure.signinlogs.properties.session_id IS NOT NULL
| STATS asns = COUNT_DISTINCT(source.as.number), ips = VALUES(source.ip), uas = VALUES(user_agent.original)
    BY user.name, azure.signinlogs.properties.session_id
| WHERE asns > 1
```

## 3. MFA fatigue / push bombing

**KQL (Entra: MFA denied/timeouts then success)**
```kql
SigninLogs
| where TimeGenerated > ago(7d) and UserPrincipalName =~ "<upn>"
| where ResultType in (50074, 50076, 500121, 50158) or ResultType == 0
| extend Outcome = iff(ResultType == 0, "success", "mfa_challenge_or_fail")
| summarize Fails=countif(Outcome != "success"), Success=countif(Outcome=="success"),
            IPs=make_set(IPAddress) by bin(TimeGenerated, 10m)
| where Fails >= 5
```
`500121` = strong authentication failed (includes push denied/timeout). Detailed denial reasons live in
`AuthenticationDetails` (`"MFA denied; user declined the authentication"`, `"MFA denied; user did not respond"`).

**SPL (Okta System Log)**
```spl
index=<okta> eventType="system.push.send_factor_verify_push" actor.alternateId="<login>" earliest=-7d
| bin _time span=10m | stats count AS pushes BY _time actor.alternateId client.ipAddress
| where pushes>=5
| join type=left actor.alternateId [ search index=<okta> eventType="user.authentication.auth_via_mfa" outcome.result=SUCCESS
    | stats min(_time) AS first_success BY actor.alternateId ]
```
Also search `eventType="user.mfa.okta_verify.deny_push"` (user explicitly denied; Okta may report the fraud).

**ES|QL (Okta integration)**
```esql
FROM logs-okta.system-*
| WHERE @timestamp > NOW() - 7 days AND okta.event_type == "system.push.send_factor_verify_push"
| EVAL bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS pushes = COUNT(*) BY okta.actor.alternate_id, bucket
| WHERE pushes >= 5
```

## 4. Password spray (tenant-wide)

**KQL**
```kql
SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType in (50126, 50034, 50053, 50055, 50057) or ResultType == 0 or ResultType in (50074, 50076)
| summarize Users=dcount(UserPrincipalName),
            Failures=countif(ResultType in (50126, 50034, 50053)),
            PasswordOK=make_set_if(UserPrincipalName, ResultType in (0, 50074, 50076)),
            Attempts=count() by IPAddress, AutonomousSystemNumber
| where Users >= 10 and Attempts / Users <= 3
| order by Users desc
```
`PasswordOK` = users whose password was correct (success or MFA required). Treat each as compromised password.

**SPL (Windows DC: 4625 / 4771)**
```spl
index=<wineventlog> (EventCode=4625 Status=0xC000006A) OR (EventCode=4625 Sub_Status=0xC000006A) OR (EventCode=4771 Failure_Code=0x18) earliest=-24h
| stats dc(user) AS users count AS attempts values(user) AS sample_users BY src_ip
| eval per_user=attempts/users | where users>=10 AND per_user<=3
```

**ES|QL**
```esql
FROM logs-system.security-*, logs-windows.forwarded-*
| WHERE @timestamp > NOW() - 1 day AND event.code IN ("4625", "4771")
| STATS users = COUNT_DISTINCT(user.name), attempts = COUNT(*) BY source.ip
| EVAL per_user = attempts / users
| WHERE users >= 10 AND per_user <= 3
```

## 5. Legacy authentication

**KQL**
```kql
SigninLogs
| where TimeGenerated > ago(30d) and ResultType == 0
| where ClientAppUsed in ("IMAP4", "POP3", "Authenticated SMTP", "Exchange ActiveSync", "Exchange Web Services",
        "Other clients", "MAPI Over HTTP", "Offline Address Book", "AutoDiscover", "Exchange Online PowerShell")
| summarize count(), IPs=make_set(IPAddress) by UserPrincipalName, ClientAppUsed
```
Note: "Exchange ActiveSync" and "Exchange Web Services" may be modern auth; check `AuthenticationProtocol`/conditional
access result before scoring.

## 6. Persistence: MFA registration, consent, roles (AuditLogs)

**KQL**
```kql
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName in ("User registered security info", "User changed default security info",
        "Admin registered security info", "Register device", "Add registered owner to device",
        "Consent to application", "Add delegated permission grant", "Add app role assignment to service principal",
        "Add member to role", "Add eligible member to role", "Add member to group", "Reset password (by admin)",
        "Update user")
| extend Target = tostring(TargetResources[0].userPrincipalName),
         Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         ActorIP = tostring(InitiatedBy.user.ipAddress)
| where Target =~ "<upn>" or Actor =~ "<upn>"
| project TimeGenerated, OperationName, Actor, ActorIP, Target, Result, TargetResources
```

**KQL (Exchange inbox rules via OfficeActivity)**
```kql
OfficeActivity
| where TimeGenerated > ago(14d) and UserId =~ "<upn>"
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "Add-MailboxPermission")
| project TimeGenerated, Operation, ClientIP, Parameters
```
Look in `Parameters` for `DeleteMessage`, `MoveToFolder` (RSS Feeds, Archive, Conversation History),
`MarkAsRead`, `ForwardTo`, `RedirectTo`, `ForwardingSmtpAddress`, and keyword lists.

**SPL**
```spl
index=<o365> Workload=Exchange Operation IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox") UserId="<upn>" earliest=-14d
| table _time Operation ClientIP Parameters{}.Name Parameters{}.Value
```

**ES|QL**
```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 14 days AND user.id == "<upn>"
  AND event.action IN ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| KEEP @timestamp, event.action, source.ip, o365.audit.Parameters
```

## 7. Okta System Log (API / console filter notes)

Filter expressions for the System Log UI or `/api/v1/logs?filter=`:
```
actor.alternateId eq "<login>" and eventType sw "user.session"
eventType eq "user.mfa.factor.activate" and target.alternateId eq "<login>"
eventType eq "user.account.update_password" or eventType eq "user.account.reset_password"
eventType eq "security.threat.detected"
eventType eq "user.session.start" and outcome.result eq "FAILURE" and outcome.reason eq "INVALID_CREDENTIALS"
```
Correlate on `authenticationContext.externalSessionId` (same value from different `client.ipAddress` /
`securityContext.asNumber` = session reuse) and `debugContext.debugData.behaviors` (New Geo-Location, New Device,
New IP, Velocity).

## 8. Google Workspace (Admin console Investigation tool / Reports API `login` application)

- Events: `login_success`, `login_failure`, `login_challenge`, `login_verification`, `suspicious_login`,
  `suspicious_login_less_secure_app`, `suspicious_programmatic_login`, `account_disabled_password_leak`,
  `2sv_enroll`, `2sv_disable`, `recovery_email_edit`, `recovery_phone_edit`, `password_edit`, `gov_attack_warning`.
- Token/OAuth (`token` application): `authorize` events with `app_name`, `client_id`, `scope`.
- Gmail settings (`user_accounts` / admin audit): forwarding and filter changes.
Elastic: `FROM logs-google_workspace.login-* | WHERE event.action IN ("suspicious_login", "2sv_disable")`.

## 9. Active Directory event IDs

| Event | Meaning | Use |
|---|---|---|
| 4624 | Successful logon (check `LogonType` 3 network, 10 RemoteInteractive) | New source workstation/IP for the user |
| 4625 | Failed logon (`Status`/`SubStatus` 0xC000006A bad password, 0xC0000064 no such user, 0xC0000234 locked) | Spray/brute force |
| 4771 | Kerberos pre-auth failed (`0x18` bad password) | Spray against DCs (no 4625 on DC for Kerberos) |
| 4776 | NTLM credential validation (`0xC000006A`) | NTLM spray, legacy apps |
| 4740 | Account locked out | Spray side-effect |
| 4723 / 4724 | Password change / reset | Attacker reset or admin action |
| 4728 / 4732 / 4756 | Member added to global / local / universal security group | Privilege escalation |

## 10. Sigma (detection candidate: MFA push flood followed by approval, Okta)

```yaml
title: Okta MFA Push Flood
id: b48ff167-7b31-4be2-b3b0-2532cc90335b
status: experimental
description: Five or more Okta Verify push challenges to one user within 10 minutes (MFA fatigue)
references:
  - https://attack.mitre.org/techniques/T1621/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.credential-access
  - attack.t1621
logsource:
  product: okta
  service: okta
detection:
  selection:
    eventtype: system.push.send_factor_verify_push
  condition: selection | count() by actor.alternateid > 4
  timeframe: 10m
falsepositives:
  - User repeatedly retrying sign-in on a flaky network
level: medium
```
The aggregation syntax above is Sigma v1 legacy; on Sigma v2 express it as a correlation rule (`type: event_count`,
`group-by: actor.alternateid`, `timespan: 10m`, `condition: gte 5`).
