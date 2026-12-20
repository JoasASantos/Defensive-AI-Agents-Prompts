# Leaked credential response query pack

Table and field names are **examples** from default schemas (Microsoft Sentinel / Entra ID / Defender XDR,
Splunk CIM and Okta add-on, Elastic ECS and Okta/Entra integrations). **Validate every field name and index
against your local schema before running.** Replace `<…>`; `<exposure_date>` is ISO 8601 UTC.

## 1. Sign-ins after the exposure date (new IP/ASN/country/device, legacy auth)

**KQL (Sentinel, Entra ID)**
```kql
let users = dynamic(["<upn1>", "<upn2>"]);
let since = datetime(<exposure_date>);
SigninLogs
| where TimeGenerated >= since and UserPrincipalName in~ (users)
| extend country = tostring(LocationDetails.countryOrRegion), deviceId = tostring(DeviceDetail.deviceId),
         compliant = tostring(DeviceDetail.isCompliant)
| summarize successes = countif(ResultType == "0"), failures = countif(ResultType != "0"),
            ips = make_set(IPAddress, 50), countries = make_set(country), apps = make_set(AppDisplayName),
            legacy = countif(ClientAppUsed in~ ("Exchange ActiveSync","IMAP4","POP3","Authenticated SMTP","Other clients")),
            unmanaged = countif(isempty(deviceId) or compliant != "true")
            by UserPrincipalName
```

**SPL (Splunk CIM Authentication)**
```spl
| tstats count(eval(Authentication.action="success")) AS successes count(eval(Authentication.action="failure")) AS failures
    values(Authentication.src) AS src values(Authentication.app) AS apps
    FROM datamodel=Authentication
    WHERE Authentication.user IN ("<user1>","<user2>") earliest="<exposure_date_epoch_or_relative>"
    BY Authentication.user
| iplocation src
```

**ES|QL (Elastic, Okta/Entra integrations)**
```esql
FROM logs-*
| WHERE @timestamp >= TO_DATETIME("<exposure_date>") AND event.category == "authentication"
  AND user.email IN ("<user1>", "<user2>")
| STATS successes = COUNT(CASE(event.outcome == "success", 1, null)),
        failures  = COUNT(CASE(event.outcome == "failure", 1, null)),
        ips = COUNT_DISTINCT(source.ip), countries = VALUES(source.geo.country_iso_code)
  BY user.email
```

## 2. MFA fatigue and token replay

**KQL**
```kql
SigninLogs
| where TimeGenerated >= datetime(<exposure_date>) and UserPrincipalName =~ "<upn>"
| where ResultType in ("500121", "50074", "50158")   // MFA denied/required/challenge; validate codes for your tenant
| summarize prompts = count() by UserPrincipalName, bin(TimeGenerated, 1h)
| where prompts >= 5
```
```kql
// Same session/token used from multiple IPs (replay of stolen cookie)
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= datetime(<exposure_date>) and UserPrincipalName =~ "<upn>"
| summarize ips = dcount(IPAddress), ipset = make_set(IPAddress, 20) by SessionId
| where ips > 1
```

**SPL (Okta)**
```spl
index=okta user="<user>" eventType IN ("user.mfa.okta_verify.deny_push","system.push.send_factor_verify_push") earliest="<exposure_date>"
| bin _time span=1h | stats count BY user, _time, eventType | where count>=5
```

**ES|QL (Okta)**
```esql
FROM logs-okta*
| WHERE @timestamp >= TO_DATETIME("<exposure_date>") AND user.email == "<user>"
  AND okta.event_type IN ("user.mfa.okta_verify.deny_push", "system.push.send_factor_verify_push")
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS prompts = COUNT(*) BY hour | WHERE prompts >= 5
```

## 3. Post-exposure persistence (MFA registration, consent, inbox rules)

**KQL**
```kql
AuditLogs
| where TimeGenerated >= datetime(<exposure_date>)
| where OperationName in ("User registered security info", "Consent to application", "Add app role assignment to service principal",
                          "Update user", "Register device")
| where tostring(InitiatedBy.user.userPrincipalName) =~ "<upn>" or tostring(TargetResources[0].userPrincipalName) =~ "<upn>"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
```
```kql
OfficeActivity
| where TimeGenerated >= datetime(<exposure_date>) and UserId =~ "<upn>"
| where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "UpdateInboxRules")
```

**SPL**
```spl
index=o365 sourcetype="o365:management:activity" UserId="<upn>" earliest="<exposure_date>"
  Operation IN ("New-InboxRule","Set-InboxRule","Set-Mailbox","Consent to application.","User registered security info.")
| table _time Operation ClientIP Parameters{}.Name Parameters{}.Value
```

**ES|QL**
```esql
FROM logs-o365*, logs-azure*
| WHERE @timestamp >= TO_DATETIME("<exposure_date>") AND user.id == "<upn>"
  AND event.action IN ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "Consent to application", "User registered security info")
| KEEP @timestamp, event.action, source.ip, event.outcome
```

## 4. VPN / remote access logins after exposure

**SPL**
```spl
| tstats count values(Authentication.src) AS src FROM datamodel=Authentication
  WHERE Authentication.user="<user>" Authentication.app IN ("*vpn*","*globalprotect*","*anyconnect*") earliest="<exposure_date>"
  BY Authentication.action
```
(Adapt app names to your VPN product; equivalent KQL/ES|QL: filter the auth table on the VPN source.)

## 5. Find the infected device from stealer metadata

**KQL (Defender XDR)**
```kql
DeviceInfo
| where Timestamp > ago(90d)
| where DeviceName has "<stealer_computer_name>" or LoggedOnUsers has "<stealer_os_user>" or PublicIP == "<stealer_ip>"
| summarize arg_max(Timestamp, *) by DeviceId
| project DeviceName, DeviceId, PublicIP, OSPlatform, LoggedOnUsers, OnboardingStatus
```
```kql
DeviceFileEvents
| where Timestamp between (datetime(<capture_date>) - 3d .. datetime(<capture_date>) + 1d)
| where FolderPath has_any ("\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\") and FileName endswith ".exe"
| where DeviceName has "<stealer_computer_name>"
```

**SPL**
```spl
index=edr (host="*<stealer_computer_name>*" OR user="*<stealer_os_user>*" OR src_ip="<stealer_ip>") earliest=-90d
| stats latest(_time) AS last_seen values(user) AS users values(src_ip) AS ips BY host
```

**ES|QL**
```esql
FROM logs-endpoint.events.*
| WHERE @timestamp > NOW() - 90 days
  AND (host.name LIKE "*<stealer_computer_name>*" OR user.name == "<stealer_os_user>" OR host.ip == "<stealer_ip>")
| STATS last_seen = MAX(@timestamp), users = VALUES(user.name) BY host.name
```
No match on corporate telemetry and the IP is residential → likely personal device (BYOD).
