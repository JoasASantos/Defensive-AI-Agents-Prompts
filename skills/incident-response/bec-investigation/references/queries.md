# BEC investigation query pack

Same logic in several dialects. Table, sourcetype and field names are **examples** from common defaults:
Microsoft Sentinel (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`, `OfficeActivity`),
Defender XDR (`CloudAppEvents`, `EmailEvents`), Splunk Add-on for Microsoft Office 365 / Azure AD
(`o365:management:activity`, `azure:aad:signin`), Elastic integrations (`o365.audit`, `azure.signinlogs`).
**Validate every table, field and value against your local schema before running.** Replace `<…>`.
Google Workspace equivalents are listed in §8.

## 1. Victim sign-ins: new ASN / country / user agent

**KQL (Sentinel)**
```kql
let user = "<upn>";
let lookback = 30d;
let baseline = SigninLogs
  | where TimeGenerated between (ago(lookback + 60d) .. ago(lookback))
  | where UserPrincipalName =~ user and ResultType == 0
  | summarize by AutonomousSystemNumber = tostring(AutonomousSystemNumber), Country = tostring(LocationDetails.countryOrRegion);
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(lookback) and UserPrincipalName =~ user
| extend Country = tostring(LocationDetails.countryOrRegion), ASN = tostring(AutonomousSystemNumber)
| join kind=leftanti baseline on $left.ASN == $right.AutonomousSystemNumber
| project TimeGenerated, Type, IPAddress, ASN, Country, AppDisplayName, ClientAppUsed, UserAgent,
          ResultType, AuthenticationRequirement, DeviceDetail, SessionId, ConditionalAccessStatus
| order by TimeGenerated asc
```

**SPL**
```spl
index=<azure> sourcetype="azure:aad:signin" user="<upn>" earliest=-30d
| eval asn='properties.autonomousSystemNumber', country='properties.location.countryOrRegion'
| stats min(_time) AS first max(_time) AS last count values(src_ip) AS ips values(user_agent) AS uas values(app) AS apps BY asn country
| join type=left asn [ search index=<azure> sourcetype="azure:aad:signin" user="<upn>" earliest=-90d latest=-30d
    | eval asn='properties.autonomousSystemNumber' | stats count AS baseline BY asn ]
| where isnull(baseline) | sort first
```

**ES|QL**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 30 days AND user.name == "<upn>"
| STATS first = MIN(@timestamp), last = MAX(@timestamp), n = COUNT(*), ips = VALUES(source.ip),
        uas = VALUES(user_agent.original), apps = VALUES(azure.signinlogs.properties.app_display_name)
    BY source.as.number, source.geo.country_iso_code
| SORT first ASC
```
Compare the result with the user's previous 60–90 days manually if your platform lacks an easy anti-join.

## 2. Session / token replay (AiTM indicator)

**KQL**: same session used from more than one ASN within 1 h
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d) and isnotempty(SessionId)
| summarize asns = make_set(tostring(AutonomousSystemNumber)), ips = make_set(IPAddress), uas = make_set(UserAgent),
            first = min(TimeGenerated), last = max(TimeGenerated) by UserPrincipalName, SessionId
| where array_length(asns) > 1 and last - first < 1h
```
Also hunt API-client user agents on mail endpoints:
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where UserAgent matches regex @"(?i)^(axios|python-requests|node-fetch|go-http-client|okhttp)/"
| summarize n = count(), users = dcount(UserPrincipalName), ips = make_set(IPAddress, 20) by UserAgent, AppDisplayName
```

**SPL**
```spl
index=<azure> sourcetype="azure:aad:signin" earliest=-30d
| eval sid='properties.sessionId', asn='properties.autonomousSystemNumber'
| where isnotnull(sid)
| stats dc(asn) AS asns values(src_ip) AS ips min(_time) AS first max(_time) AS last BY user sid
| where asns>1 AND (last-first)<3600
```

**ES|QL**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 30 days AND azure.signinlogs.properties.session_id IS NOT NULL
| STATS asns = COUNT_DISTINCT(source.as.number), ips = VALUES(source.ip), first = MIN(@timestamp), last = MAX(@timestamp)
    BY user.name, azure.signinlogs.properties.session_id
| WHERE asns > 1 AND DATE_DIFF("minute", first, last) < 60
```

## 3. Inbox rules and forwarding (T1564.008, T1114.003)

Exchange Online operations of interest: `New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules` (rule created from
Outlook clients / APIs), `Set-Mailbox` (`ForwardingSmtpAddress`, `DeliverToMailboxAndForward`),
`Add-MailboxPermission`, `Add-RecipientPermission`, `Set-MailboxFolderPermission`, `Add-MailboxFolderPermission`.

**KQL (Sentinel OfficeActivity)**
```kql
OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "Add-MailboxPermission",
                      "Add-RecipientPermission", "Add-MailboxFolderPermission", "Set-MailboxFolderPermission")
| extend p = tostring(Parameters)
| extend suspicious = p matches regex @"(?i)(RSS|Conversation History|Archive|Junk|DeleteMessage|MarkAsRead|ForwardTo|RedirectTo|ForwardingSmtpAddress)"
                   or p matches regex @"(?i)(invoice|payment|wire|bank|remittance|iban|ach|payroll|w-2|phish|hack|suspicious|security)"
                   or p matches regex @"""Name"":""Name"",""Value"":""[\.\,\;\-_ ]{1,3}"""   // rule named ".", "..", "," etc.
| project TimeGenerated, UserId, Operation, ClientIP, suspicious, Parameters, OfficeObjectId
| order by suspicious desc, TimeGenerated asc
```

**KQL (Defender XDR CloudAppEvents)**
```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| project Timestamp, AccountDisplayName, ActionType, IPAddress, ISP, CountryCode, RawEventData
```

**SPL**
```spl
index=<o365> sourcetype="o365:management:activity" Workload=Exchange earliest=-30d
  Operation IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox","Add-MailboxPermission","Add-RecipientPermission")
| spath path=Parameters{} output=params
| eval p=mvjoin(params," ")
| eval suspicious=if(match(p,"(?i)(RSS|Conversation History|DeleteMessage|MarkAsRead|ForwardTo|RedirectTo|ForwardingSmtpAddress|invoice|payment|wire|bank|phish|hack)"),1,0)
| table _time UserId Operation ClientIP suspicious p | sort - suspicious _time
```

**ES|QL**
```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 30 days
  AND event.action IN ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "Add-MailboxPermission")
| KEEP @timestamp, user.id, event.action, source.ip, o365.audit.Parameters
| SORT @timestamp ASC
```
Tenant-wide sweep: run the same queries without a user filter and group by rule-name length ≤ 2 or by the
suspicious-folder regex.

## 4. OAuth consent and app access (T1528)

**KQL**
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Consent to application", "Add delegated permission grant", "Add app role assignment to service principal", "Add service principal")
| extend actor = tostring(InitiatedBy.user.userPrincipalName), app = tostring(TargetResources[0].displayName),
         appId = tostring(TargetResources[0].id), details = tostring(TargetResources[0].modifiedProperties)
| project TimeGenerated, OperationName, actor, app, appId, details, Result
```

**SPL**
```spl
index=<azure> sourcetype="azure:aad:audit" earliest=-30d
  activityDisplayName IN ("Consent to application","Add delegated permission grant","Add app role assignment to service principal")
| table _time activityDisplayName initiatedBy.user.userPrincipalName targetResources{}.displayName targetResources{}.modifiedProperties{}.newValue
```

**ES|QL**
```esql
FROM logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 30 days
  AND azure.auditlogs.operation_name IN ("Consent to application", "Add delegated permission grant")
| KEEP @timestamp, azure.auditlogs.operation_name, azure.auditlogs.properties.initiated_by.user.userPrincipalName,
       azure.auditlogs.properties.target_resources.0.display_name
```

## 5. Mailbox access by attacker (MailItemsAccessed, T1114.002)

**KQL**
```kql
let attacker_ips = dynamic(["<ip1>", "<ip2>"]);
OfficeActivity
| where TimeGenerated > ago(30d) and Operation == "MailItemsAccessed"
| where MailboxOwnerUPN =~ "<upn>" and ClientIP has_any (attacker_ips)
| extend accessType = tostring(parse_json(OperationProperties)[0].Value)   // "Bind" or "Sync" (verify position in your data)
| summarize events = count(), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated), types = make_set(accessType)
    by ClientIP, ClientInfoString, AppId = tostring(AppId)
```
A `Sync` access type means the client synchronized folders; treat every item in those folders as accessed.
Folder and item details are in the `Folders` field (`FolderItems` with `InternetMessageId`) for `Bind` events.

**SPL**
```spl
index=<o365> sourcetype="o365:management:activity" Operation=MailItemsAccessed MailboxOwnerUPN="<upn>" earliest=-30d
  (ClientIPAddress="<ip1>" OR ClientIPAddress="<ip2>")
| stats count min(_time) AS first max(_time) AS last values(OperationProperties{}.Value) AS access_type BY ClientIPAddress ClientInfoString AppId
```

**ES|QL**
```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 30 days AND event.action == "MailItemsAccessed"
  AND o365.audit.MailboxOwnerUPN == "<upn>" AND source.ip IN ("<ip1>", "<ip2>")
| STATS events = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp) BY source.ip, o365.audit.ClientInfoString
```
If `MailItemsAccessed` is not enabled or retention is exceeded, record it in `gaps` and assume full mailbox exposure
for the attacker's session window.

## 6. Mail sent by the victim during the compromise window

**KQL (Defender XDR EmailEvents)**
```kql
EmailEvents
| where Timestamp between (datetime(<first_malicious_signin>) .. now())
| where SenderFromAddress =~ "<upn>" and EmailDirection in ("Outbound", "Intra-org")
| project Timestamp, RecipientEmailAddress, Subject, EmailDirection, InternetMessageId, AttachmentCount, UrlCount, SenderIPv4
| order by Timestamp asc
```
Deletion of evidence by attacker sessions: `OfficeActivity` operations `SoftDelete`, `HardDelete`, `MoveToDeletedItems`
filtered by attacker `ClientIP`.

**SPL (message trace / mail gateway)**
```spl
index=<mail> sender="<upn>" earliest=<first_malicious_signin_epoch>
| stats count values(subject) AS subjects values(recipient) AS recipients BY direction | sort - count
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<first_malicious_signin>") AND email.from.address == "<upn>"
| STATS n = COUNT(*), subjects = VALUES(email.subject), recipients = VALUES(email.to.address) BY email.direction
```

## 7. Other victims: pivot on attacker infrastructure

**KQL**
```kql
let ips = dynamic(["<ip1>", "<ip2>"]);
let uas = dynamic(["<ua1>"]);
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(30d)
| where IPAddress in (ips) or UserAgent in (uas)
| summarize first = min(TimeGenerated), last = max(TimeGenerated), ok = countif(ResultType == 0) by UserPrincipalName
```
Repeat with the OAuth app ID across `AuditLogs` consents, and with the lure sender / subject / URL across `EmailEvents`
and `UrlClickEvents`.

## 8. Google Workspace equivalents (examples)
- Sign-ins: Login audit (`login_success`, `suspicious_login`, IP, `login_type`), plus OAuth token audit (`authorize`, app name, scopes).
- Mail rules / forwarding: Admin and Gmail settings audit events for filters and auto-forwarding (`email_forwarding_change`, `create_email_filter`-style events; verify names in your export).
- Mail access: Gmail log events in BigQuery export or Email Log Search for sent mail.
- Validate event names against your Workspace audit export; they differ between the Admin console, the Reports API and BigQuery.

## 9. Sigma
Mail-platform audit logs vary widely across Sigma backends. If you maintain Sigma, write a rule on your
normalized audit table for: rule creation with forward/redirect/delete actions or name length ≤ 2, and
mailbox forwarding to external SMTP. Convert and test per backend.
