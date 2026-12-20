# Phishing triage query pack

Field and table names are **examples** (Microsoft Defender for Office 365 / Sentinel, Splunk CIM `Email` and
`Web` data models, Elastic ECS). **Validate against your local schema before running.** Replace `<…>`.

## 1. Delivery scope: who received it (14 days)

**KQL (Defender XDR)**
```kql
EmailEvents
| where Timestamp > ago(14d)
| where SenderFromAddress =~ "<sender>" or SenderMailFromAddress =~ "<return_path>"
     or SenderIPv4 == "<sender_ip>" or Subject has "<distinctive subject fragment>"
     or NetworkMessageId in (EmailUrlInfo | where UrlDomain == "<url_domain>" | project NetworkMessageId)
     or NetworkMessageId in (EmailAttachmentInfo | where SHA256 == "<sha256>" | project NetworkMessageId)
| project Timestamp, NetworkMessageId, InternetMessageId, RecipientEmailAddress, SenderFromAddress,
          Subject, DeliveryAction, DeliveryLocation, LatestDeliveryAction = column_ifexists("LatestDeliveryAction", "")
| summarize recipients = dcount(RecipientEmailAddress), delivered = dcountif(RecipientEmailAddress, DeliveryAction == "Delivered"),
            list = make_set(RecipientEmailAddress, 500) by Subject, SenderFromAddress
```

**SPL (Email data model)**
```spl
| tstats count values(All_Email.recipient) AS recipients values(All_Email.action) AS actions
  FROM datamodel=Email WHERE earliest=-14d
  (All_Email.src_user="<sender>" OR All_Email.src="<sender_ip>" OR All_Email.subject="*<fragment>*")
  BY All_Email.subject All_Email.src_user
```

**ES|QL**
```esql
FROM logs-email*
| WHERE @timestamp > NOW() - 14 days
  AND (email.from.address == "<sender>" OR source.ip == "<sender_ip>" OR email.subject LIKE "*<fragment>*")
| STATS recipients = COUNT_DISTINCT(email.to.address), list = VALUES(email.to.address) BY email.subject, email.from.address
```

## 2. Clicks: who reached the URL (since first delivery, default 72 h)

**KQL (Safe Links clicks + endpoint network)**
```kql
let d = "<url_domain>";
union
 (UrlClickEvents | where Timestamp > ago(3d) and Url has d
   | project Timestamp, User = AccountUpn, Url, ActionType, IsClickedThrough, Source = "click"),
 (DeviceNetworkEvents | where Timestamp > ago(3d) and RemoteUrl has d
   | project Timestamp, User = InitiatingProcessAccountName, Url = RemoteUrl, ActionType, Device = DeviceName, Source = "endpoint")
| order by Timestamp asc
```

**SPL (Web data model / proxy)**
```spl
| tstats count min(_time) AS first max(_time) AS last values(Web.http_method) AS methods values(Web.status) AS status
  FROM datamodel=Web WHERE Web.url="*<url_domain>*" earliest=-72h BY Web.user Web.src
| convert ctime(first) ctime(last)
```
A `POST` to the landing domain is a strong indicator of credential submission.

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 72 hours AND (url.domain == "<url_domain>" OR dns.question.name == "<url_domain>")
| STATS first = MIN(@timestamp), hits = COUNT(*), methods = VALUES(http.request.method) BY user.name, source.ip, host.name
```

## 3. Attachment written or executed on endpoints

**KQL**
```kql
DeviceFileEvents
| where Timestamp > ago(14d) and (SHA256 == "<sha256>" or FileName =~ "<attachment name>")
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName
| join kind=leftouter (DeviceProcessEvents | where Timestamp > ago(14d)
    | where SHA256 == "<sha256>" or ProcessCommandLine has "<attachment name>"
    | project ExecTime = Timestamp, DeviceName, ProcessCommandLine) on DeviceName
```

**SPL**
```spl
index=* earliest=-14d (file_hash="<sha256>" OR file_name="<attachment name>" OR process="*<attachment name>*")
| stats min(_time) AS first values(process) AS processes values(file_path) AS paths BY dest user
```

**EQL (Elastic): opened from mail client then child process**
```eql
sequence by host.id with maxspan=5m
  [file where event.type == "creation" and file.name : "<attachment name>"]
  [process where process.args : "*<attachment name>*" or process.parent.name : ("outlook.exe", "olk.exe")]
```

## 4. Replies to attacker (BEC)

**KQL**
```kql
EmailEvents
| where Timestamp > ago(14d) and EmailDirection == "Outbound"
| where RecipientEmailAddress in~ ("<sender>", "<reply_to>")
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject
```

**SPL**
```spl
| tstats count FROM datamodel=Email WHERE earliest=-14d (All_Email.recipient="<sender>" OR All_Email.recipient="<reply_to>")
  BY All_Email.src_user All_Email.subject
```

## 5. Post-click sign-ins for exposed users (72 h)

**KQL (Entra ID)**
```kql
SigninLogs
| where TimeGenerated > ago(3d) and UserPrincipalName in~ (<"user1","user2">)
| where ResultType == "0"
| summarize first = min(TimeGenerated), ips = make_set(IPAddress), asn = make_set(AutonomousSystemNumber),
            apps = make_set(AppDisplayName), ua = make_set(UserAgent, 10) by UserPrincipalName
```
Look for a success from a new ASN within minutes of the click (AiTM session replay).

**SPL**
```spl
| tstats values(Authentication.src) AS ips values(Authentication.app) AS apps FROM datamodel=Authentication
  WHERE Authentication.action=success Authentication.user IN (<user1>, <user2>) earliest=-72h BY Authentication.user
```

## 6. New inbox rules on exposed users

**KQL (Office activity)**
```kql
OfficeActivity
| where TimeGenerated > ago(7d) and Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox")
| where UserId in~ (<"user1","user2">)
| project TimeGenerated, UserId, Operation, Parameters, ClientIP
```

## 7. Sigma: inbound mail with HTML-smuggling style attachment (template)
```yaml
title: Inbound Email With High-Risk Attachment Type
status: experimental
logsource:
  category: email   # map to your mail gateway logs
detection:
  selection:
    direction: inbound
    attachment_name|endswith: ['.html', '.htm', '.shtml', '.svg', '.iso', '.img', '.vhd', '.vhdx', '.one', '.lnk']
  condition: selection
falsepositives:
  - Legitimate HTML reports from internal systems or partners
level: medium
tags:
  - attack.initial-access
  - attack.t1566.001
```
(Sigma has no standard `email` category: adjust `logsource` and field names to your backend mapping.)
