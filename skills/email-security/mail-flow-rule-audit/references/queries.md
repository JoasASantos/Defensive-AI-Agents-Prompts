# Mail flow audit query pack

Table and field names are **examples** (Sentinel/Defender XDR, Splunk with O365 add-on, Elastic with the
M365 integration). **Validate every field name and index against your local schema before running.**

## 1. Admin changes to transport rules, connectors, allow lists, forwarding policy (90 d)

**KQL (Sentinel `OfficeActivity`)**
```kql
OfficeActivity
| where TimeGenerated > ago(90d)
| where Operation in~ ("New-TransportRule","Set-TransportRule","Enable-TransportRule","Remove-TransportRule",
    "New-InboundConnector","Set-InboundConnector","New-OutboundConnector","Set-OutboundConnector",
    "Set-HostedContentFilterPolicy","Set-HostedConnectionFilterPolicy","New-TenantAllowBlockListItems",
    "Set-HostedOutboundSpamFilterPolicy","Set-RemoteDomain","New-JournalRule","Set-Mailbox")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
| order by TimeGenerated desc
```

**SPL (Splunk Add-on for Microsoft Office 365)**
```spl
index=o365 sourcetype="o365:management:activity" Workload=Exchange earliest=-90d
  Operation IN ("New-TransportRule","Set-TransportRule","New-InboundConnector","Set-InboundConnector",
  "Set-HostedContentFilterPolicy","Set-HostedConnectionFilterPolicy","New-TenantAllowBlockListItems",
  "Set-HostedOutboundSpamFilterPolicy","Set-RemoteDomain","Set-Mailbox")
| table _time UserId ClientIP Operation Parameters{}.Name Parameters{}.Value
```

**ES|QL**
```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 90 days AND event.provider == "Exchange"
| WHERE event.action IN ("New-TransportRule","Set-TransportRule","New-InboundConnector","Set-InboundConnector",
    "Set-HostedContentFilterPolicy","New-TenantAllowBlockListItems","Set-RemoteDomain","Set-Mailbox")
| KEEP @timestamp, user.id, source.ip, event.action, o365.audit.Parameters
| SORT @timestamp DESC
```

## 2. Mailbox forwarding and forwarding/redirect inbox rules created (30 d)

**KQL**
```kql
OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in~ ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox")
| where Parameters has_any ("ForwardTo","RedirectTo","ForwardAsAttachmentTo","ForwardingSmtpAddress","ForwardingAddress")
| project TimeGenerated, UserId, ClientIP, Operation, Parameters
```

**SPL**
```spl
index=o365 earliest=-30d Operation IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox")
  ("ForwardTo" OR "RedirectTo" OR "ForwardAsAttachmentTo" OR "ForwardingSmtpAddress")
| table _time UserId ClientIP Operation Parameters{}.Name Parameters{}.Value
```

**ES|QL**
```esql
FROM logs-o365.audit-*
| WHERE @timestamp > NOW() - 30 days AND event.action IN ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox")
| WHERE o365.audit.Parameters LIKE "*Forward*" OR o365.audit.Parameters LIKE "*RedirectTo*"
| KEEP @timestamp, user.id, source.ip, event.action, o365.audit.Parameters
```

## 3. Messages delivered because of an override/allow (bypass usage, 30 d)

**KQL (Defender XDR)**
```kql
EmailEvents
| where Timestamp > ago(30d)
| where isnotempty(OrgLevelPolicy) or isnotempty(UserLevelPolicy) or OrgLevelAction == "Allow" or UserLevelAction == "Allow"
| summarize msgs=count(), phish_threats=countif(ThreatTypes has "Phish") by OrgLevelPolicy, UserLevelPolicy, SenderFromDomain
| order by phish_threats desc, msgs desc
```

**SPL**
```spl
index=email earliest=-30d (scl=-1 OR policy_action=allow OR override=*)
| stats count AS msgs count(eval(threat_type="phish")) AS phish BY policy_name src_user_domain
| sort - phish
```

**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days AND (email.policy.action == "allow" OR email.scl == -1)
| STATS msgs = COUNT(*) BY email.policy.name, email.from.domain
| SORT msgs DESC
```
(`email.policy.*` and `email.scl` are illustrative; map to your gateway fields.)

## 4. Reported phish that were delivered via an allow/bypass (exploitation evidence)
Join user-reported submissions (`email.search` / reported-message table) with query 3 on `NetworkMessageId`
or `Message-ID`.
