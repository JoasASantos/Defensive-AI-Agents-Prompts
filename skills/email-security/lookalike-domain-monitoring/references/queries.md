# Lookalike domain internal-contact query pack

Table and field names are **examples** (Sentinel/Defender XDR, Splunk CIM, Elastic ECS). **Validate every
field name and index against your local schema before running.** Replace the domain list.

## 1. DNS resolutions of candidate domains (30 d)

**KQL (Defender XDR `DeviceNetworkEvents` / Sentinel `DnsEvents`)**
```kql
let lookalikes = dynamic(["c0rp-login.example","corpbank-support.example"]);
DnsEvents
| where TimeGenerated > ago(30d)
| where Name has_any (lookalikes)
| summarize queries=count(), clients=dcount(ClientIP), first=min(TimeGenerated), last=max(TimeGenerated) by Name
```

**SPL**
```spl
| tstats count dc(DNS.src) AS clients min(_time) AS first max(_time) AS last from datamodel=Network_Resolution
  where DNS.query IN ("*c0rp-login.example","*corpbank-support.example") earliest=-30d by DNS.query
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND dns.question.name IS NOT NULL
| WHERE dns.question.registered_domain IN ("c0rp-login.example","corpbank-support.example")
| STATS queries = COUNT(*), clients = COUNT_DISTINCT(source.ip) BY dns.question.name
```

## 2. Web access and credential submission (POST) via proxy (30 d)

**KQL (Sentinel CommonSecurityLog / proxy)**
```kql
let lookalikes = dynamic(["c0rp-login.example","corpbank-support.example"]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationHostName has_any (lookalikes) or RequestURL has_any (lookalikes)
| summarize hits=count(), posts=countif(RequestMethod == "POST"), users=make_set(SourceUserName, 50) by DestinationHostName
```

**SPL**
```spl
| tstats count AS hits values(Web.user) AS users from datamodel=Web
  where Web.url_domain IN ("*c0rp-login.example","*corpbank-support.example") earliest=-30d by Web.url_domain Web.http_method
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND url.domain IN ("c0rp-login.example","corpbank-support.example")
| STATS hits = COUNT(*), users = COUNT_DISTINCT(user.name) BY url.domain, http.request.method
```

## 3. Mail from/to the domains or containing their URLs (30 d)

**KQL**
```kql
let lookalikes = dynamic(["c0rp-login.example","corpbank-support.example"]);
union
 (EmailEvents | where Timestamp > ago(30d) | where SenderFromDomain in~ (lookalikes) or RecipientEmailAddress has_any (lookalikes)
   | project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, EmailDirection, DeliveryAction),
 (EmailUrlInfo | where Timestamp > ago(30d) | where UrlDomain in~ (lookalikes) | project Timestamp, NetworkMessageId, Url)
```

**SPL**
```spl
index=email earliest=-30d (src_user_domain IN ("c0rp-login.example","corpbank-support.example")
  OR recipient_domain IN ("c0rp-login.example","corpbank-support.example") OR url="*c0rp-login.example*")
| table _time message_id src_user recipient subject direction action
```

**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days
| WHERE email.from.address LIKE "*@c0rp-login.example" OR email.to.address LIKE "*@c0rp-login.example"
| KEEP @timestamp, email.message_id, email.from.address, email.to.address, email.subject, event.action
```

## 4. Outbound replies to a supplier lookalike (BEC signal)
Filter query 3 to `EmailDirection == "Outbound"` and to finance/AP mailboxes; any hit → `bec-investigation`.
