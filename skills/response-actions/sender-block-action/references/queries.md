# Sender block: prevalence and verification queries

> **Validate field names** against your schema before running: mail tables differ by connector and version
> (Defender `EmailEvents`, Splunk `Email` data model, ECS `email.*`). Replace `<SENDER>`, `<DOMAIN>`, `<T0>`
> (block time, UTC).

## 1. Prevalence: legitimate history before blocking (30 days inbound, 90 days outbound)

**KQL (Defender for Office 365 / Sentinel)**
```kql
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromDomain =~ "<DOMAIN>" or SenderMailFromDomain =~ "<DOMAIN>"
| summarize Messages=count(), Recipients=dcount(RecipientEmailAddress),
            Delivered=countif(DeliveryAction == "Delivered"), Senders=make_set(SenderFromAddress, 20)
            by EmailDirection
```
Outbound relationship check:
```kql
EmailEvents
| where Timestamp > ago(90d) and EmailDirection == "Outbound"
| where RecipientEmailAddress endswith "@<DOMAIN>"
| summarize Messages=count(), InternalSenders=dcount(SenderFromAddress)
```

**SPL (CIM Email)**
```spl
| tstats count dc(All_Email.recipient) as recipients from datamodel=Email
  where (All_Email.src_user="*@<DOMAIN>" OR All_Email.recipient="*@<DOMAIN>") earliest=-90d
  by All_Email.src_user, All_Email.action
| rename All_Email.* as *
```

**ES|QL (ECS)**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days
| WHERE email.from.address LIKE "*@<DOMAIN>" OR email.sender.address LIKE "*@<DOMAIN>"
| STATS messages = COUNT(*), recipients = COUNT_DISTINCT(email.to.address) BY email.direction, event.action
```

## 2. Verification: nothing delivered after T0

**KQL**
```kql
EmailEvents
| where Timestamp > datetime(<T0>)
| where SenderFromAddress =~ "<SENDER>" or SenderFromDomain =~ "<DOMAIN>"
| summarize count() by DeliveryAction, DeliveryLocation, OrgLevelAction, OrgLevelPolicy
```
Expected: `DeliveryAction` in (`Blocked`, `Junked`) or `DeliveryLocation == "Quarantine"`; `OrgLevelPolicy`
shows the tenant block entry. Any `Delivered` to Inbox → precedence problem.

**SPL**
```spl
index=email (src_user="<SENDER>" OR src_user="*@<DOMAIN>") earliest="<T0>"
| stats count by action, disposition, policy
```

**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE email.from.address == "<SENDER>" OR email.from.address LIKE "*@<DOMAIN>"
| STATS count = COUNT(*) BY event.action, event.outcome
```
