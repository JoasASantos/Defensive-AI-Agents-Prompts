# Email purge: dry-run, reconciliation and verification queries

> **Validate field names** against your schema before running; mail telemetry differs between Defender,
> gateway logs (Proofpoint, Mimecast, Cisco) and Google Workspace exports. Placeholders: `<MSGID>`,
> `<SENDER>`, `<SUBJECT>`, `<SHA256>`, `<START>`, `<T0>` (purge time, UTC).

## 1. Dry run: deliveries matching the criteria

**KQL (Defender XDR advanced hunting)**
```kql
EmailEvents
| where Timestamp > datetime(<START>)
| where InternetMessageId == "<MSGID>"
     or (SenderFromAddress =~ "<SENDER>" and Subject == "<SUBJECT>")
     or NetworkMessageId in ((EmailAttachmentInfo | where Timestamp > datetime(<START>) and SHA256 == "<SHA256>" | project NetworkMessageId))
| summarize Messages=count(), Mailboxes=dcount(RecipientEmailAddress), Senders=dcount(SenderFromAddress),
            Subjects=dcount(Subject), First=min(Timestamp), Last=max(Timestamp) by DeliveryLocation, DeliveryAction
```
Sample: replace the `summarize` with `| take 10 | project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, InternetMessageId, LatestDeliveryLocation`.

**SPL (CIM Email datamodel / gateway logs)**
```spl
| tstats count dc(All_Email.recipient) as mailboxes dc(All_Email.src_user) as senders dc(All_Email.subject) as subjects
  min(_time) as first max(_time) as last
  from datamodel=Email where (All_Email.message_id="<MSGID>" OR (All_Email.src_user="<SENDER>" All_Email.subject="<SUBJECT>"))
  earliest="<START>" by All_Email.action
```

**ES|QL (ECS email fields)**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<START>")
| WHERE email.message_id == "<MSGID>" OR (email.from.address == "<SENDER>" AND email.subject == "<SUBJECT>")
     OR email.attachments.file.hash.sha256 == "<SHA256>"
| STATS messages = COUNT(*), mailboxes = COUNT_DISTINCT(email.to.address), senders = COUNT_DISTINCT(email.from.address),
        subjects = COUNT_DISTINCT(email.subject) BY event.dataset
```

## 2. Reconcile with the gateway (count difference > 20% = investigate)
Compare dry-run mailbox count with gateway delivery logs for the same sender/Message-ID (Proofpoint
`message_delivered`, Mimecast `Receipt` logs, Exchange message trace `Get-MessageTraceV2` /
`Get-MessageTrace -MessageId`).

## 3. Forwards and replies (copies outside the purge scope)
**KQL**
```kql
EmailEvents
| where Timestamp > datetime(<START>) and EmailDirection in ("Intra-org", "Outbound")
| where Subject has "<SUBJECT>"
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, EmailDirection
```
Outbound copies cannot be purged: notify the external recipients' security contacts.

## 4. Verification after T0
**KQL**
```kql
EmailPostDeliveryEvents
| where Timestamp > datetime(<T0>) and InternetMessageId == "<MSGID>"
| summarize Actions=count() by Action, ActionResult, DeliveryLocation
```
Then re-run the dry-run query: `LatestDeliveryLocation` should be `Deleted items` / `Quarantine` / `Dropped`
for all copies; any `Inbox` / `Junk folder` copy is remaining.
For SPL/ES|QL, re-run §1 against the platform's post-remediation status fields or use the vendor job report.
