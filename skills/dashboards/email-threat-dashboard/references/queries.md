# Email Threat Dashboard: Query Pack

> **Validate field names against your schema before use.** These queries assume the following sources:
> - KQL: Microsoft Defender XDR / Sentinel tables (`EmailEvents`, `EmailPostDeliveryEvents`, `UrlClickEvents`, `EmailAttachmentInfo`)
> - SPL: a generic gateway index (`index=email`, CIM Email data model fields `src_user`, `recipient`, `action`, `signature`) plus a cases lookup
> - ES|QL: ECS email fields (`email.from.address`, `email.to.address`, `email.message_id`, `email.attachments.file.extension`) in `logs-email-*`
> - DMARC: an index or table `dmarc_rua` with columns `report_date, header_from, source_ip, spf_aligned, dkim_aligned, dmarc_result, disposition, count`
> Run §0 first. Simulation traffic is excluded with `<sim_filter>`. Times are UTC.

## §0 Field validation

**KQL**
```kql
union EmailEvents, EmailPostDeliveryEvents, UrlClickEvents | where Timestamp > ago(1d) | summarize count() by $table
EmailEvents | getschema | where ColumnName in ("NetworkMessageId","ThreatTypes","DeliveryAction","LatestDeliveryLocation","AuthenticationDetails","RecipientEmailAddress")
```
**SPL**
```spl
index=email earliest=-1d | fieldsummary | search field IN (message_id recipient src_user action signature file_name) | table field count distinct_count
```
**ES|QL**
```esql
FROM logs-email-* | WHERE @timestamp > NOW() - 1 day | KEEP email.*, event.action, event.outcome | LIMIT 5
```

## §1 Detection funnel and malicious delivered (P1, P2)

**KQL**
```kql
let win = 30d;
let mal = EmailEvents | where Timestamp > ago(win)
  | where ThreatTypes has_any ("Phish","Malware") // add BEC/impersonation per DetectionMethods
  | where not(<sim_filter>);
let removed = EmailPostDeliveryEvents | where Timestamp > ago(win)
  | where ActionType in ("Phish ZAP","Malware ZAP","Manual Remediation") and ActionResult == "Success"
  | distinct NetworkMessageId, RecipientEmailAddress, ActionType;
mal
| join kind=leftouter removed on NetworkMessageId, RecipientEmailAddress
| summarize blocked = dcountif(NetworkMessageId, DeliveryAction == "Blocked"),
            delivered = dcountif(NetworkMessageId, DeliveryAction == "Delivered"),
            removed_auto = dcountif(NetworkMessageId, ActionType endswith "ZAP"),
            removed_soc = dcountif(NetworkMessageId, ActionType == "Manual Remediation"),
            still_inbox = dcountif(NetworkMessageId, LatestDeliveryLocation == "Inbox/folder")
```
**SPL**
```spl
index=email earliest=-30d signature IN ("phish","malware","bec") NOT <sim_filter>
| stats dc(eval(if(action="blocked",message_id,null()))) as blocked
        dc(eval(if(action="delivered",message_id,null()))) as delivered
        dc(eval(if(post_delivery_action="removed",message_id,null()))) as removed
        dc(eval(if(current_location="inbox",message_id,null()))) as still_inbox
```
**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days AND threat.indicator.type IN ("phish","malware","bec")
| STATS blocked = COUNT_DISTINCT(CASE(event.action == "blocked", email.message_id, null)),
        delivered = COUNT_DISTINCT(CASE(event.action == "delivered", email.message_id, null)),
        removed = COUNT_DISTINCT(CASE(event.action == "removed", email.message_id, null))
```
Gateways log the verdict in different fields. Map `threat.indicator.type` to your own verdict field.

## §2 Time-to-purge and time-to-report (P3, P4)

**KQL**
```kql
let delivered = EmailEvents | where Timestamp > ago(30d) and DeliveryAction == "Delivered" and ThreatTypes has_any ("Phish","Malware")
  | summarize first_delivery = min(Timestamp) by NetworkMessageId;
EmailPostDeliveryEvents | where ActionType in ("Phish ZAP","Malware ZAP","Manual Remediation") and ActionResult == "Success"
| summarize last_purge = max(Timestamp) by NetworkMessageId
| join kind=inner delivered on NetworkMessageId
| extend ttp_min = datetime_diff('minute', last_purge, first_delivery)
| summarize n = count(), median = percentile(ttp_min, 50), p90 = percentile(ttp_min, 90) by bin(first_delivery, 7d)
```
Time-to-report: join user-report events (`CloudAppEvents` / your report-button table or case `created_time`) on the
message ID, then compute `datetime_diff('minute', first_report, first_delivery)` the same way.

**SPL**
```spl
index=email earliest=-30d action=delivered signature IN ("phish","malware") | stats min(_time) as t_del by message_id
| join type=inner message_id [ search index=email earliest=-30d post_delivery_action=removed | stats max(_time) as t_purge by message_id ]
| eval ttp_min=round((t_purge-t_del)/60,0)
| stats count as n median(ttp_min) as median perc90(ttp_min) as p90
```
**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days AND event.action IN ("delivered","removed")
| STATS t_del = MIN(CASE(event.action == "delivered", @timestamp, null)),
        t_purge = MAX(CASE(event.action == "removed", @timestamp, null)) BY email.message_id
| WHERE t_del IS NOT NULL AND t_purge IS NOT NULL
| EVAL ttp_min = DATE_DIFF("minute", t_del, t_purge)
| STATS n = COUNT(*), median = MEDIAN(ttp_min), p90 = PERCENTILE(ttp_min, 90)
```
Use clusters (campaign ID) instead of message ID when the gateway provides one.

## §3 Report rate and click rate (P5)

**KQL**
```kql
let mal = EmailEvents | where Timestamp > ago(30d) and DeliveryAction == "Delivered" and ThreatTypes has "Phish" and not(<sim_filter>)
  | distinct NetworkMessageId, RecipientEmailAddress;
let clicks = UrlClickEvents | where Timestamp > ago(30d) and (ActionType == "ClickAllowed" or IsClickedThrough == true)
  | distinct NetworkMessageId, AccountUpn;
mal | join kind=leftouter (clicks) on $left.NetworkMessageId == $right.NetworkMessageId, $left.RecipientEmailAddress == $right.AccountUpn
| summarize delivered = dcount(RecipientEmailAddress), clickers = dcountif(RecipientEmailAddress, isnotempty(AccountUpn))
| extend click_rate = round(100.0 * clickers / delivered, 1)
```
For the report rate, do the same join against the user-report source. Exclude scanner and prefetch clicks
(see panels.md).

**SPL**
```spl
index=email earliest=-30d action=delivered signature=phish NOT <sim_filter> | stats dc(recipient) as delivered
| appendcols [ search index=proxy OR index=email_clicks earliest=-30d click_action=allowed msg_verdict=phish | stats dc(user) as clickers ]
| appendcols [ | inputlookup phish_reports.csv | stats dc(reporter) as reporters ]
| eval click_rate=round(100*clickers/delivered,1), report_rate=round(100*reporters/delivered,1)
```
**ES|QL**
```esql
FROM logs-email-*
| WHERE @timestamp > NOW() - 30 days AND threat.indicator.type == "phish"
| STATS delivered = COUNT_DISTINCT(CASE(event.action == "delivered", email.to.address, null)),
        clickers  = COUNT_DISTINCT(CASE(event.action == "click_allowed", user.email, null)),
        reporters = COUNT_DISTINCT(CASE(event.action == "user_reported", user.email, null))
| EVAL click_rate = ROUND(100.0 * clickers / delivered, 1), report_rate = ROUND(100.0 * reporters / delivered, 1)
```

## §4 Very Attacked People (P7)
- **KQL**: `EmailEvents | where Timestamp > ago(30d) and ThreatTypes has_any ("Phish","Malware") | extend w = iff(ThreatTypes has "Malware", 2, 1) | summarize score = sum(w), msgs = dcount(NetworkMessageId) by RecipientEmailAddress | top 20 by score`
- **SPL**: `index=email earliest=-30d signature IN (phish,malware,bec) | eval w=if(signature IN ("malware","bec"),2,1) | stats sum(w) as score dc(message_id) as msgs by recipient | sort - score | head 20`
- **ES|QL**: `FROM logs-email-* | WHERE @timestamp > NOW() - 30 days AND threat.indicator.type IN ("phish","malware","bec") | EVAL w = CASE(threat.indicator.type == "phish", 1, 2) | STATS score = SUM(w), msgs = COUNT_DISTINCT(email.message_id) BY email.to.address | SORT score DESC | LIMIT 20`
For broad views, pseudonymize the recipient: KQL `hash_sha256(strcat("<salt>", RecipientEmailAddress))`, SPL `eval r=sha256("<salt>".recipient)`.
Keep the salt out of dashboard JSON by using a platform parameter or secret store.

## §5 Attachment types (P8)
- **KQL**: `EmailAttachmentInfo | where Timestamp > ago(30d) and ThreatTypes has "Malware" | extend ext = tolower(extract(@"\.([A-Za-z0-9]{1,8})$", 1, FileName)) | summarize msgs = dcount(NetworkMessageId) by ext, FileType | top 15 by msgs`
- **SPL**: `index=email earliest=-30d signature=malware | eval ext=lower(replace(file_name,".*\.","")) | stats dc(message_id) as msgs by ext | sort - msgs | head 15`
- **ES|QL**: `FROM logs-email-* | WHERE threat.indicator.type == "malware" | STATS msgs = COUNT_DISTINCT(email.message_id) BY email.attachments.file.extension | SORT msgs DESC | LIMIT 15`
Prefer the true file type (magic bytes) over the extension when the gateway provides it. Mismatches are a signal in their own right.

## §6 DMARC (P9, P10, P12)
- **KQL** (parsed RUA in a custom table `DMARC_RUA_CL`):
  `DMARC_RUA_CL | where report_date > ago(30d) | summarize total = sum(count_d), pass = sumif(count_d, dmarc_result_s == "pass") by header_from_s | extend pass_pct = round(100.0*pass/total,2)`
  Inbound alignment as seen by M365: `EmailEvents | extend a = parse_json(AuthenticationDetails) | summarize n=count(), dmarc_pass=countif(tostring(a.DMARC)=="pass") by SenderFromDomain`
- **SPL**: `index=dmarc_rua earliest=-30d | stats sum(count) as total sum(eval(if(dmarc_result="pass",count,0))) as pass by header_from | eval pass_pct=round(100*pass/total,2)`
- **ES|QL**: `FROM dmarc_rua | WHERE report_date > NOW() - 30 days | STATS total = SUM(count), pass = SUM(CASE(dmarc_result == "pass", count, 0)) BY header_from | EVAL pass_pct = ROUND(100.0 * pass / total, 2)`
- Unknown sources (P12): filter `dmarc_result == "fail"` and group by `source_ip` (add ASN through enrichment). Exclude
  the known-sender IP ranges list.
- Policy status (P10) does not come from logs. Resolve `_dmarc.<domain>` TXT records for each owned domain
  (`dig +short TXT _dmarc.example.com`) on a daily job, store the result as a lookup (`domain, p, sp, pct, rua`), and chart that.
  A missing record counts as `none`.

## §7 BEC / impersonation to finance (CISO optional)
- **KQL**: `EmailEvents | where Timestamp > ago(7d) and DeliveryAction == "Delivered" and (DetectionMethods has_any ("Impersonation","Spoof") or ThreatTypes has "BEC") | join kind=inner (IdentityInfo | where Department in ("Finance","Payroll","Executive") | distinct AccountUpn) on $left.RecipientEmailAddress == $right.AccountUpn | summarize n = dcount(NetworkMessageId)`
- **SPL**: `index=email earliest=-7d action=delivered signature IN ("bec","impersonation") | lookup hr_users email as recipient OUTPUT department | search department IN ("Finance","Payroll","Executive") | stats dc(message_id) as n`
- **ES|QL**: `FROM logs-email-* | WHERE @timestamp > NOW() - 7 days AND event.action == "delivered" AND threat.indicator.type IN ("bec","impersonation") | ENRICH hr_users ON email.to.address WITH department | WHERE department IN ("Finance","Payroll","Executive") | STATS n = COUNT_DISTINCT(email.message_id)`
