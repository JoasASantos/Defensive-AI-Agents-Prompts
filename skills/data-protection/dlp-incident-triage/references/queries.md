# DLP incident triage: query pack

Same logic in several dialects. Table, index and field names are **examples** from common default schemas
(Microsoft Defender XDR / Sentinel, Splunk CIM Web/Email/Endpoint data models, Elastic ECS, osquery).
**Validate every field name and index against your local schema before running.** Replace `<…>` placeholders.
Return counts and metadata; do not pull message bodies or file contents into results.

GenAI destination list used below is an **example**: maintain your own list and mark which tenants are
approved (enterprise tenant IDs / app instances) versus consumer use.
```
chatgpt.com, chat.openai.com, claude.ai, gemini.google.com, copilot.microsoft.com, perplexity.ai,
chat.deepseek.com, poe.com, huggingface.co, character.ai
```

## 1. User DLP history and baseline (step 4–5)

**KQL (Defender XDR / Sentinel, Purview DLP alerts)**
```kql
AlertInfo
| where Timestamp > ago(90d)
| where ServiceSource has "Data Loss Prevention" or Category =~ "Exfiltration"
| join kind=inner (AlertEvidence | where EntityType == "User" | where AccountUpn =~ "<upn>") on AlertId
| summarize incidents = dcount(AlertId), first = min(Timestamp), last = max(Timestamp),
            titles = make_set(Title, 20) by AccountUpn
```

**SPL (generic DLP index)**
```spl
index=<dlp_index> user="<user>" earliest=-90d
| stats count AS incidents dc(policy) AS policies values(channel) AS channels
        sum(match_count) AS matches min(_time) AS first max(_time) AS last BY user
| convert ctime(first) ctime(last)
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days AND user.name == "<user>"
  AND event.category == "intrusion_detection" AND event.module IN ("<dlp module>")
| STATS incidents = COUNT(*) BY rule.name, event.action
```

## 2. Upload volume to personal storage, unsanctioned SaaS and GenAI (steps 3–4)

**KQL (Sentinel, proxy/SWG in CommonSecurityLog)**
```kql
let genai = dynamic(["chatgpt.com","chat.openai.com","claude.ai","gemini.google.com","copilot.microsoft.com","perplexity.ai","chat.deepseek.com","poe.com"]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where SourceUserName =~ "<user>"
| where RequestMethod in ("POST","PUT")
| extend host = tostring(parse_url(RequestURL).Host)
| extend dest_class = case(host has_any (genai), "genai", RequestContext has_any ("Personal","File Sharing","Webmail"), "personal_or_sharing", "other")
| summarize bytes_out = sum(SentBytes), requests = count(), first = min(TimeGenerated) by host, dest_class, bin(TimeGenerated, 1d)
| order by bytes_out desc
```
(`RequestContext`/URL category field names differ by proxy vendor; map them to your category field.)

**SPL (CIM Web data model)**
```spl
| tstats sum(Web.bytes_out) AS bytes_out count AS reqs FROM datamodel=Web
  WHERE Web.user="<user>" Web.http_method IN ("POST","PUT") earliest=-30d BY _time span=1d Web.dest Web.category
| eval dest_class=case(match('Web.dest',"(chatgpt\.com|openai\.com|claude\.ai|gemini\.google\.com|copilot\.microsoft\.com|perplexity\.ai|deepseek\.com|poe\.com)"),"genai",
                       match('Web.category',"(?i)(file.?shar|personal.?storage|webmail)"),"personal_or_sharing", true(),"other")
| stats sum(bytes_out) AS bytes_out sum(reqs) AS reqs BY Web.dest dest_class
| sort - bytes_out
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND user.name == "<user>" AND http.request.method IN ("POST", "PUT")
| EVAL genai = url.domain IN ("chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com", "copilot.microsoft.com", "perplexity.ai", "chat.deepseek.com", "poe.com")
| STATS bytes_out = SUM(http.request.bytes), reqs = COUNT(*) BY url.domain, genai
| SORT bytes_out DESC
```

### Baseline and burst ratio
**KQL**
```kql
CommonSecurityLog
| where TimeGenerated > ago(30d) and SourceUserName =~ "<user>" and RequestMethod in ("POST","PUT")
| summarize daily = sum(SentBytes) by bin(TimeGenerated, 1d)
| summarize median_daily = percentile(daily, 50), max_daily = max(daily)
| extend burst_ratio = todouble(max_daily) / iff(median_daily == 0, 1.0, todouble(median_daily))
```

## 3. Email to personal or external addresses (step 3)

**KQL (Defender XDR email tables)**
```kql
let personal = dynamic(["gmail.com","outlook.com","hotmail.com","yahoo.com","icloud.com","proton.me","bol.com.br","uol.com.br"]);
EmailEvents
| where Timestamp > ago(30d)
| where SenderFromAddress =~ "<user email>" and EmailDirection == "Outbound"
| extend rdomain = tostring(split(RecipientEmailAddress, "@")[1])
| where rdomain in~ (personal)
| join kind=leftouter (EmailAttachmentInfo | project NetworkMessageId, FileName, FileType, FileSize) on NetworkMessageId
| summarize mails = dcount(NetworkMessageId), attachments = countif(isnotempty(FileName)),
            bytes = sum(FileSize), types = make_set(FileType, 10) by RecipientEmailAddress
```
Also check auto-forwarding to external addresses (T1114.003): `email.mailbox_rules` for the user, or audit
operations `New-InboxRule` / `Set-InboxRule` / `Set-Mailbox` with `ForwardingSmtpAddress`.

**SPL (CIM Email data model)**
```spl
| tstats count AS mails sum(All_Email.size) AS bytes values(All_Email.file_name) AS files
  FROM datamodel=Email WHERE All_Email.src_user="<user email>" earliest=-30d BY All_Email.recipient
| rex field=All_Email.recipient "@(?<rdomain>.+)$"
| search rdomain IN ("gmail.com","outlook.com","hotmail.com","yahoo.com","icloud.com","proton.me")
```
(File names may be sensitive: keep the result inside the case, not in chat.)

## 4. Removable media (USB) activity (steps 3–4)

**KQL (Defender for Endpoint)**
```kql
DeviceEvents
| where Timestamp > ago(30d)
| where DeviceName =~ "<host>" and ActionType == "UsbDriveMounted"
| extend af = parse_json(AdditionalFields)
| project Timestamp, DeviceName, DriveLetter = tostring(af.DriveLetter), Product = tostring(af.ProductName),
          Serial = tostring(af.SerialNumber), Manufacturer = tostring(af.Manufacturer)
```
Then files written to that drive letter around the mount time:
```kql
DeviceFileEvents
| where Timestamp between (datetime(<mount time>) .. 4h)
| where DeviceName =~ "<host>" and FolderPath startswith "<DriveLetter>"
| summarize files = count(), bytes = sum(FileSize), exts = make_set(tostring(split(FileName, ".")[-1]), 20)
```

**SPL (Endpoint data model / Sysmon)**
```spl
index=<edr_index> host="<host>" earliest=-30d (EventCode=11 OR action=created)
| regex file_path="^[D-Z]:\\\\"
| stats count AS files dc(file_name) AS unique_files values(file_extension) AS exts BY host, user
```
(Drive-letter heuristics need your fixed-drive map; prefer EDR native removable-media events.)

**ES|QL (Elastic Defend; device fields vary by version)**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 30 days AND host.name == "<host>" AND event.action IN ("creation", "overwrite")
  AND file.path RLIKE "[D-Z]:\\\\.*"
| STATS files = COUNT(*) BY user.name, file.extension
```

**osquery (live check on the endpoint)**
```sql
SELECT vendor, model, serial, removable FROM usb_devices WHERE removable = 1;
SELECT device, path, type FROM mounts WHERE path LIKE '/Volumes/%' OR path LIKE '/media/%';
```

## 5. Evasion signals: archive, encrypt, rename before transfer (step 4)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and DeviceName =~ "<host>"
| where FileName in~ ("7z.exe","7za.exe","rar.exe","winrar.exe","zip.exe","tar.exe") or ProcessCommandLine has_any ("-p", "-hp", "Compress-Archive")
| project Timestamp, AccountName, FileName, ProcessCommandLine
```
(Mask any password passed on the command line as `[REDACTED:secret]`.)

**SPL**
```spl
index=<edr_index> host="<host>" earliest=-7d process_name IN ("7z.exe","7za.exe","rar.exe","winrar.exe","zip.exe","tar.exe")
| table _time user process_name process
```

## 6. Multi-channel retry after a block (decision logic)

**KQL**: same file name across channels within 24 h after the blocked event:
```kql
let fname = "<file name>"; let t0 = datetime(<blocked time>);
union
 (DeviceFileEvents | where Timestamp between (t0 .. 24h) and FileName =~ fname | extend channel = "endpoint"),
 (EmailAttachmentInfo | where Timestamp between (t0 .. 24h) and FileName =~ fname | extend channel = "email"),
 (CloudAppEvents | where Timestamp between (t0 .. 24h) and RawEventData has fname | extend channel = "cloud")
| project Timestamp, channel, ActionType, FolderPath, AccountUpn = coalesce(InitiatingProcessAccountUpn, SenderFromAddress, AccountId)
```

**SPL**
```spl
index IN (<dlp_index>, <edr_index>, <email_index>, <proxy_index>) earliest=<t0> latest=<t0+24h>
  ("<file name>" OR file_hash="<sha256>")
| stats earliest(_time) AS first values(index) AS channels values(action) AS actions BY user
```

## 7. Sigma: bulk upload to GenAI or personal storage (detection idea for `detection-tuning`)
```yaml
title: Large Upload to GenAI or Personal Storage Destination
id: 8efb6a54-34de-4d11-b7a4-dcf1b2c72c13
status: experimental
description: User uploads a large request body to a GenAI tool or personal file-sharing domain
logsource:
  category: proxy
detection:
  selection_method:
    cs-method: ['POST', 'PUT']
  selection_dest:
    cs-host|endswith:
      - 'chatgpt.com'
      - 'claude.ai'
      - 'gemini.google.com'
      - 'perplexity.ai'
      - 'wetransfer.com'
      - 'mega.nz'
  selection_size:
    cs-bytes|gte: 5000000
  condition: all of selection_*
falsepositives:
  - Approved enterprise GenAI tenant use (filter on tenant header or app instance where available)
  - Sanctioned file transfers to customers
level: medium
tags:
  - attack.exfiltration
  - attack.t1567
```
(`cs-bytes` here means client-to-server bytes; confirm your proxy field mapping in the Sigma backend config.)
