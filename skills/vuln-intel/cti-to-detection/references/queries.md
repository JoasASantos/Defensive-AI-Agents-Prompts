# Query Pack — CTI Retro-hunt and Behavior Checks

> Table and field names are **examples** (Microsoft Sentinel/Defender XDR, Splunk CIM data models, Elastic
> ECS). Validate every field against your local schema and data model before running. Replace
> placeholders. For more than ~50 indicators, use a watchlist/lookup instead of inline lists.
> Record each query, time range and hit count in the report.

## 0. Prepare the indicator list
- Sentinel: create a watchlist `cti_<report_id>` with columns `type,value,context,expires`, or inline with `datatable`.
- Splunk: `| outputlookup cti_<report_id>.csv` with fields `type,value,context,expires`.
- Elastic: index the list into `cti-<report_id>` and use an enrich policy, or `LOOKUP JOIN` on a lookup-mode index (ES|QL, recent versions).

## 1. Network: IPs (outbound connections, last 30–90 days)

**KQL**
```kql
let iocs = dynamic(["203.0.113.10","198.51.100.7"]);   // replace with real IOCs
union isfuzzy=true
  (DeviceNetworkEvents | where Timestamp > ago(90d) | where RemoteIP in (iocs)
     | project Timestamp, Source="EDR", Host=DeviceName, User=InitiatingProcessAccountName,
               Process=InitiatingProcessFileName, Ioc=RemoteIP, Port=RemotePort, Action=ActionType),
  (CommonSecurityLog | where TimeGenerated > ago(90d) | where DestinationIP in (iocs) or SourceIP in (iocs)
     | project Timestamp=TimeGenerated, Source="FW", Host=SourceIP, User=SourceUserName,
               Process="", Ioc=iff(DestinationIP in (iocs), DestinationIP, SourceIP), Port=DestinationPort, Action=DeviceAction)
| summarize First=min(Timestamp), Last=max(Timestamp), Events=count() by Source, Host, Ioc, Port, Action, Process
```
Direction matters: inbound blocked scans from an IOC IP are usually incidental; outbound allowed sessions are not.

**SPL**
```spl
| tstats summariesonly=false count min(_time) as first max(_time) as last
  from datamodel=Network_Traffic
  where [| inputlookup cti_<report_id>.csv | where type="ipv4" | rename value as All_Traffic.dest_ip | fields All_Traffic.dest_ip] earliest=-90d
  by All_Traffic.src, All_Traffic.dest_ip, All_Traffic.dest_port, All_Traffic.action
| convert ctime(first) ctime(last)
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days
  AND destination.ip IN (TO_IP("203.0.113.10"), TO_IP("198.51.100.7"))
| STATS first = MIN(@timestamp), last = MAX(@timestamp), events = COUNT(*)
    BY host.name, source.ip, destination.ip, destination.port, event.action, process.name
```

## 2. DNS / proxy: domains and URLs

**KQL**
```kql
let domains = dynamic(["update-check.example","cdn-sync.example"]);
union isfuzzy=true
  (DeviceNetworkEvents | where Timestamp > ago(90d) | where isnotempty(RemoteUrl)
     | extend Host_ = tostring(parse_url(strcat("http://", RemoteUrl)).Host)
     | where Host_ in~ (domains) or RemoteUrl has_any (domains)
     | project Timestamp, Source="EDR", Device=DeviceName, Indicator=RemoteUrl, Process=InitiatingProcessFileName),
  (DnsEvents | where TimeGenerated > ago(90d) | where Name in~ (domains) or Name has_any (domains)
     | project Timestamp=TimeGenerated, Source="DNS", Device=ClientIP, Indicator=Name, Process=""),
  (DeviceEvents | where Timestamp > ago(90d) | where ActionType == "DnsQueryResponse"
     | extend Q = tostring(parse_json(AdditionalFields).DnsQueryString)
     | where Q in~ (domains) or Q has_any (domains)
     | project Timestamp, Source="EDR-DNS", Device=DeviceName, Indicator=Q, Process=InitiatingProcessFileName)
| summarize First=min(Timestamp), Last=max(Timestamp), Hits=count() by Source, Device, Indicator, Process
```
`has_any` also matches subdomains; review hits for over-matching.

**SPL**
```spl
| tstats summariesonly=false count min(_time) as first max(_time) as last
  from datamodel=Network_Resolution
  where [| inputlookup cti_<report_id>.csv | where type="domain" | rename value as DNS.query | fields DNS.query] earliest=-90d
  by DNS.src, DNS.query, DNS.answer
```
```spl
| tstats summariesonly=false count from datamodel=Web
  where [| inputlookup cti_<report_id>.csv | where type="domain" | rename value as Web.site | fields Web.site] earliest=-90d
  by Web.src, Web.user, Web.site, Web.url, Web.action, Web.status
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days
  AND (dns.question.name IN ("update-check.example","cdn-sync.example")
       OR url.domain IN ("update-check.example","cdn-sync.example"))
| STATS first = MIN(@timestamp), last = MAX(@timestamp), hits = COUNT(*)
    BY host.name, source.ip, dns.question.name, url.domain, user.name
```

## 3. Files: hashes (executed, written, or seen in mail)

**KQL**
```kql
let hashes = dynamic(["<sha256-1>","<sha256-2>"]);
union isfuzzy=true
  (DeviceProcessEvents | where Timestamp > ago(180d) | where SHA256 in (hashes)
     | project Timestamp, Kind="exec", DeviceName, FileName, FolderPath, SHA256, ProcessCommandLine, InitiatingProcessFileName),
  (DeviceFileEvents | where Timestamp > ago(180d) | where SHA256 in (hashes)
     | project Timestamp, Kind="file", DeviceName, FileName, FolderPath, SHA256, ProcessCommandLine="", InitiatingProcessFileName),
  (EmailAttachmentInfo | where Timestamp > ago(180d) | where SHA256 in (hashes)
     | project Timestamp, Kind="email", DeviceName=RecipientEmailAddress, FileName, FolderPath="", SHA256, ProcessCommandLine="", InitiatingProcessFileName=SenderFromAddress)
| summarize First=min(Timestamp), Last=max(Timestamp), Hosts=dcount(DeviceName) by Kind, SHA256, FileName
```

**SPL**
```spl
| tstats summariesonly=false count min(_time) as first max(_time) as last
  from datamodel=Endpoint.Processes
  where [| inputlookup cti_<report_id>.csv | where type="sha256" | rename value as Processes.process_hash | fields Processes.process_hash] earliest=-180d
  by Processes.dest, Processes.user, Processes.process_name, Processes.process_path, Processes.process_hash
```
(`process_hash` may hold a combined string like `SHA256=...,MD5=...` in some sources; use `| search` with wildcards or extract first.)

**ES|QL**
```esql
FROM logs-endpoint.events.*
| WHERE @timestamp > NOW() - 180 days
  AND (process.hash.sha256 IN ("<sha256-1>","<sha256-2>") OR file.hash.sha256 IN ("<sha256-1>","<sha256-2>"))
| STATS first = MIN(@timestamp), last = MAX(@timestamp), hosts = COUNT_DISTINCT(host.name)
    BY process.hash.sha256, file.hash.sha256, process.name, file.name
```

## 4. Email: senders and subjects

**KQL**
```kql
EmailEvents
| where Timestamp > ago(90d)
| where SenderFromAddress in~ ("<sender>") or SenderMailFromDomain in~ ("<domain>") or Subject has "<subject fragment>"
| project Timestamp, NetworkMessageId, SenderFromAddress, SenderIPv4, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation
```
**SPL**
```spl
| tstats count from datamodel=Email where (All_Email.src_user="<sender>" OR All_Email.subject="*<subject fragment>*") earliest=-90d
  by All_Email.src_user, All_Email.recipient, All_Email.subject, All_Email.action
```
**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days
  AND (email.from.address == "<sender>" OR email.subject LIKE "*<subject fragment>*")
| KEEP @timestamp, email.from.address, email.to.address, email.subject, event.action
```

## 5. Behavior quick checks (templates)

Use one bounded query per high-relevance procedure. Example: Office application spawning a script interpreter
(T1204.002 user execution → T1059.001 / T1059.005).

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","onenote.exe")
| where FileName in~ ("powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","cmd.exe","rundll32.exe","regsvr32.exe")
| summarize Count=count(), Hosts=dcount(DeviceName), Sample=any(ProcessCommandLine) by InitiatingProcessFileName, FileName
```
**SPL**
```spl
| tstats count dc(Processes.dest) as hosts values(Processes.process) as cmd
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","onenote.exe")
        Processes.process_name IN ("powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","cmd.exe","rundll32.exe","regsvr32.exe")
        earliest=-30d
  by Processes.parent_process_name, Processes.process_name
```
**EQL (Elastic)**
```eql
process where event.type == "start" and
  process.parent.name : ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","onenote.exe") and
  process.name : ("powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","cmd.exe","rundll32.exe","regsvr32.exe")
```

## 6. Sigma skeleton for a detection request (hand to `sigma-rule-author`)
```yaml
title: <procedure from report, behavior-level>
status: experimental
description: Detects <procedure> described in <publisher> report <title> (<date>).
references:
  - <report URL>
tags:
  - attack.<tactic>
  - attack.<technique id lowercased, e.g. t1059.001>
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith: '\WINWORD.EXE'
  selection_child:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-File'
  condition: all of selection_*
falsepositives:
  - <benign look-alikes noted during extraction>
level: medium
```
The skeleton is a request, not a finished rule: `sigma-rule-author` completes id, author, date, filters and tests.
