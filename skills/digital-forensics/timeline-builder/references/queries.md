# Timeline builder: query and command pack

Same logic in several dialects. Table, index and field names are **examples** from common default schemas
(Microsoft Sentinel / Defender XDR, Splunk CIM, Elastic ECS). **Validate every field and index against your
local schema before running.** Replace `<…>` placeholders. Always export the **raw event time** field and
the ingestion time if both exist, so skew can be measured.

Contents:
1. Anchor-window pull: everything for a host ±N around an anchor
2. Identity pull: everything for an account across sources
3. Pivot back-search: where else has this indicator appeared
4. Skew pairing queries
5. Log-gap and anti-forensics checks
6. Offline tooling: Plaso, Hayabusa, EZ Tools, mactime

---

## 1. Anchor-window pull (host, ±2 h by default)

**KQL (Defender XDR advanced hunting)**
```kql
let host = "<host>";
let anchor = datetime(<2026-03-04T13:22:05Z>);
let w = 2h;
union withsource=Table
    (DeviceProcessEvents  | project Timestamp, DeviceName, Table="process", Account=AccountName, Detail=ProcessCommandLine, Parent=InitiatingProcessFileName, SHA256, RemoteIP="", RemoteUrl=""),
    (DeviceNetworkEvents  | project Timestamp, DeviceName, Table="network", Account=InitiatingProcessAccountName, Detail=strcat(RemoteIP,":",RemotePort," ",ActionType), Parent=InitiatingProcessFileName, SHA256=InitiatingProcessSHA256, RemoteIP, RemoteUrl),
    (DeviceFileEvents     | project Timestamp, DeviceName, Table="file", Account=InitiatingProcessAccountName, Detail=strcat(ActionType," ",FolderPath), Parent=InitiatingProcessFileName, SHA256, RemoteIP="", RemoteUrl=""),
    (DeviceRegistryEvents | project Timestamp, DeviceName, Table="registry", Account=InitiatingProcessAccountName, Detail=strcat(ActionType," ",RegistryKey,"\\",RegistryValueName,"=",RegistryValueData), Parent=InitiatingProcessFileName, SHA256="", RemoteIP="", RemoteUrl=""),
    (DeviceLogonEvents    | project Timestamp, DeviceName, Table="logon", Account=AccountName, Detail=strcat(ActionType," ",LogonType," from ",RemoteIP), Parent="", SHA256="", RemoteIP, RemoteUrl="")
| where DeviceName startswith host
| where Timestamp between ((anchor - w) .. (anchor + w))
| order by Timestamp asc
```

**KQL (Sentinel, Windows Security + Sysmon via SecurityEvent / Event tables)**
```kql
let host = "<host>"; let anchor = datetime(<…>); let w = 2h;
union
  (SecurityEvent | where Computer startswith host
     | where EventID in (4624,4625,4634,4648,4672,4688,4697,4698,4720,4722,4724,4728,4732,4756,1102,4616)
     | project TimeGenerated, Computer, Src="Security", EventID=tostring(EventID), Account, Detail=coalesce(CommandLine, Activity)),
  (Event | where Computer startswith host and Source == "Microsoft-Windows-Sysmon"
     | project TimeGenerated, Computer, Src="Sysmon", EventID=tostring(EventID), Account=UserName, Detail=RenderedDescription)
| where TimeGenerated between ((anchor - w) .. (anchor + w))
| order by TimeGenerated asc
```

**SPL (Splunk, CIM-ish)**
```spl
(index=<edr_idx> OR index=wineventlog OR index=sysmon OR index=<fw_idx> OR index=<proxy_idx>)
  (host="<host>*" OR dest="<host>*" OR src="<host_ip>" OR dest_ip="<host_ip>")
  earliest="<03/04/2026:11:22:05>" latest="<03/04/2026:15:22:05>"
| eval event_time_utc=strftime(_time, "%Y-%m-%dT%H:%M:%S.%3QZ"), index_time_utc=strftime(_indextime, "%Y-%m-%dT%H:%M:%SZ")
| eval lag_s=_indextime-_time
| table event_time_utc index_time_utc lag_s index sourcetype host EventCode user process_name CommandLine parent_process_name src_ip dest_ip dest_port url action
| sort 0 event_time_utc
```
Note: `strftime` renders in the Splunk user's timezone preference. Set your user TZ to UTC (or use
`| eval event_time_utc=strftime(_time - <offset>, …)`) and say which in the processing log.

**ES|QL (Elastic)**
```esql
FROM logs-*, .ds-logs-endpoint.events.*
| WHERE (host.name LIKE "<host>*" OR source.ip == "<host_ip>" OR destination.ip == "<host_ip>")
  AND @timestamp >= "<2026-03-04T11:22:05Z>" AND @timestamp <= "<2026-03-04T15:22:05Z>"
| EVAL ingest_lag_s = DATE_DIFF("seconds", @timestamp, event.ingested)
| KEEP @timestamp, event.ingested, ingest_lag_s, host.name, event.dataset, event.code, event.action,
       user.name, process.name, process.command_line, process.parent.name, process.hash.sha256,
       file.path, destination.ip, destination.port, url.full
| SORT @timestamp ASC
| LIMIT 10000
```

**EQL (Elastic) – sequence to locate execution right after a phishing download**
```eql
sequence by host.id with maxspan=10m
  [file where event.type == "creation" and file.path : ("*\\Downloads\\*", "*\\INetCache\\*", "*\\Temp\\*")]
  [process where event.type == "start" and process.executable : ("*\\Downloads\\*", "*\\INetCache\\*", "*\\Temp\\*")]
```

## 2. Identity pull (one account, all sources)

**KQL (Sentinel)**
```kql
let acct = "<user@domain>"; let sam = "<samaccountname>";
let s = datetime(<start>); let e = datetime(<end>);
union
  (SigninLogs | where TimeGenerated between (s..e) and UserPrincipalName =~ acct
     | project TimeGenerated, Src="EntraSignIn", Detail=strcat(AppDisplayName," ",ResultType," ",IPAddress," ",tostring(LocationDetails.countryOrRegion)), CorrelationId),
  (AuditLogs | where TimeGenerated between (s..e) and (tostring(InitiatedBy.user.userPrincipalName) =~ acct or tostring(TargetResources) has acct)
     | project TimeGenerated, Src="EntraAudit", Detail=OperationName, CorrelationId),
  (SecurityEvent | where TimeGenerated between (s..e) and TargetUserName =~ sam
     | project TimeGenerated, Src=strcat("Security:",EventID), Detail=strcat(Computer," LogonType=",LogonType," ",IpAddress), CorrelationId=TargetLogonId),
  (OfficeActivity | where TimeGenerated between (s..e) and UserId =~ acct
     | project TimeGenerated, Src="M365", Detail=strcat(Operation," ",ClientIP), CorrelationId="")
| order by TimeGenerated asc
```

**SPL**
```spl
(index=<idp_idx> OR index=wineventlog OR index=<o365_idx> OR index=<vpn_idx>)
  (user="<sam>" OR user="<user@domain>" OR TargetUserName="<sam>" OR userPrincipalName="<user@domain>")
  earliest=<start> latest=<end>
| eval t=strftime(_time,"%Y-%m-%dT%H:%M:%SZ")
| table t index sourcetype EventCode action app src_ip src dest signature
| sort 0 t
```

**ES|QL**
```esql
FROM logs-*
| WHERE (user.name == "<sam>" OR user.email == "<user@domain>" OR related.user == "<sam>")
  AND @timestamp >= "<start>" AND @timestamp <= "<end>"
| KEEP @timestamp, event.dataset, event.action, event.outcome, source.ip, source.geo.country_iso_code, host.name
| SORT @timestamp ASC
```

**AWS CloudTrail (Athena SQL) – access key or role session**
```sql
SELECT eventtime, eventsource, eventname, sourceipaddress, useragent, errorcode,
       useridentity.arn, useridentity.accesskeyid
FROM cloudtrail_logs
WHERE (useridentity.accesskeyid = '<AKIA…/ASIA…>' OR useridentity.arn LIKE '%<role-or-user>%')
  AND eventtime BETWEEN '<2026-02-18T00:00:00Z>' AND '<2026-03-06T00:00:00Z>'
ORDER BY eventtime;
```

## 3. Pivot back-search (has this indicator appeared anywhere else, ever in retention?)

**KQL (Defender XDR)**
```kql
let ioc_hash = "<sha256>"; let ioc_ip = "<ip>"; let ioc_dom = "<domain>";
union DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 == ioc_hash or InitiatingProcessSHA256 == ioc_hash or RemoteIP == ioc_ip or RemoteUrl has ioc_dom
| summarize first_seen=min(Timestamp), last_seen=max(Timestamp), events=count() by DeviceName
| order by first_seen asc
```

**SPL**
```spl
index=* earliest=-90d ("<sha256>" OR "<ip>" OR "<domain>")
| stats min(_time) AS first_seen max(_time) AS last_seen count BY host index sourcetype
| convert ctime(first_seen) ctime(last_seen) | sort first_seen
```
(Raw-term search over `index=*` is expensive; restrict indexes or use accelerated data models / `tstats` when available.)

**ES|QL**
```esql
FROM logs-*
| WHERE process.hash.sha256 == "<sha256>" OR destination.ip == "<ip>" OR dns.question.name == "<domain>" OR url.domain == "<domain>"
| STATS first_seen = MIN(@timestamp), last_seen = MAX(@timestamp), events = COUNT(*) BY host.name
| SORT first_seen ASC
```

## 4. Skew pairing queries

Pair the same logon seen on the DC and on the workstation (Windows), and the same connection seen by EDR
and by the firewall.

**KQL (Sentinel) – DC vs workstation logon**
```kql
let ws = "<host>"; let s = datetime(<start>); let e = datetime(<end>);
let wsLogons = SecurityEvent | where Computer startswith ws and EventID == 4624 and TimeGenerated between (s..e)
    | project WsTime=TimeGenerated, TargetUserName, IpAddress;
let dcAuth = SecurityEvent | where EventID in (4768,4769,4776) and TimeGenerated between (s..e)
    | where Computer has "<dc-name-pattern>"
    | project DcTime=TimeGenerated, TargetUserName=tostring(split(TargetUserName,"@")[0]);
wsLogons | join kind=inner dcAuth on TargetUserName
| where abs(datetime_diff('second', WsTime, DcTime)) < 600
| extend offset_s = datetime_diff('second', WsTime, DcTime)
| summarize pairs=count(), median_offset_s=percentile(offset_s,50), min_offset=min(offset_s), max_offset=max(offset_s)
```
(Kerberos ticket requests usually precede the workstation 4624 by a few seconds; treat a constant small positive
offset as normal sequence, not skew. Use the spread across pairs, not a single pair.)

**SPL – EDR connection vs firewall session**
```spl
(index=<edr_idx> sourcetype=<edr_network> src_ip="<host_ip>") OR (index=<fw_idx> src_ip="<host_ip>")
  earliest=<start> latest=<end>
| eval key=src_ip.":".src_port."->".dest_ip.":".dest_port
| stats min(eval(if(index="<edr_idx>",_time,null()))) AS edr_t min(eval(if(index="<fw_idx>",_time,null()))) AS fw_t BY key
| where isnotnull(edr_t) AND isnotnull(fw_t)
| eval offset_s=round(fw_t-edr_t,3)
| stats count AS pairs median(offset_s) AS median_offset_s range(offset_s) AS spread_s
```

**ES|QL – endpoint vs network flow**
```esql
FROM logs-endpoint.events.network-*, logs-<firewall>-*
| WHERE source.ip == "<host_ip>" AND @timestamp >= "<start>" AND @timestamp <= "<end>"
| EVAL k = CONCAT(TO_STRING(source.port), "-", TO_STRING(destination.ip), "-", TO_STRING(destination.port))
| STATS first_ep = MIN(CASE(event.module == "endpoint", @timestamp, null)),
        first_fw = MIN(CASE(event.module != "endpoint", @timestamp, null)) BY k
| WHERE first_ep IS NOT NULL AND first_fw IS NOT NULL
| EVAL offset_ms = DATE_DIFF("milliseconds", first_ep, first_fw)
| STATS pairs = COUNT(*), med_offset_ms = MEDIAN(offset_ms), min_ms = MIN(offset_ms), max_ms = MAX(offset_ms)
```

## 5. Log-gap and anti-forensics checks

**KQL (Sentinel) – log clearing, time change, hour-long gaps per host**
```kql
SecurityEvent
| where TimeGenerated > ago(30d) and Computer startswith "<host>"
| where EventID in (1102, 4616) or (EventID == 4719)   // 4719 = audit policy changed
| project TimeGenerated, Computer, EventID, Account, Activity
```
```kql
// Zero-filled hourly series: hours with 0 events on a host that normally logs are coverage gaps
SecurityEvent
| where TimeGenerated > ago(30d) and Computer startswith "<host>"
| make-series events=count() default=0 on TimeGenerated from ago(30d) to now() step 1h by Computer
| mv-expand TimeGenerated to typeof(datetime), events to typeof(long)
| where events == 0
| project Computer, gap_hour_start=TimeGenerated
```
(Workstations that are powered off overnight produce expected gaps: correlate with System EID 6005/6006 or
EDR `last_seen` before calling a gap suspicious.)

**SPL – gaps longer than 1 h per host and source type**
```spl
index=wineventlog host="<host>*" earliest=-30d
| sort 0 _time | streamstats current=f last(_time) AS prev_t BY host, sourcetype
| eval gap_min=round((_time-prev_t)/60,1) | where gap_min > 60
| eval gap_start=strftime(prev_t,"%FT%TZ"), gap_end=strftime(_time,"%FT%TZ")
| table host sourcetype gap_start gap_end gap_min
```

**Sigma – Security log cleared (use for SIEM coverage, not timeline building)**
```yaml
title: Windows Security Event Log Cleared
id: 9b5af926-c71f-44ea-9695-bcd379a0f58f
status: stable
description: Detects clearing of the Security event log (EID 1102), a common anti-forensics step.
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
falsepositives:
  - Documented log maintenance by administrators (verify change ticket)
level: high
tags:
  - attack.defense-evasion
  - attack.t1070.001
```

## 6. Offline tooling (examples; record exact versions and options used)

```bash
# Work on copies; record hashes first
sha256sum evidence/* > hashes_inputs.sha256

# Plaso: super-timeline from a mounted image or a KAPE/UAC triage folder
log2timeline.py --storage-file case.plaso --timezone UTC <image_or_triage_dir>
#   (--timezone only affects sources whose native time is local; record the host TZ you set)
psort.py -o l2tcsv --output_time_zone UTC -w case_l2t.csv case.plaso \
    "date > '2026-02-18 00:00:00' AND date < '2026-03-06 00:00:00'"
# psort dynamic/JSON-L output is easier to map to timeline-schema.md
psort.py -o json_line -w case.jsonl case.plaso

# Hayabusa: Sigma-based EVTX timeline, UTC output
hayabusa csv-timeline -d ./evtx -o hayabusa.csv -U -p verbose

# Chainsaw: hunt EVTX with Sigma rules
chainsaw hunt ./evtx -s ./sigma/rules --mapping mappings/sigma-event-logs-all.yml --csv --output ./chainsaw_out

# Eric Zimmerman tools (Windows triage folder)
MFTECmd.exe -f "C:\case\C\$MFT" --csv C:\case\out --csvf mft.csv
MFTECmd.exe -f "C:\case\C\$Extend\$J" --csv C:\case\out --csvf usnjrnl.csv
EvtxECmd.exe -d C:\case\C\Windows\System32\winevt\Logs --csv C:\case\out --csvf evtx.csv
PECmd.exe -d C:\case\C\Windows\Prefetch --csv C:\case\out
# Optional: Timeline Explorer to review CSVs (read-only use; do not save over sources)

# Linux bodyfile (UAC/TSK) -> mactime, UTC
mactime -b bodyfile.txt -d -z UTC 2026-02-18..2026-03-06 > mactime.csv
```

Flags differ between tool versions: run `--help` and record the exact command lines in the processing log.
