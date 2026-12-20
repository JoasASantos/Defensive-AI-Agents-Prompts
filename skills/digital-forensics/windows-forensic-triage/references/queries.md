# Windows triage query pack (fleet/SIEM equivalents)

Use these to (a) confirm on-disk findings against centralized telemetry, (b) recover events that were
cleared locally, and (c) scope the same behavior to other hosts. Tables and fields are **examples** from
common default schemas: Microsoft Defender XDR advanced hunting / Sentinel (`SecurityEvent`, `Event`,
`WindowsEvent`), Splunk (`WinEventLog`/`XmlWinEventLog` with Splunk Add-on for Windows, Sysmon TA),
Elastic (ECS, Winlogbeat/Elastic Defend). **Validate every table, index and field name against your local
schema before running.** Replace `<…>` placeholders.

For offline EVTX, Hayabusa and Chainsaw apply Sigma rules directly:
```
hayabusa csv-timeline -d <evtx_dir> -o out/hayabusa.csv -p super-verbose -U   # -U = UTC
chainsaw hunt <evtx_dir> -s <sigma_rules_dir> --mapping mappings/sigma-event-logs-all.yml --csv -o out/chainsaw
chainsaw search -t 'Event.System.EventID: =1102' <evtx_dir>
```

## 1. Suspicious process execution (4688 / Sysmon 1 / EDR)
Encoded or download-cradle PowerShell, LOLBins fetching remote content, Office spawning shells.

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where DeviceName =~ "<host>"   // remove for fleet scope
| where (FileName in~ ("powershell.exe","pwsh.exe") and ProcessCommandLine matches regex @"(?i)\s-(e|en|enc|enco|encodedcommand)\s")
     or (ProcessCommandLine has_any ("DownloadString","DownloadFile","Invoke-WebRequest","IEX","FromBase64String","Net.WebClient"))
     or (FileName in~ ("certutil.exe") and ProcessCommandLine has_any ("-urlcache","-decode"))
     or (FileName in~ ("mshta.exe","regsvr32.exe","rundll32.exe") and ProcessCommandLine has_any ("http","javascript:","scrobj"))
     or (InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","onenote.exe")
         and FileName in~ ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, SHA256
```

**KQL (Sentinel, SecurityEvent 4688)**
```kql
SecurityEvent
| where TimeGenerated between (datetime(<start>) .. datetime(<end>)) and EventID == 4688
| where Computer has "<host>"
| where CommandLine matches regex @"(?i)(-enc(odedcommand)?\s|downloadstring|frombase64string|urlcache|mshta\s+http)"
| project TimeGenerated, Computer, SubjectUserName, ParentProcessName, NewProcessName, CommandLine
```

**SPL**
```spl
index=wineventlog (EventCode=4688 OR (source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1)) host="<host>"
| eval cmd=coalesce(CommandLine, Process_Command_Line), parent=coalesce(ParentImage, ParentProcessName, Creator_Process_Name)
| where match(cmd, "(?i)(\s-e(nc|ncodedcommand)?\s|downloadstring|frombase64string|urlcache|mshta\s+http|net\.webclient)")
   OR (match(parent,"(?i)\\\\(winword|excel|powerpnt|outlook)\.exe$") AND match(cmd,"(?i)(cmd|powershell|wscript|cscript|mshta)\.exe"))
| table _time host user parent cmd
```

**EQL (Elastic)**
```eql
process where host.name == "<host>" and event.type == "start" and (
  (process.name : ("powershell.exe","pwsh.exe") and process.args : ("-e","-en","-enc","-EncodedCommand")) or
  process.command_line : ("*DownloadString*","*FromBase64String*","*Net.WebClient*") or
  (process.name : "certutil.exe" and process.args : ("-urlcache","-decode")) or
  (process.parent.name : ("winword.exe","excel.exe","powerpnt.exe","outlook.exe") and
   process.name : ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe"))
)
```

## 2. New service installed (7045 / 4697) — T1543.003, PsExec-style lateral movement (T1569.002)

**KQL (Sentinel)**
```kql
union
 (Event | where EventLog == "System" and EventID == 7045
  | extend d = parse_xml(EventData)
  | extend ServiceName = tostring(d.DataItem.EventData.Data[0]["#text"]), ImagePath = tostring(d.DataItem.EventData.Data[1]["#text"])),
 (SecurityEvent | where EventID == 4697 | extend ServiceName = tostring(parse_json(EventData).ServiceName))
| where TimeGenerated > ago(14d)
| project TimeGenerated, Computer, EventID, ServiceName, ImagePath, RenderedDescription
```
(Parsing of `Event.EventData` differs per connector; with the AMA `WindowsEvent` table use `EventData.ServiceName`/`EventData.ImagePath`.)

**KQL (Defender XDR)**
```kql
DeviceEvents
| where ActionType == "ServiceInstalled" and Timestamp > ago(14d)
| extend f = parse_json(AdditionalFields)
| project Timestamp, DeviceName, InitiatingProcessAccountName, ServiceName = tostring(f.ServiceName), ImagePath = FolderPath, InitiatingProcessFileName
```

**SPL**
```spl
index=wineventlog ((source="WinEventLog:System" EventCode=7045) OR (source="WinEventLog:Security" EventCode=4697)) earliest=-14d
| eval image=coalesce(ImagePath, Service_File_Name)
| eval suspicious=if(match(image,"(?i)(\\\\users\\\\|\\\\temp\\\\|\\\\programdata\\\\|\\\\windows\\\\temp|%comspec%|cmd(\.exe)? /c|powershell|\\\\\\\\[^\\\\]+\\\\admin\$)") OR match(Service_Name,"^[A-Za-z]{8,16}$"),1,0)
| table _time host Service_Name image Service_Account suspicious | sort - suspicious
```

**ES|QL**
```esql
FROM logs-system.system-*, logs-windows.*
| WHERE @timestamp > NOW() - 14 days AND event.code IN ("7045", "4697")
| KEEP @timestamp, host.name, winlog.event_data.ServiceName, winlog.event_data.ImagePath, winlog.event_data.AccountName
| SORT @timestamp DESC
```

**Sigma**
```yaml
title: Service Installed From Suspicious Path or Command Interpreter
id: 95c994ef-b9bf-4555-9b39-db7f7bf8d1a2
status: experimental
description: New Windows service whose ImagePath points to a user-writable path, a share, or a command interpreter.
logsource:
  product: windows
  service: system
detection:
  selection:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
  suspicious:
    ImagePath|contains:
      - '\Users\'
      - '\AppData\'
      - '\ProgramData\'
      - '\Windows\Temp\'
      - '\\\\'
      - 'cmd.exe /c'
      - '%COMSPEC%'
      - 'powershell'
      - 'rundll32'
  condition: selection and suspicious
falsepositives:
  - Software installers that run from ProgramData (verify signature and vendor)
level: high
tags:
  - attack.persistence
  - attack.t1543.003
  - attack.execution
  - attack.t1569.002
```

## 3. Log clearing (1102 / 104) — T1070.001

**KQL (Sentinel)**
```kql
union (SecurityEvent | where EventID == 1102),
      (Event | where EventLog == "System" and EventID == 104)
| where TimeGenerated > ago(30d)
| project TimeGenerated, Computer, EventID, Account, RenderedDescription
```

**SPL**
```spl
index=wineventlog ((source="WinEventLog:Security" EventCode=1102) OR (source="WinEventLog:System" EventCode=104)) earliest=-30d
| table _time host EventCode user Message
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND event.code IN ("1102", "104") AND host.os.family == "windows"
| KEEP @timestamp, host.name, event.code, user.name, winlog.channel
```

**Sigma**
```yaml
title: Windows Event Log Cleared
id: 699cae36-55ca-4904-a2b0-f90c6c86308b
status: stable
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
falsepositives:
  - Documented log maintenance (rare on modern systems; verify change ticket)
level: high
tags:
  - attack.defense-evasion
  - attack.t1070.001
```
Also search for the clearing command itself: `wevtutil cl`, `wevtutil.exe clear-log`, `Clear-EventLog`, `Remove-EventLog`.

## 4. RDP logons (4624 type 10, 1149, outbound mstsc) — T1021.001

**KQL (Sentinel)**
```kql
SecurityEvent
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where EventID == 4624 and LogonType in (10, 7) and Computer has "<host>"
| summarize first=min(TimeGenerated), last=max(TimeGenerated), n=count() by TargetUserName, IpAddress, WorkstationName, LogonType
| order by first asc
```

**KQL (Defender XDR)**
```kql
DeviceLogonEvents
| where Timestamp > ago(30d) and LogonType == "RemoteInteractive"
| where DeviceName =~ "<host>" or RemoteIP == "<ip>"
| summarize first=min(Timestamp), last=max(Timestamp), n=count() by DeviceName, AccountName, RemoteIP, ActionType
```

**SPL**
```spl
index=wineventlog source="WinEventLog:Security" EventCode=4624 (Logon_Type=10 OR Logon_Type=7) host="<host>"
| stats min(_time) AS first max(_time) AS last count BY user src_ip Workstation_Name Logon_Type
| convert ctime(first) ctime(last)
```
1149 (RemoteConnectionManager) is only in SIEM if that channel is forwarded; add it to collection if missing.

**ES|QL**
```esql
FROM logs-system.security-*
| WHERE event.code == "4624" AND winlog.logon.type IN ("RemoteInteractive", "CachedRemoteInteractive") AND host.name == "<host>"
| STATS first = MIN(@timestamp), last = MAX(@timestamp), n = COUNT(*) BY user.name, source.ip
| SORT first
```

## 5. lsass access / credential dumping indicators — T1003.001

**KQL (Sentinel, Sysmon 10 via Event table)**
```kql
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 10
| where EventData has "lsass.exe"
| where EventData has_any ("0x1010","0x1410","0x1438","0x143a","0x1fffff")
| project TimeGenerated, Computer, RenderedDescription
```

**SPL**
```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" (GrantedAccess=0x1010 OR GrantedAccess=0x1410 OR GrantedAccess=0x1438 OR GrantedAccess=0x143a OR GrantedAccess=0x1fffff)
| search NOT SourceImage IN ("*\\MsMpEng.exe","*\\csrss.exe","*\\wininit.exe","*\\svchost.exe")
| table _time host SourceImage GrantedAccess CallTrace
```

**EQL**
```eql
process where event.type == "start" and
  (process.command_line : "*comsvcs*MiniDump*" or
   (process.name : "procdump*.exe" and process.args : "*lsass*") or
   process.command_line : ("*sekurlsa*", "*lsadump*"))
```
Verify allowlists (AV, EDR, backup) per environment; exclusions here are examples.

## 6. Account creation / admin group changes — T1136.001, T1098

**KQL**
```kql
SecurityEvent
| where TimeGenerated > ago(30d) and EventID in (4720, 4722, 4724, 4728, 4732, 4756)
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, TargetUserName, MemberName, TargetSid
```

**SPL**
```spl
index=wineventlog source="WinEventLog:Security" EventCode IN (4720,4722,4724,4728,4732,4756) earliest=-30d
| table _time host EventCode src_user user Group_Name
```

**ES|QL**
```esql
FROM logs-system.security-*
| WHERE @timestamp > NOW() - 30 days AND event.code IN ("4720","4722","4724","4728","4732","4756")
| KEEP @timestamp, host.name, event.code, event.action, user.name, user.target.name, group.name
```

## 7. Prevalence of a binary found on disk

**KQL (Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(30d) and (SHA1 == "<sha1_from_amcache>" or SHA256 == "<sha256>" or FileName =~ "<name>")
| summarize hosts=dcount(DeviceName), first=min(Timestamp), last=max(Timestamp), paths=make_set(FolderPath, 20) by FileName, SHA256
```

**SPL**
```spl
index=sysmon (EventCode=1 OR EventCode=11) (Hashes="*<sha256>*" OR Image="*\\<name>" OR TargetFilename="*\\<name>") earliest=-30d
| stats dc(host) AS hosts min(_time) AS first max(_time) AS last values(Image) AS paths
```

**ES|QL**
```esql
FROM logs-endpoint.events.*
| WHERE @timestamp > NOW() - 30 days AND (file.hash.sha256 == "<sha256>" OR process.hash.sha256 == "<sha256>" OR file.name == "<name>")
| STATS hosts = COUNT_DISTINCT(host.name), first = MIN(@timestamp), last = MAX(@timestamp) BY file.name
```
Note: Amcache stores **SHA-1** of the first 31.4 MB; for files larger than that it will not match the full-file SHA-1.

## 8. Scheduled task created / WMI subscription — T1053.005, T1546.003

**KQL (Sentinel)**
```kql
SecurityEvent
| where TimeGenerated > ago(30d) and EventID in (4698, 4702)
| extend TaskName = tostring(parse_xml(EventData).EventData.Data[4]["#text"])
| project TimeGenerated, Computer, SubjectUserName, EventID, EventData
```

**SPL**
```spl
(index=wineventlog source="WinEventLog:Security" EventCode IN (4698,4702)) OR (index=sysmon EventCode IN (19,20,21))
| table _time host EventCode Task_Name Command Consumer Destination
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND (event.code IN ("4698","4702") OR (event.module == "sysmon" AND event.code IN ("19","20","21")))
| KEEP @timestamp, host.name, event.code, winlog.event_data.TaskName, winlog.event_data.Destination
```
