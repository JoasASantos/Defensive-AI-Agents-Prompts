# Memory forensics corroboration queries

Memory is one point in time. These queries check endpoint telemetry around it. Table and field names are
**examples** from common default schemas (Microsoft Defender XDR / Sentinel, Splunk with Sysmon TA, Elastic
ECS / Elastic Defend). **Validate every field, index and table name against your local schema before running.**
Replace `<…>` placeholders. Default window: 7 days before acquisition up to acquisition time.

## 1. LSASS access by non-security processes (credential theft, T1003.001)

**KQL (Defender XDR)**
```kql
DeviceEvents
| where Timestamp > ago(7d) and DeviceName =~ "<host>"
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ ("MsMpEng.exe","MsSense.exe","csrss.exe","wininit.exe","svchost.exe","lsm.exe")
| project Timestamp, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessSHA256,
          InitiatingProcessAccountName, AdditionalFields
```

**KQL (Sentinel, Sysmon via Event table)**
```kql
Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 10 and Computer startswith "<host>"
| where EventData has "lsass.exe"
| extend SourceImage = extract(@"Name=""SourceImage"">([^<]+)<", 1, EventData),
         TargetImage = extract(@"Name=""TargetImage"">([^<]+)<", 1, EventData),
         GrantedAccess = extract(@"Name=""GrantedAccess"">([^<]+)<", 1, EventData)
| where TargetImage endswith @"\lsass.exe"
| project TimeGenerated, Computer, SourceImage, TargetImage, GrantedAccess
```

**SPL (Sysmon)**
```spl
index=<sysmon_index> sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10 host="<host>"
  TargetImage="*\\lsass.exe"
  NOT SourceImage IN ("*\\MsMpEng.exe","*\\csrss.exe","*\\wininit.exe","*\\svchost.exe")
| stats count min(_time) AS first max(_time) AS last values(GrantedAccess) AS access values(CallTrace) AS calltrace
  BY SourceImage, SourceUser
| convert ctime(first) ctime(last)
```

**ES|QL (Elastic, Sysmon via Winlogbeat)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND host.name == "<host>"
  AND event.code == "10" AND winlog.event_data.TargetImage LIKE "*lsass.exe"
| STATS n = COUNT(*), access = VALUES(winlog.event_data.GrantedAccess)
  BY process.executable, user.name
| SORT n DESC
```

**Sigma**
```yaml
title: Suspicious LSASS Process Access With Dump-Typical Rights
id: 645d7960-7b49-4033-895e-da4b165eb458
status: experimental
description: Non-security process opens lsass.exe with access masks commonly used by credential dumpers.
references:
  - https://attack.mitre.org/techniques/T1003/001/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.credential-access
  - attack.t1003.001
logsource:
  product: windows
  category: process_access
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1fffff'
  filter_known:
    SourceImage|endswith:
      - '\MsMpEng.exe'
      - '\csrss.exe'
      - '\wininit.exe'
      - '\wmiprvse.exe'
  condition: selection and not filter_known
falsepositives:
  - EDR/AV agents, backup and monitoring tools; baseline and add exact paths per environment
level: high
```

## 2. Injection telemetry around a suspect PID (T1055)

**KQL (Defender XDR)**
```kql
DeviceEvents
| where Timestamp > ago(7d) and DeviceName =~ "<host>"
| where ActionType in ("CreateRemoteThreadApiCall","QueueUserApcRemoteApiCall","NtAllocateVirtualMemoryRemoteApiCall",
                       "NtMapViewOfSectionRemoteApiCall","SetThreadContextRemoteApiCall","WriteToLsassProcessMemory")
| project Timestamp, ActionType, InitiatingProcessFileName, InitiatingProcessId, FileName, ProcessId,
          InitiatingProcessCommandLine
| order by Timestamp asc
```

**SPL (Sysmon EID 8 CreateRemoteThread)**
```spl
index=<sysmon_index> EventCode=8 host="<host>"
| table _time SourceImage SourceProcessId TargetImage TargetProcessId StartAddress StartModule StartFunction
| sort _time
```
(`StartModule` empty → thread starts in non-image memory: matches a malfind hit.)

**ES|QL (Elastic Defend)**
```esql
FROM logs-endpoint.events.api-*
| WHERE @timestamp > NOW() - 7 days AND host.name == "<host>"
  AND process.Ext.api.name IN ("WriteProcessMemory","VirtualProtect","SetThreadContext","QueueUserAPC","MapViewOfFile2")
| KEEP @timestamp, process.name, process.pid, process.Ext.api.name, Target.process.name, Target.process.pid
| SORT @timestamp
```

## 3. Lineage of a process found in memory (compare with `pstree` / `cmdline`)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and DeviceName =~ "<host>"
| where ProcessId == <pid> or InitiatingProcessId == <pid>
| project Timestamp, FileName, ProcessId, ProcessCommandLine, SHA256, InitiatingProcessFileName,
          InitiatingProcessId, InitiatingProcessCommandLine, AccountName
| order by Timestamp asc
```

**SPL (Sysmon EID 1)**
```spl
index=<sysmon_index> EventCode=1 host="<host>" (ProcessId=<pid> OR ParentProcessId=<pid>)
| table _time Image ProcessId CommandLine Hashes ParentImage ParentProcessId ParentCommandLine User
| sort _time
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND host.name == "<host>" AND event.category == "process"
  AND (process.pid == <pid> OR process.parent.pid == <pid>)
| KEEP @timestamp, process.name, process.pid, process.command_line, process.hash.sha256,
       process.parent.name, process.parent.pid, user.name
| SORT @timestamp
```
PIDs are reused: always match on PID **and** process start time (memory `CreateTime`).

## 4. Network corroboration for a memory socket

**KQL**
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d) and DeviceName =~ "<host>" and RemoteIP == "<ip>"
| summarize first=min(Timestamp), last=max(Timestamp), n=count() by InitiatingProcessFileName, InitiatingProcessId, RemotePort
```

**SPL**
```spl
index=<sysmon_index> EventCode=3 host="<host>" DestinationIp="<ip>"
| stats min(_time) AS first max(_time) AS last count BY Image ProcessId DestinationPort
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND host.name == "<host>" AND destination.ip == "<ip>"
| STATS first = MIN(@timestamp), last = MAX(@timestamp), n = COUNT(*) BY process.name, process.pid, destination.port
```
Regular intervals between connections (low jitter) support a beacon hypothesis; hand off to the
network/hunting skills for beacon analysis.
