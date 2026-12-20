# Ransomware response query pack

Same logic in several dialects. Tables, indexes and fields are **examples** from common default schemas
(Microsoft Defender XDR / Sentinel, Splunk with Sysmon or CIM, Elastic Defend / ECS). **Validate every field,
table and index against your local schema before running**, and adjust thresholds to your environment.
Replace `<…>` placeholders. Default window: 30 days before first impact for root cause, last 24 h for active spread.

## 1. Mass file rename / modification by one process (T1486)

**KQL (Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(24h)
| where ActionType in ("FileRenamed", "FileModified", "FileCreated")
| extend ext = tostring(split(FileName, ".")[-1])
| summarize files = count(), dirs = dcount(FolderPath), exts = make_set(ext, 10),
            first = min(Timestamp), last = max(Timestamp)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 1m)
| where files >= 100 or dirs >= 20
| order by files desc
```

**SPL (Sysmon EventCode 11 file create / 2 or vendor rename events)**
```spl
index=<edr_or_sysmon> (EventCode=11 OR EventCode=2 OR action="renamed") earliest=-24h
| bin _time span=1m
| rex field=TargetFilename "\.(?<ext>[^\.\\\\]+)$"
| rex field=TargetFilename "^(?<dir>.*)\\\\[^\\\\]+$"
| stats count AS files dc(dir) AS dirs values(ext) AS exts BY _time host Image User
| where files>=100 OR dirs>=20 | sort - files
```

**ES|QL (Elastic Defend)**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 24 hours AND event.action IN ("rename", "modification", "creation")
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS files = COUNT(*), dirs = COUNT_DISTINCT(file.directory), exts = VALUES(file.extension)
    BY host.name, process.name, user.name, minute
| WHERE files >= 100 OR dirs >= 20
| SORT files DESC
```

## 2. Ransom-note fan-out (same filename in many directories)

**KQL**
```kql
DeviceFileEvents
| where Timestamp > ago(24h) and ActionType == "FileCreated"
| where FileName matches regex @"(?i)(readme|recover|decrypt|restore|how_to|!!!).*\.(txt|hta|html)$"
| summarize dirs = dcount(FolderPath), hosts = dcount(DeviceName), first = min(Timestamp)
    by FileName, InitiatingProcessFileName
| where dirs >= 10
```

**SPL**
```spl
index=<edr_or_sysmon> EventCode=11 earliest=-24h
| regex TargetFilename="(?i)(readme|recover|decrypt|restore|how_to|!!!)[^\\\\]*\.(txt|hta|html)$"
| rex field=TargetFilename "(?<dir>.*)\\\\(?<fname>[^\\\\]+)$"
| stats dc(dir) AS dirs dc(host) AS hosts min(_time) AS first BY fname Image | where dirs>=10
```

**ES|QL**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 24 hours AND event.action == "creation"
  AND file.name RLIKE "(?i).*(readme|recover|decrypt|restore|how_to).*\\.(txt|hta|html)"
| STATS dirs = COUNT_DISTINCT(file.directory), hosts = COUNT_DISTINCT(host.name), first = MIN(@timestamp)
    BY file.name, process.name
| WHERE dirs >= 10
```

## 3. Inhibit system recovery (T1490)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has_any ("delete shadows", "resize shadowstorage"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy" and ProcessCommandLine has "delete")
     or (FileName =~ "wbadmin.exe" and ProcessCommandLine has_any ("delete catalog", "delete systemstatebackup", "delete backup"))
     or (FileName =~ "bcdedit.exe" and ProcessCommandLine has_any ("recoveryenabled no", "ignoreallfailures"))
     or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has "Win32_ShadowCopy" and ProcessCommandLine has_any ("Delete", "Remove-"))
     or (FileName =~ "diskshadow.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```

**SPL (CIM Endpoint.Processes)**
```spl
| tstats summariesonly=false count min(_time) AS first max(_time) AS last
  from datamodel=Endpoint.Processes
  where (Processes.process_name="vssadmin.exe" Processes.process="*delete*shadows*")
     OR (Processes.process_name="vssadmin.exe" Processes.process="*resize*shadowstorage*")
     OR (Processes.process_name="wmic.exe" Processes.process="*shadowcopy*delete*")
     OR (Processes.process_name="wbadmin.exe" Processes.process="*delete*")
     OR (Processes.process_name="bcdedit.exe" (Processes.process="*recoveryenabled*no*" OR Processes.process="*ignoreallfailures*"))
     OR (Processes.process="*Win32_ShadowCopy*" (Processes.process="*Delete*" OR Processes.process="*Remove-*"))
  by Processes.dest Processes.user Processes.parent_process_name Processes.process
```

**EQL (Elastic)**
```eql
process where event.type == "start" and
 ((process.name : "vssadmin.exe" and process.args : ("delete", "resize") and process.args : ("shadows", "shadowstorage")) or
  (process.name : "wmic.exe" and process.args : "shadowcopy" and process.args : "delete") or
  (process.name : "wbadmin.exe" and process.args : "delete") or
  (process.name : "bcdedit.exe" and process.args : ("recoveryenabled", "bootstatuspolicy")) or
  (process.name : ("powershell.exe", "pwsh.exe") and process.command_line : "*Win32_ShadowCopy*"))
```

**Sigma**
```yaml
title: Shadow Copy or Backup Catalog Deletion
id: 16440101-86e1-4a3f-a9a4-64893cd47512
status: experimental
description: Detects commands that delete Volume Shadow Copies, backup catalogs or disable Windows recovery, typical before ransomware encryption.
references:
  - https://attack.mitre.org/techniques/T1490/
author: BlueTeamSkills
date: 2026-01-01
tags:
  - attack.impact
  - attack.t1490
logsource:
  category: process_creation
  product: windows
detection:
  selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all: ['delete', 'shadows']
  selection_wmic:
    Image|endswith: '\wmic.exe'
    CommandLine|contains|all: ['shadowcopy', 'delete']
  selection_wbadmin:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains: 'delete'
  selection_bcdedit:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains:
      - 'recoveryenabled no'
      - 'ignoreallfailures'
  condition: 1 of selection_*
falsepositives:
  - Backup software pruning its own snapshots (check signed parent and schedule)
  - Administrators resizing shadow storage under a change ticket
level: high
```

## 4. Service stop and security-tool tampering (T1489, T1562.001, T1070.001)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName in~ ("sc.exe", "net.exe", "net1.exe", "taskkill.exe") and ProcessCommandLine has_any ("stop", "config", "/im", "/f"))
     or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("Set-MpPreference", "Add-MpPreference", "Stop-Service"))
     or (FileName =~ "wevtutil.exe" and ProcessCommandLine has_any (" cl ", "clear-log"))
| summarize cmds = count(), samples = make_set(ProcessCommandLine, 20) by DeviceName, AccountName, bin(Timestamp, 10m)
| where cmds >= 5
```

**SPL**
```spl
index=<edr_or_sysmon> EventCode=1 earliest=-7d
  ((Image="*\\sc.exe" OR Image="*\\net.exe" OR Image="*\\net1.exe" OR Image="*\\taskkill.exe") (CommandLine="*stop*" OR CommandLine="*config*" OR CommandLine="*/im*"))
  OR (CommandLine="*Set-MpPreference*" OR CommandLine="*Add-MpPreference*" OR CommandLine="*Stop-Service*")
  OR (Image="*\\wevtutil.exe" CommandLine="* cl *")
| bin _time span=10m | stats count AS cmds values(CommandLine) AS samples BY _time host User | where cmds>=5
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND event.type == "start"
  AND (process.name IN ("sc.exe", "net.exe", "net1.exe", "taskkill.exe", "wevtutil.exe")
       OR process.command_line LIKE "*Set-MpPreference*" OR process.command_line LIKE "*Add-MpPreference*")
| EVAL w = DATE_TRUNC(10 minutes, @timestamp)
| STATS cmds = COUNT(*), samples = VALUES(process.command_line) BY host.name, user.name, w
| WHERE cmds >= 5
```
Also check Windows Security 1102 (audit log cleared), System 7045 (new service), 7036/7040 (service state / start type changed) and EDR "sensor tamper / heartbeat lost" alerts.

## 5. Lateral movement and deployment (T1021.002, T1569.002, T1047, T1484.001)

**KQL: remote service creation and PsExec-like patterns**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (InitiatingProcessFileName in~ ("services.exe", "wmiprvse.exe") and FileName !in~ ("svchost.exe", "msiexec.exe"))
     or FileName in~ ("psexec.exe", "psexesvc.exe", "paexec.exe")
| summarize hosts = dcount(DeviceName), first = min(Timestamp), last = max(Timestamp), samples = make_set(ProcessCommandLine, 10)
    by AccountName, FileName, SHA256
| where hosts >= 5
| order by hosts desc
```

**SPL: new services across many hosts (Windows System 7045)**
```spl
index=<wineventlog> EventCode=7045 earliest=-7d
| stats dc(host) AS hosts min(_time) AS first values(ImagePath) AS images BY Service_Name Service_Account
| where hosts>=5 | sort - hosts
```

**ES|QL: GPO changes (Windows 5136 on group policy containers)**
```esql
FROM logs-system.security-*
| WHERE @timestamp > NOW() - 30 days AND event.code == "5136"
  AND winlog.event_data.ObjectClass == "groupPolicyContainer"
| STATS changes = COUNT(*), attrs = VALUES(winlog.event_data.AttributeLDAPDisplayName)
    BY winlog.event_data.SubjectUserName, winlog.event_data.ObjectDN
```

**KQL: DCSync from a non-DC (T1003.006), Windows 4662 with replication GUIDs**
```kql
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4662
| where Properties has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
| where SubjectUserName !endswith "$"          // DC machine accounts replicate legitimately
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName, Properties
```
Legitimate non-DC replicators: Entra Connect / directory sync accounts, some identity-governance tools. Validate against a list.

## 6. Exfiltration before encryption (T1567.002, T1048, T1560.001)

**KQL: known transfer / archive tools**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName in~ ("rclone.exe", "megasync.exe", "megacmd.exe", "restic.exe", "winscp.exe", "filezilla.exe", "7z.exe", "7za.exe", "rar.exe", "winrar.exe")
     or ProcessCommandLine has_any ("rclone", " copy ", "mega:", "--transfers", " -hp", " -p")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, SHA256
```
(Renamed binaries are common: also search by `ProcessVersionInfoOriginalFileName` and command-line flags such as `--transfers`, `--multi-thread-streams`, `--no-check-certificate`.)

**SPL: outbound volume per source to rare destinations (CIM Network_Traffic)**
```spl
| tstats summariesonly=false sum(All_Traffic.bytes_out) AS bytes_out dc(All_Traffic.dest) AS dests
  from datamodel=Network_Traffic where All_Traffic.direction="outbound" earliest=-30d
  by All_Traffic.src All_Traffic.dest _time span=1d
| where bytes_out > 1073741824
| sort - bytes_out
```

**ES|QL: firewall / flow logs**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND network.direction IN ("outbound", "egress")
| STATS bytes_out = SUM(source.bytes), sessions = COUNT(*) BY source.ip, destination.ip, destination.as.organization.name
| WHERE bytes_out > 1073741824
| SORT bytes_out DESC
```
Thresholds: start with > 1 GB per source/destination/day to a destination not seen in the previous 30 days,
or > 3× the source's 30-day daily p95. Exclude sanctioned backup and sync destinations explicitly.

## 7. Initial access candidates

- VPN / remote access: successful logins without MFA, from new countries/ASNs, or for accounts that never used VPN before, in the 90 days before first impact (`siem.search` over VPN logs; `idp.signin_logs`).
- RDP exposed to internet: Windows 4624 LogonType 10 with external `IpAddress`.
- Remote-access tools (T1219) first seen in the window: `AnyDesk`, `ScreenConnect`, `Atera`, `Splashtop`, `TeamViewer`, `NetSupport` process starts by hosts first-seen date.
- Edge device exploitation: `vuln.findings` for internet-facing VPN, firewall, file-transfer and remote-management appliances; compare with known exploited vulnerabilities and device logs around the earliest activity.
