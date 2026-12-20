# Lateral movement query pack

Same logic in several dialects. Table, index and field names are **examples** from common default schemas
(Microsoft Sentinel `SecurityEvent`/`WindowsEvent`, Defender XDR advanced hunting, Splunk with the Windows TA
(`XmlWinEventLog`), Elastic ECS with winlogbeat/Elastic Defend). **Validate every field name, index and event
channel against your local schema before running.** Use `query-translator` for other dialects.
Placeholders: `<…>`. Default hunt window 14 d; baseline 30 d before it.

## 1. Authentication graph (remote logons, new edges)

**KQL (Sentinel, SecurityEvent)**
```kql
let hunt = 14d; let base = 44d;
let Remote = SecurityEvent
| where TimeGenerated > ago(base) and EventID == 4624 and LogonType in (3, 10)
| where TargetUserName !endswith "$" and TargetUserName !in~ ("ANONYMOUS LOGON")
| where isnotempty(IpAddress) and IpAddress !in ("-", "::1", "127.0.0.1")
| project TimeGenerated, Dst = Computer, SrcIp = IpAddress, SrcName = WorkstationName,
          Account = strcat(TargetDomainName, "\\", TargetUserName), LogonType, AuthenticationPackageName, KeyLength;
let Baseline = Remote | where TimeGenerated < ago(hunt) | distinct SrcIp, Dst, Account, LogonType;
Remote | where TimeGenerated >= ago(hunt)
| summarize first = min(TimeGenerated), last = max(TimeGenerated), n = count(),
            pkgs = make_set(AuthenticationPackageName) by SrcIp, SrcName, Dst, Account, LogonType
| join kind=leftanti Baseline on SrcIp, Dst, Account, LogonType
| order by first asc
```

**SPL**
```spl
index=wineventlog source="XmlWinEventLog:Security" EventCode=4624 (Logon_Type=3 OR Logon_Type=10) earliest=-44d
  NOT user="*$" NOT user="ANONYMOUS LOGON" NOT src IN ("-","::1","127.0.0.1")
| eval period=if(_time < relative_time(now(),"-14d"),"baseline","hunt")
| stats min(_time) AS first max(_time) AS last count values(Authentication_Package) AS pkgs
        values(period) AS periods BY src, Workstation_Name, dest, user, Logon_Type
| where mvcount(periods)=1 AND periods="hunt"
| convert ctime(first) ctime(last) | sort first
```

**ES|QL**
```esql
FROM logs-system.security-*, winlogbeat-*
| WHERE @timestamp > NOW() - 44 days AND event.code == "4624"
  AND winlog.event_data.LogonType IN ("3", "10")
  AND NOT user.name LIKE "*$" AND source.ip IS NOT NULL
| EVAL period = CASE(@timestamp < NOW() - 14 days, "baseline", "hunt")
| STATS first = MIN(@timestamp), n = COUNT(*), periods = VALUES(period)
    BY source.ip, host.name, user.domain, user.name, winlog.event_data.LogonType
| WHERE MV_COUNT(periods) == 1 AND periods == "hunt"
| SORT first ASC
```

**Zeek (NDR, no Windows logs)**: build edges from `ntlm.log` (`client`, `server_nb_computer_name`, `username`,
`success`), `kerberos.log` (`client`, `service`, `cipher`), `rdp.log` (`cookie`), `smb_mapping.log` (`path` ending
`ADMIN$`/`C$`), `dce_rpc.log` (`endpoint`, `operation`). Key on `id.orig_h → id.resp_h`.

## 2. Pass-the-hash indicators

**KQL**: NTLM network logon by privileged account with `KeyLength=0`, and type 9 on source
```kql
SecurityEvent
| where TimeGenerated > ago(14d)
| where (EventID == 4624 and LogonType == 3 and AuthenticationPackageName == "NTLM"
         and LogonProcessName has "NtLmSsp" and KeyLength == 0 and TargetUserName !endswith "$"
         and TargetUserName !~ "ANONYMOUS LOGON")
     or (EventID == 4624 and LogonType == 9 and LogonProcessName has "seclogo")
| project TimeGenerated, Computer, EventID, LogonType, TargetUserName, TargetDomainName, IpAddress, WorkstationName, ProcessName
```

**SPL**
```spl
index=wineventlog EventCode=4624 earliest=-14d
  ((Logon_Type=3 Authentication_Package=NTLM Key_Length=0 NOT user="*$" NOT user="ANONYMOUS LOGON")
   OR (Logon_Type=9 Logon_Process=seclogo))
| table _time host Logon_Type user src Workstation_Name Process_Name
```

**EQL (Elastic)**: type 9 followed by lsass access on the same host
```eql
sequence by host.id with maxspan=30m
  [process where event.code == "10" and winlog.event_data.TargetImage : "*\\lsass.exe"]
  [authentication where event.code == "4624" and winlog.event_data.LogonType == "9"]
```
(Order may be reversed in real intrusions; run both orders, or use `any` with `until`.)

**Sigma (detection candidate)**
```yaml
title: Logon With NewCredentials Via Seclogo (Possible Pass-the-Hash)
status: experimental
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: 4624
    LogonType: 9
    LogonProcessName: seclogo
    AuthenticationPackageName: Negotiate
  condition: selection
falsepositives: [Legitimate runas /netonly usage by administrators]
level: medium
tags: [attack.lateral_movement, attack.t1550.002]
```

## 3. Kerberos: RC4 tickets, Kerberoasting burst, tickets without TGT

**KQL**
```kql
SecurityEvent
| where TimeGenerated > ago(14d) and EventID == 4769
| extend Svc = extract(@"ServiceName\">([^<]+)", 1, EventData),
         User = extract(@"TargetUserName\">([^<]+)", 1, EventData), Ip = extract(@"IpAddress\">([^<]+)", 1, EventData),
         Etype = extract(@"TicketEncryptionType\">([^<]+)", 1, EventData)
| where Etype == "0x17" and Svc !endswith "$" and Svc !~ "krbtgt"
| summarize spns = dcount(Svc), svcs = make_set(Svc, 50), first = min(TimeGenerated) by User, Ip, bin(TimeGenerated, 10m)
| where spns >= 5
```
(If your workspace parses 4769 into columns, use them directly instead of `extract`.)

**SPL**
```spl
index=wineventlog EventCode=4769 Ticket_Encryption_Type=0x17 earliest=-14d NOT Service_Name="*$" NOT Service_Name=krbtgt
| bin _time span=10m
| stats dc(Service_Name) AS spns values(Service_Name) AS svcs BY _time, Account_Name, Client_Address
| where spns>=5
```

**ES|QL**
```esql
FROM logs-system.security-*, winlogbeat-*
| WHERE @timestamp > NOW() - 14 days AND event.code == "4769"
  AND winlog.event_data.TicketEncryptionType == "0x17"
  AND NOT winlog.event_data.ServiceName LIKE "*$" AND winlog.event_data.ServiceName != "krbtgt"
| EVAL bucket = DATE_TRUNC(10 minutes, @timestamp)
| STATS spns = COUNT_DISTINCT(winlog.event_data.ServiceName) BY bucket, user.name, source.ip
| WHERE spns >= 5
```

Ticket without TGT (pass-the-ticket heuristic): for each `(account, client IP)` with 4769 in the window, check
for any 4768 from the same pair in the previous 10 h (default TGT lifetime). Missing 4768 → candidate. Expect
FPs from DC log gaps and multiple DCs: query all DCs.

## 4. Remote service creation (PsExec, Impacket, SMBexec)

**KQL**
```kql
union (SecurityEvent | where EventID == 4697
        | project TimeGenerated, Computer, ServiceName = extract(@"ServiceName\">([^<]+)",1,EventData),
                  ImagePath = extract(@"ServiceFileName\">([^<]+)",1,EventData), Subject = SubjectUserName),
      (Event | where EventLog == "System" and EventID == 7045
        | project TimeGenerated, Computer, ServiceName = extract(@"ServiceName\">([^<]+)",1,EventData),
                  ImagePath = extract(@"ImagePath\">([^<]+)",1,EventData), Subject = "")
| where TimeGenerated > ago(14d)
| where ImagePath matches regex @"(?i)(PSEXESVC|\\ADMIN\$\\|\\\\127\.0\.0\.1\\|%COMSPEC%|cmd(\.exe)? /[qc]|powershell.*-e(nc)? |\\Windows\\[a-z0-9]{8}\.exe|\\Temp\\|\\ProgramData\\|\\Users\\Public\\)"
   or ServiceName matches regex @"^[A-Za-z]{4,8}$" and ImagePath has_any ("cmd", "powershell", "rundll32", "mshta")
```

**Defender XDR**
```kql
DeviceEvents
| where Timestamp > ago(14d) and ActionType == "ServiceInstalled"
| extend Svc = tostring(parse_json(AdditionalFields).ServiceName), ImagePath = FolderPath
| join kind=inner (DeviceLogonEvents | where LogonType == "Network" and ActionType == "LogonSuccess"
    | project LogonTime = Timestamp, DeviceId, RemoteIP, LogonAccount = AccountName) on DeviceId
| where LogonTime between ((Timestamp - 60s) .. Timestamp)
| project Timestamp, DeviceName, Svc, ImagePath, RemoteIP, LogonAccount
```
(Field names inside `AdditionalFields` differ by build; inspect a sample first.)

**SPL**
```spl
index=wineventlog ((source="XmlWinEventLog:System" EventCode=7045) OR (source="XmlWinEventLog:Security" EventCode=4697)) earliest=-14d
| eval image=coalesce(ImagePath, Service_File_Name), svc=coalesce(ServiceName, Service_Name)
| regex image="(?i)(PSEXESVC|ADMIN\$|127\.0\.0\.1|%COMSPEC%|cmd(\.exe)? /[qc]|powershell.*-e(nc)? |\\\\Temp\\\\|\\\\ProgramData\\\\)"
| table _time host svc image Subject_Account_Name
```

**Sigma (detection candidate)**
```yaml
title: Service Install With Impacket/PsExec-like Command
status: experimental
logsource: {product: windows, service: system}
detection:
  selection:
    Provider_Name: Service Control Manager
    EventID: 7045
  cmd:
    ImagePath|contains:
      - '\\127.0.0.1\ADMIN$\'
      - '%COMSPEC%'
      - 'cmd.exe /Q /c'
      - 'PSEXESVC'
  condition: selection and cmd
falsepositives: [Sanctioned PsExec use by admins (filter by source host / account)]
level: high
tags: [attack.execution, attack.t1569.002, attack.lateral_movement, attack.t1021.002]
```

## 5. WMI / WinRM / DCOM remote execution on destination

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("wmiprvse.exe", "wsmprovhost.exe", "mmc.exe", "dllhost.exe")
   or (InitiatingProcessFileName =~ "explorer.exe" and InitiatingProcessCommandLine has "-Embedding")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe", "cscript.exe", "wscript.exe")
| where not(InitiatingProcessFileName =~ "wmiprvse.exe" and ProcessCommandLine has_any ("<known-mgmt-script>"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```

**SPL (Sysmon)**
```spl
index=sysmon EventCode=1 earliest=-14d
  ParentImage IN ("*\\wmiprvse.exe","*\\wsmprovhost.exe","*\\mmc.exe")
  Image IN ("*\\cmd.exe","*\\powershell.exe","*\\pwsh.exe","*\\rundll32.exe","*\\mshta.exe","*\\regsvr32.exe")
| stats count min(_time) AS first values(CommandLine) AS cmds BY host, User, ParentImage, Image
| sort first
```

**EQL**: Impacket wmiexec/smbexec output redirection
```eql
process where event.type == "start" and process.name : "cmd.exe" and
  process.args : ("\\\\127.0.0.1\\ADMIN$\\__*", "\\\\127.0.0.1\\C$\\__*") and
  process.parent.name : ("wmiprvse.exe", "services.exe")
```

## 6. Remote scheduled tasks

**KQL**
```kql
SecurityEvent
| where TimeGenerated > ago(14d) and EventID in (4698, 4702)
| extend TaskName = extract(@"TaskName\">([^<]+)",1,EventData), TaskXml = extract(@"TaskContent\">(.+)</Data>",1,EventData)
| extend Cmd = extract(@"<Command>([^<]+)</Command>",1,TaskXml)
| join kind=inner (SecurityEvent | where EventID == 4624 and LogonType == 3 | project LogonTime = TimeGenerated, Computer, SrcIp = IpAddress, TargetLogonId) on Computer
| where LogonTime between ((TimeGenerated - 2m) .. TimeGenerated)
| project TimeGenerated, Computer, SubjectUserName, TaskName, Cmd, SrcIp
```

**SPL**
```spl
index=wineventlog EventCode=4698 earliest=-14d
| rex field=Task_Content "<Command>(?<cmd>[^<]+)</Command>"
| search cmd IN ("*\\Temp\\*","*\\ProgramData\\*","*\\Users\\Public\\*","*powershell*","*cmd*","\\\\*")
| table _time host Account_Name Task_Name cmd
```

## 7. Admin share access and tool transfer

**SPL** (needs 5140/5145 auditing)
```spl
index=wineventlog EventCode=5145 earliest=-14d Share_Name IN ("\\\\*\\ADMIN$","\\\\*\\C$")
  (Relative_Target_Name="*.exe" OR Relative_Target_Name="*.dll" OR Relative_Target_Name="*.bat" OR Relative_Target_Name="*.ps1")
| stats count values(Relative_Target_Name) AS files BY host, Source_Address, Account_Name
```

**KQL (Defender XDR)**: executables written by SMB (`System` PID 4 / `ntoskrnl`)
```kql
DeviceFileEvents
| where Timestamp > ago(14d) and ActionType == "FileCreated"
| where InitiatingProcessId == 4 or InitiatingProcessFileName =~ "ntoskrnl.exe"
| where FileName endswith_cs ".exe" or FileName endswith ".dll" or FileName endswith ".ps1" or FileName endswith ".bat"
| project Timestamp, DeviceName, FolderPath, FileName, RequestSourceIP, RequestAccountName, SHA256
```

**ES|QL**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 14 days AND event.action == "creation" AND process.pid == 4
  AND file.extension IN ("exe", "dll", "ps1", "bat", "sys")
| STATS n = COUNT(*), files = VALUES(file.path) BY host.name, user.name
```

## 8. RDP chains and suspicious RDP

**KQL**: RDP hop chains within 2 h (requires IP-to-hostname resolution)
```kql
let ipmap = DeviceNetworkInfo | where Timestamp > ago(15d)
  | mv-expand ip = parse_json(IPAddresses) | extend Ip = tostring(ip.IPAddress)
  | summarize by Ip, SrcHost = toupper(tostring(split(DeviceName, ".")[0]));
let rdp = SecurityEvent | where TimeGenerated > ago(14d) and EventID == 4624 and LogonType == 10
  | project T = TimeGenerated, Dst = toupper(tostring(split(Computer, ".")[0])), Ip = IpAddress, User = TargetUserName
  | join kind=leftouter ipmap on Ip;
rdp | join kind=inner (rdp | project T2 = T, Dst2 = Dst, Hop2Src = SrcHost, User2 = User) on $left.Dst == $right.Hop2Src
| where T2 between (T .. T + 2h)
| project Hop1 = strcat(SrcHost, " -> ", Dst), T, User, Hop2 = strcat(Hop2Src, " -> ", Dst2), T2, User2
```
(IP-to-host mapping is time-dependent; with DHCP churn, constrain the map to the hunt window.)

**SPL**: session hijack and restricted admin
```spl
index=sysmon EventCode=1 earliest=-14d ((Image="*\\tscon.exe" User="NT AUTHORITY\\SYSTEM") OR (Image="*\\mstsc.exe" CommandLine="*/restrictedadmin*"))
| table _time host User ParentImage CommandLine
```

## 9. SSH lateral movement (Linux)

**SPL**
```spl
index=linux sourcetype=linux_secure "Accepted" earliest=-44d
| rex "Accepted (?<method>\S+) for (?<user>\S+) from (?<src>\S+) port \d+ ssh2(: (?<keytype>\S+) (?<fp>\S+))?"
| eval period=if(_time < relative_time(now(),"-14d"),"baseline","hunt")
| stats min(_time) AS first values(period) AS periods values(fp) AS keys BY host, user, src, method
| where mvcount(periods)=1 AND periods="hunt"
```

**KQL (Syslog table)**
```kql
Syslog
| where TimeGenerated > ago(14d) and ProcessName == "sshd" and SyslogMessage startswith "Accepted"
| parse SyslogMessage with "Accepted " Method " for " User " from " Src " port " * 
| summarize first = min(TimeGenerated), dsts = dcount(HostName) by User, Src, Method
| where dsts >= 5 or User == "root"
```

**ES|QL**
```esql
FROM logs-system.auth-*
| WHERE @timestamp > NOW() - 14 days AND process.name == "sshd" AND event.outcome == "success"
| STATS dsts = COUNT_DISTINCT(host.name), first = MIN(@timestamp) BY user.name, source.ip
| WHERE dsts >= 5 OR user.name == "root"
```

**osquery** (on a suspected bastion/pivot)
```sql
SELECT p.pid, p.name, p.cmdline, s.remote_address, s.remote_port
FROM processes p JOIN process_open_sockets s USING (pid)
WHERE p.name IN ('ssh','sshd') AND s.remote_port = 22;
```

## 10. DCSync (escalation check)
```kql
SecurityEvent
| where TimeGenerated > ago(14d) and EventID == 4662
| where Properties has_any ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "89e95b76-444d-4c62-991a-0facbeda640c")
| where SubjectUserName !endswith "$"
| project TimeGenerated, Computer, SubjectUserName, SubjectDomainName
```
(Computer accounts of DCs are expected; any user account, or a non-DC machine account, is not.)
