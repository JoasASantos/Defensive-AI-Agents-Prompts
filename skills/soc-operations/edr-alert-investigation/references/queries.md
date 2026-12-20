# EDR investigation query pack

Tables and fields are **examples** (Microsoft Defender XDR advanced hunting, Splunk with Sysmon / Endpoint data
model, Elastic Defend / ECS). **Validate against your local schema.** Replace `<…>`. Prefer process entity IDs
(`ProcessUniqueId`/`process.entity_id`/Sysmon `ProcessGuid`) over PIDs.

## 1. Rebuild the process tree

**KQL: ancestry (3 levels) and children**
```kql
let h = "<host>"; let t = datetime(<alert_time>); let pid = <pid>;
DeviceProcessEvents
| where DeviceName =~ h and Timestamp between ((t - 1d) .. (t + 4h))
| where ProcessId == pid or InitiatingProcessId == pid
| project Timestamp, ActionType, FileName, ProcessId, ProcessCommandLine, AccountName, SHA256,
          InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCommandLine,
          InitiatingProcessParentFileName, InitiatingProcessParentId, FolderPath
| order by Timestamp asc
```
Repeat with the parent's PID for further ancestry; confirm with `InitiatingProcessCreationTime` to avoid PID reuse.

**SPL (Sysmon EventCode 1)**
```spl
index=* sourcetype=*sysmon* EventCode=1 host="<host>" earliest="<t-24h>" latest="<t+4h>"
  (ProcessGuid="<guid>" OR ParentProcessGuid="<guid>")
| table _time ProcessGuid ParentProcessGuid ParentImage ParentCommandLine Image CommandLine User Hashes IntegrityLevel
| sort _time
```

**EQL (Elastic): the process and its direct children**
```eql
process where host.name == "<host>" and
  (process.entity_id == "<entity_id>" or process.parent.entity_id == "<entity_id>")
```
Elasticsearch EQL has no lineage operators (`descendant of` is Endgame-only); iterate one level at a time
with the child entity IDs, or use the Analyzer/process tree view in the console.

## 2. Side effects of the process and its descendants

**KQL**
```kql
let h = "<host>"; let t = datetime(<alert_time>); let pids = dynamic([<pid>, <child_pids>]);
union
 (DeviceNetworkEvents | where DeviceName =~ h and Timestamp between ((t - 5m) .. (t + 4h)) and InitiatingProcessId in (pids)
   | project Timestamp, Kind = "net", Detail = strcat(RemoteIP, ":", RemotePort, " ", RemoteUrl), InitiatingProcessFileName),
 (DeviceFileEvents | where DeviceName =~ h and Timestamp between ((t - 5m) .. (t + 4h)) and InitiatingProcessId in (pids)
   | project Timestamp, Kind = strcat("file:", ActionType), Detail = FolderPath, InitiatingProcessFileName),
 (DeviceRegistryEvents | where DeviceName =~ h and Timestamp between ((t - 5m) .. (t + 4h)) and InitiatingProcessId in (pids)
   | project Timestamp, Kind = "reg", Detail = strcat(RegistryKey, "\\", RegistryValueName, "=", RegistryValueData), InitiatingProcessFileName),
 (DeviceImageLoadEvents | where DeviceName =~ h and Timestamp between ((t - 5m) .. (t + 4h)) and InitiatingProcessId in (pids)
   | project Timestamp, Kind = "module", Detail = FolderPath, InitiatingProcessFileName)
| order by Timestamp asc
```

**SPL (Sysmon: 3 network, 11 file create, 13 registry set, 7 image load, 10 process access, 22 DNS)**
```spl
index=* sourcetype=*sysmon* host="<host>" earliest="<t-5m>" latest="<t+4h>"
  (ProcessGuid="<guid>" OR SourceProcessGuid="<guid>") EventCode IN (3,7,10,11,13,22)
| eval detail=coalesce(DestinationIp.":".DestinationPort, TargetFilename, TargetObject." = ".Details, ImageLoaded, TargetImage, QueryName)
| table _time EventCode Image detail GrantedAccess
| sort _time
```

**ES|QL**
```esql
FROM logs-endpoint.events.*
| WHERE host.name == "<host>" AND @timestamp >= "<t-5m>" AND @timestamp <= "<t+4h>"
  AND (process.entity_id == "<entity_id>" OR process.parent.entity_id == "<entity_id>")
| EVAL detail = COALESCE(TO_STRING(destination.ip), file.path, registry.path, dll.path, dns.question.name)
| KEEP @timestamp, event.category, event.action, process.name, detail
| SORT @timestamp
```

## 3. LSASS access (credential dumping check)

**KQL**
```kql
DeviceEvents
| where DeviceName =~ "<host>" and Timestamp > ago(2d)
| where ActionType in ("OpenProcessApiCall", "ReadProcessMemoryApiCall") and FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ ("MsMpEng.exe", "csrss.exe", "wininit.exe", "svchost.exe")
| project Timestamp, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```
**SPL (Sysmon 10)**
```spl
index=* sourcetype=*sysmon* EventCode=10 host="<host>" TargetImage="*\\lsass.exe"
  GrantedAccess IN ("0x1010","0x1410","0x1438","0x143a","0x1fffff")
  NOT SourceImage IN ("*\\MsMpEng.exe","*\\csrss.exe","*\\wininit.exe")
| table _time SourceImage SourceProcessGuid GrantedAccess CallTrace
```

## 4. Persistence sweep (window: alert −1 h to now)

**KQL**
```kql
let h = "<host>"; let since = datetime(<t-1h>);
union
 (DeviceRegistryEvents | where DeviceName =~ h and Timestamp > since
   | where RegistryKey has_any (@"\CurrentVersion\Run", @"\CurrentVersion\RunOnce", @"\Services\", @"\Image File Execution Options\",
        @"\Winlogon", @"\Explorer\Shell Folders", @"\Environment", @"\InprocServer32")
   | project Timestamp, Type = "registry", Item = strcat(RegistryKey, "\\", RegistryValueName), Value = RegistryValueData, InitiatingProcessFileName),
 (DeviceEvents | where DeviceName =~ h and Timestamp > since
   | where ActionType in ("ScheduledTaskCreated", "ScheduledTaskUpdated", "ServiceInstalled", "WmiBindEventFilterToConsumer")
   | project Timestamp, Type = ActionType, Item = tostring(AdditionalFields), Value = "", InitiatingProcessFileName),
 (DeviceFileEvents | where DeviceName =~ h and Timestamp > since
   | where FolderPath has @"\Start Menu\Programs\Startup\"
   | project Timestamp, Type = "startup_folder", Item = FolderPath, Value = "", InitiatingProcessFileName)
| order by Timestamp asc
```

**SPL (Windows Security/System + Sysmon)**
```spl
index=* host="<host>" earliest="<t-1h>"
  ((sourcetype=*sysmon* EventCode IN (12,13,14) TargetObject IN ("*\\CurrentVersion\\Run*","*\\Services\\*","*\\Image File Execution Options\\*","*\\Winlogon\\*"))
   OR (sourcetype=*sysmon* EventCode IN (19,20,21))
   OR (EventCode=4698 OR EventCode=4702)
   OR (EventCode=7045))
| table _time EventCode TargetObject Details TaskName ServiceName ImagePath Image
```

**osquery (live, Windows/macOS/Linux)**
```sql
-- Windows
SELECT name, path, source FROM startup_items;
SELECT name, action, path, enabled, last_run_time FROM scheduled_tasks WHERE enabled = 1 AND action NOT LIKE '%\Windows\%';
SELECT name, display_name, path, start_type, user_account FROM services WHERE path NOT LIKE '%\Windows\%';
SELECT * FROM wmi_event_filters; SELECT * FROM wmi_cli_event_consumers;
-- macOS
SELECT label, program, program_arguments, run_at_load, path FROM launchd WHERE path LIKE '/Users/%' OR path LIKE '/Library/Launch%';
-- Linux
SELECT * FROM crontab; SELECT id, fragment_path, active_state FROM systemd_units WHERE fragment_path LIKE '/etc/systemd/system/%';
SELECT * FROM authorized_keys;
```

## 5. Fleet scope (7 days)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where SHA256 == "<sha256>"
     or (FileName =~ "<child>" and InitiatingProcessFileName =~ "<parent>" and ProcessCommandLine has "<stable cmd fragment>")
| summarize first = min(Timestamp), last = max(Timestamp), users = make_set(AccountName, 20) by DeviceName
| order by first asc
```
**SPL**
```spl
| tstats summariesonly=true min(_time) AS first max(_time) AS last values(Processes.user) AS users
  FROM datamodel=Endpoint.Processes WHERE earliest=-7d
  (Processes.process_hash="*<sha256>*" OR (Processes.process_name="<child>" Processes.parent_process_name="<parent>" Processes.process="*<fragment>*"))
  BY Processes.dest
| convert ctime(first) ctime(last)
```
**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days
  AND (process.hash.sha256 == "<sha256>" OR (process.name == "<child>" AND process.parent.name == "<parent>"
       AND process.command_line LIKE "*<fragment>*"))
| STATS first = MIN(@timestamp), last = MAX(@timestamp), users = VALUES(user.name) BY host.name
| SORT first
```

## 6. Sigma example: Office application spawning a script interpreter
```yaml
title: Office Application Spawns Script Interpreter
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: ['\winword.exe', '\excel.exe', '\powerpnt.exe', '\outlook.exe', '\onenote.exe', '\mspub.exe']
    Image|endswith: ['\cmd.exe', '\powershell.exe', '\pwsh.exe', '\wscript.exe', '\cscript.exe', '\mshta.exe', '\rundll32.exe', '\regsvr32.exe']
  condition: selection
falsepositives:
  - Add-ins or macros approved by IT that launch helpers (document them and exclude by exact command line)
level: high
tags:
  - attack.execution
  - attack.t1204.002
  - attack.t1059
```
