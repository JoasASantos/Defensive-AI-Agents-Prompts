# EDR exclusion review query pack

Tables, indexes and fields are **examples** (Defender XDR / Sentinel, Splunk with Windows TA and Sysmon,
Elastic ECS / Elastic Defend). **Validate field names and indexes against your local schema before running.**
Lookback default: 90 d for exclusion changes, 30 d for excluded-path activity.

## 1. Who added exclusions? (step 2)

Signals: Defender Operational log event 5007 (config change), PowerShell `Add-MpPreference` /
`Set-MpPreference -Exclusion*`, registry writes under `...\Windows Defender\Exclusions\`.

**KQL (Defender XDR)**
```kql
union
 (DeviceRegistryEvents
   | where Timestamp > ago(90d)
   | where RegistryKey has @"\Windows Defender\Exclusions\"
   | where ActionType in ("RegistryValueSet", "RegistryKeyCreated")
   | project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName,
             InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName),
 (DeviceProcessEvents
   | where Timestamp > ago(90d)
   | where ProcessCommandLine has_any ("Add-MpPreference", "Set-MpPreference")
     and ProcessCommandLine has_any ("ExclusionPath", "ExclusionProcess", "ExclusionExtension", "ExclusionIpAddress")
   | project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName, AccountName)
| order by Timestamp desc
```
Legit-parent baseline: `CcmExec.exe`, `IntuneManagementExtension.exe`, `gpsvc` / `svchost.exe` (GPO),
`MsSense.exe`, `MsMpEng.exe`, vendor installers. Anything else (interactive `powershell.exe`, `cmd.exe`,
`wmiprvse.exe` from a remote session, Office apps) is suspicious.

**SPL**
```spl
(index=wineventlog source="*Windows Defender/Operational*" EventCode=5007 Message="*Exclusions*")
OR (index=sysmon EventCode=13 TargetObject="*\\Windows Defender\\Exclusions\\*")
OR (index=wineventlog EventCode=4104 ScriptBlockText="*-Exclusion*" ScriptBlockText="*MpPreference*")
earliest=-90d
| eval actor=coalesce(User, user, SubjectUserName), what=coalesce(TargetObject, Message, ScriptBlockText)
| table _time host actor EventCode Image what
| sort - _time
```

**ES|QL**
```esql
FROM logs-endpoint.events.*, logs-windows.*
| WHERE @timestamp > NOW() - 90 days
  AND (registry.path LIKE "*\\Windows Defender\\Exclusions\\*"
       OR (process.command_line LIKE "*MpPreference*" AND process.command_line LIKE "*-Exclusion*")
       OR event.code == "5007")
| KEEP @timestamp, host.name, user.name, process.parent.name, process.command_line, registry.path, registry.value
| SORT @timestamp DESC
```

Linux/macOS: search for edits of the agent's local config file or CLI calls of the vendor's exclusion
command (e.g. `mdatp exclusion ... add`) in shell history / auditd `EXECVE` records / ESF events.

## 2. Activity inside excluded paths (step 4)

Put your excluded paths in a list/lookup first (`excl_paths`).

**KQL**
```kql
let excl_paths = dynamic([@"c:\programdata\vendorx\", @"c:\temp\build\"]);  // lowercase, from the export
DeviceFileEvents
| where Timestamp > ago(30d)
| where ActionType in ("FileCreated", "FileModified", "FileRenamed")
| extend p = tolower(FolderPath)
| where p has_any (excl_paths)
| where FileName matches regex @"(?i)\.(exe|dll|sys|ps1|vbs|js|hta|bat|cmd|scr|msi)$"
| join kind=leftouter (DeviceFileCertificateInfo | summarize arg_max(Timestamp, IsSigned, Signer) by SHA1) on SHA1
| project Timestamp, DeviceName, FolderPath, FileName, SHA256, IsSigned, Signer, InitiatingProcessFileName
```

**SPL (Sysmon)**
```spl
index=sysmon (EventCode=1 OR EventCode=11) earliest=-30d
| eval p=lower(coalesce(Image, TargetFilename))
| lookup excl_paths.csv prefix AS p OUTPUT excluded
| where excluded="true" AND match(p, "\.(exe|dll|sys|ps1|vbs|js|hta|bat|cmd|scr|msi)$")
| stats count min(_time) AS first max(_time) AS last values(host) AS hosts dc(host) AS host_count BY p, Hashes
| where host_count <= 5
```
(Prefix matching needs a lookup definition with `match_type = WILDCARD(prefix)`, values ending in `*`.)

**ES|QL**
```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days
  AND (file.path LIKE "C:\\ProgramData\\VendorX\\*" OR process.executable LIKE "C:\\Temp\\Build\\*")
| EVAL path = COALESCE(file.path, process.executable)
| STATS hosts = COUNT_DISTINCT(host.name), first = MIN(@timestamp), last = MAX(@timestamp) BY path, process.hash.sha256, process.code_signature.trusted
| WHERE hosts <= 5
```
Note: some products do not record telemetry for excluded paths at all. Absence of events is not proof of
absence; record it as a gap and, if needed, collect a directory listing via live response.

## 3. Masquerading against process-name exclusions

**KQL**
```kql
let excluded_names = dynamic(["sqlservr.exe", "backupagent.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d) and FileName in~ (excluded_names)
| summarize hosts = dcount(DeviceName), paths = make_set(FolderPath, 10) by FileName, SHA256
| where array_length(paths) > 1 or hosts < 3
```
**SPL:** `index=sysmon EventCode=1 Image="*\\sqlservr.exe" | stats dc(host) values(Image) BY Hashes`
**ES|QL:** `FROM logs-endpoint.events.process-* | WHERE process.name == "sqlservr.exe" | STATS COUNT_DISTINCT(host.name) BY process.executable, process.hash.sha256`
