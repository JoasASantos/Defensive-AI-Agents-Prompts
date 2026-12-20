# LOLBin hunt query pack

Same logic in several dialects. Table and field names are **examples** from common default schemas
(Defender XDR `DeviceProcessEvents`, Splunk Sysmon/CIM `Endpoint.Processes`, Elastic Defend/ECS, Sysmon
Sigma taxonomy). **Validate every field and index name against your local schema before running.**
Windows 4688 users: command line appears only if the "Include command line in process creation events"
policy is on; parent image name requires Windows 10/Server 2016+. Use `query-translator` for other dialects.

Neutral fields: `process.name`, `process.cmd_line` (ECS `process.command_line`), `process.file.path`
(`process.executable`), `process.parent.name`, `process.file.original_name` (ECS `process.pe.original_file_name`),
`actor.user.name` (`user.name`), `device.hostname` (`host.name`).

## Track A: download / ingress via LOLBins (T1105, T1197)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "certutil.exe" and ProcessCommandLine has_any ("urlcache", "verifyctl") and ProcessCommandLine has "http")
     or (FileName =~ "bitsadmin.exe" and ProcessCommandLine has_any ("/transfer", "/addfile", "/SetNotifyCmdLine"))
     or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine has_any ("DownloadString", "DownloadFile",
         "Invoke-WebRequest", "iwr ", "Net.WebClient", "Start-BitsTransfer", "Invoke-RestMethod"))
     or (FileName in~ ("curl.exe", "wget.exe") and ProcessCommandLine has_any ("-o ", "--output", "-O "))
     or (FileName =~ "esentutl.exe" and ProcessCommandLine has_any ("/y", "\\\\"))
| summarize execs = count(), hosts = dcount(DeviceName), first = min(Timestamp), last = max(Timestamp),
            sample = any(ProcessCommandLine)
            by FileName, InitiatingProcessFileName, AccountName
| order by hosts asc
```
**SPL (Sysmon EID 1)**
```spl
index=<sysmon_index> EventCode=1 earliest=-7d
( (Image="*\\certutil.exe" CommandLine="*http*" (CommandLine="*urlcache*" OR CommandLine="*verifyctl*"))
  OR (Image="*\\bitsadmin.exe" (CommandLine="*/transfer*" OR CommandLine="*/addfile*" OR CommandLine="*SetNotifyCmdLine*"))
  OR ((Image="*\\powershell.exe" OR Image="*\\pwsh.exe") (CommandLine="*DownloadString*" OR CommandLine="*DownloadFile*"
       OR CommandLine="*Invoke-WebRequest*" OR CommandLine="*Net.WebClient*" OR CommandLine="*Start-BitsTransfer*")) )
| stats count dc(host) AS hosts min(_time) AS first max(_time) AS last values(CommandLine) AS cmd BY Image ParentImage User
| sort hosts
```
**EQL (Elastic)**
```eql
process where event.type == "start" and
 ( (process.name : "certutil.exe" and process.args : ("-urlcache", "/urlcache", "-verifyctl", "/verifyctl") and process.command_line : "*http*") or
   (process.name : "bitsadmin.exe" and process.args : ("/transfer", "/addfile", "/SetNotifyCmdLine")) or
   (process.name : ("powershell.exe", "pwsh.exe") and
      process.command_line : ("*DownloadString*", "*DownloadFile*", "*Invoke-WebRequest*", "*Net.WebClient*", "*Start-BitsTransfer*")) )
```
**Sigma**
```yaml
title: Certutil Used to Download a Remote File
id: 4586977c-f9c4-431b-9f27-931d34151800
status: experimental
description: Detects certutil urlcache/verifyctl with a URL (LOLBAS download technique).
references:
  - https://lolbas-project.github.io/lolbas/Binaries/Certutil/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\certutil.exe'
    - OriginalFileName: 'CertUtil.exe'
  selection_cli:
    CommandLine|contains:
      - 'urlcache'
      - 'verifyctl'
  selection_url:
    CommandLine|contains: 'http'
  condition: all of selection_*
falsepositives:
  - PKI administrators testing CRL/AIA URLs (rare; verify user and host)
level: high
```

## Track B: proxy execution (T1218.*, T1127.001)

**KQL**
```kql
let user_paths = dynamic([@"\AppData\", @"\Temp\", @"\Users\Public\", @"\ProgramData\", @"\Downloads\", @"\Windows\Temp\"]);
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "mshta.exe" and ProcessCommandLine has_any ("http", "javascript:", "vbscript:"))
     or (FileName =~ "regsvr32.exe" and (ProcessCommandLine has_any ("/i:http", "-i:http", "scrobj.dll") or ProcessCommandLine has_any (user_paths)))
     or (FileName =~ "rundll32.exe" and (ProcessCommandLine matches regex @"(?i)rundll32(\.exe)?""?\s*$"
         or ProcessCommandLine has_any ("javascript:", "comsvcs", "MiniDump") or ProcessCommandLine has_any (user_paths)
         or ProcessCommandLine matches regex @"(?i),\s*#\d+"))
     or (FileName in~ ("msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "odbcconf.exe")
         and InitiatingProcessFileName !in~ ("devenv.exe", "msbuild.exe", "dotnet.exe", "msiexec.exe"))
     or (FileName =~ "wmic.exe" and ProcessCommandLine has "/format:" and ProcessCommandLine has_any ("http", ".xsl"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessParentFileName, SHA256
```
**SPL**
```spl
index=<sysmon_index> EventCode=1 earliest=-7d
( (Image="*\\mshta.exe" (CommandLine="*http*" OR CommandLine="*javascript:*" OR CommandLine="*vbscript:*"))
  OR (Image="*\\regsvr32.exe" (CommandLine="*/i:http*" OR CommandLine="*scrobj.dll*" OR CommandLine="*\\AppData\\*" OR CommandLine="*\\Temp\\*"))
  OR (Image="*\\rundll32.exe" (CommandLine="*javascript:*" OR CommandLine="*comsvcs*" OR CommandLine="*\\AppData\\*" OR CommandLine="*\\Temp\\*" OR CommandLine="*\\Users\\Public\\*"))
  OR ((Image="*\\msbuild.exe" OR Image="*\\installutil.exe" OR Image="*\\regasm.exe" OR Image="*\\regsvcs.exe" OR Image="*\\cmstp.exe")
      NOT (ParentImage="*\\devenv.exe" OR ParentImage="*\\dotnet.exe" OR ParentImage="*\\msiexec.exe")) )
| table _time host User ParentImage Image CommandLine Hashes
```
Rundll32 with no arguments (hollowing host) in SPL: `Image="*\\rundll32.exe" | where match(CommandLine, "(?i)rundll32(\.exe)?\"?\s*$")`.

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND event.type == "start"
| WHERE (process.name == "mshta.exe" AND (process.command_line LIKE "*http*" OR process.command_line LIKE "*javascript:*"))
     OR (process.name == "regsvr32.exe" AND (process.command_line LIKE "*scrobj.dll*" OR process.command_line LIKE "*/i:http*"))
     OR (process.name == "rundll32.exe" AND (process.command_line LIKE "*comsvcs*" OR process.command_line LIKE "*javascript:*"
         OR process.command_line LIKE "*\\\\AppData\\\\*" OR TO_LOWER(process.command_line) RLIKE ".*rundll32(\\.exe)?\"? *"))
     OR (process.name IN ("msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe")
         AND NOT process.parent.name IN ("devenv.exe", "dotnet.exe", "msiexec.exe"))
| KEEP @timestamp, host.name, user.name, process.parent.name, process.name, process.command_line, process.hash.sha256
```
ES|QL `LIKE`/`RLIKE` are case-sensitive and `RLIKE` must match the whole string (Lucene regex: no `(?i)`
flag and no `\s` shorthand), hence `TO_LOWER(...)` and the literal space class above. Validate on your version.

## Track C: script engine abuse (T1059.001, T1027, T1140)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and FileName in~ ("powershell.exe", "pwsh.exe", "powershell_ise.exe")
| extend enc = extract(@"(?i)\s-e(nc|ncodedcommand|ncodedc|nco|ncod)?\s+([A-Za-z0-9+/=]{40,})", 2, ProcessCommandLine)
| extend decoded = iff(isnotempty(enc), base64_decode_tostring(enc), "")   // UTF-16LE: may show \0 between chars
| where isnotempty(enc)
     or ProcessCommandLine has_any ("FromBase64String", "IEX", "Invoke-Expression", "AmsiUtils", "amsiInitFailed",
                                    "Reflection.Assembly", "-w hidden", "-windowstyle hidden", "bypass -nop")
| summarize execs = count(), hosts = dcount(DeviceName), sample = any(ProcessCommandLine), sample_decoded = any(decoded)
            by InitiatingProcessFileName, AccountName
| order by hosts asc
```
Prefer PowerShell Script Block Logging (Windows EID 4104) when available: it shows the deobfuscated script.
**SPL (4104 + Sysmon)**
```spl
index=<wineventlog> sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 earliest=-7d
| search ScriptBlockText IN ("*FromBase64String*", "*Net.WebClient*", "*DownloadString*", "*AmsiUtils*", "*VirtualAlloc*", "*Reflection.Assembly*::Load*")
| stats count dc(host) AS hosts values(Path) AS script_paths BY UserID
| sort hosts
```
**EQL (encoded command from an Office/script parent)**
```eql
process where event.type == "start" and process.name : ("powershell.exe", "pwsh.exe") and
  process.args : ("-e", "-en", "-enc", "-enco", "-encodedcommand", "-ec") and
  process.parent.name : ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "mshta.exe", "wscript.exe", "cscript.exe", "explorer.exe")
```

## Track D: parent-child anomalies (T1204.002, T1505.003, T1204.004)

**KQL**
```kql
let susp_parents = dynamic(["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
                            "acrord32.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "tomcat9.exe", "java.exe", "php-cgi.exe"]);
let susp_children = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                             "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "whoami.exe", "net.exe"]);
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName in~ (susp_parents) and FileName in~ (susp_children)
| summarize execs = count(), hosts = dcount(DeviceName), first = min(Timestamp), sample = any(ProcessCommandLine)
            by InitiatingProcessFileName, FileName
| order by hosts asc
```
**SPL (stack all parent→child pairs, review the long tail)**
```spl
| tstats summariesonly=t count dc(Processes.dest) AS hosts min(_time) AS first FROM datamodel=Endpoint.Processes
  WHERE earliest=-30d BY Processes.parent_process_name Processes.process_name
| where hosts<=3 | convert ctime(first) | sort hosts
```
**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND event.type == "start"
| STATS hosts = COUNT_DISTINCT(host.name), execs = COUNT(*), first = MIN(@timestamp) BY process.parent.name, process.name
| WHERE hosts <= 3
| SORT hosts ASC, execs DESC
| LIMIT 1000
```
ClickFix / fake-CAPTCHA (T1204.004): `explorer.exe` → `powershell.exe`/`mshta.exe` with a URL or `-w hidden`,
often within seconds of a browser session; on Windows the Run dialog history lives in
`HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` (collect with `edr.collect_artifacts`).

## Track E: path anomalies and renamed binaries (T1036.003, T1036.005)

**KQL**
```kql
let lolbins = dynamic(["certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe",
                       "bitsadmin.exe", "wmic.exe", "powershell.exe", "cmd.exe", "cscript.exe", "wscript.exe"]);
DeviceProcessEvents
| where Timestamp > ago(7d)
| extend orig = tolower(ProcessVersionInfoOriginalFileName)
| where (orig in~ (lolbins) and not(FileName =~ orig))                                   // renamed copy
     or (FileName in~ (lolbins) and not(FolderPath has_any (@"\Windows\System32\", @"\Windows\SysWOW64\", @"\Windows\WinSxS\", @"\Microsoft.NET\Framework")))
| project Timestamp, DeviceName, AccountName, FileName, orig, FolderPath, ProcessCommandLine, InitiatingProcessFileName, SHA256
```
**Sigma (renamed system utility)**
```yaml
title: Renamed Windows LOLBin Execution
id: 4dd603d5-f39c-4429-bd16-0bb2d73815f3
status: experimental
description: OriginalFileName of a LOLBin does not match the image name (T1036.003).
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.defense-evasion
  - attack.t1036.003
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    OriginalFileName:
      - 'CertUtil.exe'
      - 'MSHTA.EXE'
      - 'RUNDLL32.EXE'
      - 'REGSVR32.EXE'
      - 'MSBuild.exe'
      - 'PowerShell.EXE'
      - 'Cmd.Exe'
  filter_names:
    Image|endswith:
      - '\certutil.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\msbuild.exe'
      - '\powershell.exe'
      - '\cmd.exe'
  condition: selection and not filter_names
falsepositives:
  - Some software bundles ship renamed copies (rare; verify signer and path)
level: high
```

## Track F: LOLBin with outbound network to public destination

**KQL**
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d) and RemoteIPType == "Public"
| where InitiatingProcessFileName in~ ("certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe",
        "installutil.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe", "wmic.exe", "odbcconf.exe", "wscript.exe", "cscript.exe")
| summarize conn = count(), dsts = make_set(coalesce(RemoteUrl, RemoteIP), 20), hosts = dcount(DeviceName)
            by InitiatingProcessFileName, InitiatingProcessCommandLine
| order by hosts asc
```
**SPL (Sysmon EID 3)**
```spl
index=<sysmon_index> EventCode=3 earliest=-7d
(Image="*\\certutil.exe" OR Image="*\\mshta.exe" OR Image="*\\rundll32.exe" OR Image="*\\regsvr32.exe" OR Image="*\\msbuild.exe" OR Image="*\\installutil.exe" OR Image="*\\wscript.exe" OR Image="*\\cscript.exe")
NOT (DestinationIp="10.*" OR DestinationIp="192.168.*" OR DestinationIp="172.16.*" OR DestinationIp="127.*")
| stats count dc(host) AS hosts values(DestinationHostname) AS dsts BY Image
```
(Extend the private-range filter to all of 172.16.0.0/12 using `cidrmatch`.)

## Track G: Linux and macOS

**auditd / SPL (execve via Linux TA; field names vary by add-on)**
```spl
index=<linux_index> sourcetype=linux:audit type=EXECVE earliest=-7d
| eval cmd=coalesce(cmdline, process)
| search cmd="*|*sh*" OR cmd="*/dev/tcp/*" OR cmd="*base64 -d*|*" OR cmd="*nc -e*" OR cmd="*socat*exec:*" OR cmd="*python* -c *socket*" OR cmd="*chmod +x /tmp/*" OR cmd="*chmod +x /dev/shm/*"
| stats count dc(host) AS hosts values(cmd) AS cmds BY uid exe
```
Note: auditd splits arguments into `a0..aN` in EXECVE records; reconstruct the command line first (most
Linux add-ons do, or use the EDR process table). Pipes are a shell feature: you will see `sh -c "curl … | sh"`
as the parent command line, not on `curl` itself.

**KQL (Defender for Endpoint on Linux/macOS)**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("/dev/tcp/", "| sh", "| bash", "|sh", "|bash", "base64 -d", "nc -e", "pty.spawn",
                                    "chmod +x /tmp/", "chmod +x /dev/shm/", "with hidden answer", "dump-keychain",
                                    "com.apple.quarantine")
     or (FileName == "osascript" and ProcessCommandLine has_any ("do shell script", "display dialog", "-l JavaScript"))
     or (InitiatingProcessAccountName in ("www-data", "apache", "nginx", "tomcat") and FileName in ("sh", "bash", "dash", "python3", "perl", "curl", "wget"))
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```
**ES|QL (Elastic Defend, Linux/macOS)**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND event.type == "start" AND host.os.type IN ("linux", "macos")
| EVAL cl = TO_LOWER(process.command_line)
| WHERE cl LIKE "*/dev/tcp/*" OR cl LIKE "*| sh*" OR cl LIKE "*| bash*" OR cl LIKE "*base64 -d*"
     OR cl LIKE "*with hidden answer*" OR cl LIKE "*dump-keychain*" OR cl LIKE "*com.apple.quarantine*"
     OR (user.name IN ("www-data", "apache", "nginx", "tomcat") AND process.name IN ("sh", "bash", "dash", "python3", "perl", "curl", "wget"))
| STATS execs = COUNT(*), hosts = COUNT_DISTINCT(host.name), sample = VALUES(process.command_line) BY process.parent.name, process.name
| SORT hosts ASC
```
**osquery (live check on a suspect host)**
```sql
-- Processes running from temp/shm locations
SELECT pid, name, path, cmdline, uid, parent FROM processes
WHERE path LIKE '/tmp/%' OR path LIKE '/dev/shm/%' OR path LIKE '/var/tmp/%' OR on_disk = 0;
-- New SUID binaries outside package-managed paths
SELECT path, mode, uid FROM suid_bin WHERE path NOT LIKE '/usr/%' AND path NOT LIKE '/bin/%' AND path NOT LIKE '/sbin/%';
```

## Command-line normalization for stacking (any dialect)

Apply before `summarize/stats BY cmdline`:
1. Lowercase; collapse whitespace.
2. Replace `C:\Users\<name>\` and `/home/<name>/`, `/Users/<name>/` with `<user>`.
3. Replace GUIDs `[0-9a-f]{8}-[0-9a-f]{4}-…` with `<guid>`; numbers ≥ 5 digits with `<num>`.
4. Replace URLs with `<url:registered_domain>` (keep the domain for rarity, drop path/query).
5. Replace temp file names (`tmp[0-9A-F]+\.tmp`, `~$…`) with `<tmp>`.

KQL example: `| extend norm = replace_regex(tolower(ProcessCommandLine), @"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<guid>")`
SPL example: `| eval norm=replace(lower(CommandLine), "c:\\\\users\\\\[^\\\\]+", "<user>")`
