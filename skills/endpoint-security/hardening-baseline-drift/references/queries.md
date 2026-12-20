# Hardening drift query pack

Tables, indexes and fields are **examples** (Defender XDR / Sentinel, Splunk with Windows TA + Sysmon,
Elastic ECS / Elastic Defend / Windows integration). **Validate field names, event codes and indexes against
your local schema before running.**

## 1. Who changed a hardening setting? (step 4, drift root cause)

**KQL (Defender XDR)**
```kql
let keys = dynamic([@"\Control\Lsa", @"\SecurityProviders\WDigest", @"\LanmanServer\Parameters",
                    @"\LanmanWorkstation\Parameters", @"\Windows NT\DNSClient", @"\Windows Defender",
                    @"\Terminal Server\WinStations\RDP-Tcp", @"\PowerShell\ScriptBlockLogging"]);
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where RegistryKey has_any (keys)
| where RegistryValueName in~ ("RunAsPPL", "UseLogonCredential", "LmCompatibilityLevel", "RequireSecuritySignature",
        "EnableMulticast", "DisableRealtimeMonitoring", "UserAuthentication", "EnableScriptBlockLogging", "SMB1")
| where InitiatingProcessFileName !in~ ("svchost.exe", "gpupdate.exe", "CcmExec.exe", "IntuneManagementExtension.exe", "omadmclient.exe")
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, PreviousRegistryValueData, RegistryValueData,
          InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```
(The parent exclusion list is a starting point: GPO is applied by `svchost.exe`, so a malicious change through
a GPO will not show here; check §3 GPO changes too.)

**SPL (Sysmon registry events)**
```spl
index=sysmon (EventCode=13 OR EventCode=12) earliest=-30d
  (TargetObject="*\\Control\\Lsa\\RunAsPPL" OR TargetObject="*\\WDigest\\UseLogonCredential"
   OR TargetObject="*\\Lsa\\LmCompatibilityLevel" OR TargetObject="*\\RequireSecuritySignature"
   OR TargetObject="*\\DNSClient\\EnableMulticast" OR TargetObject="*\\RDP-Tcp\\UserAuthentication")
| search NOT Image IN ("*\\svchost.exe", "*\\CcmExec.exe", "*\\IntuneManagementExtension.exe")
| table _time host User Image TargetObject Details
```

**ES|QL**
```esql
FROM logs-endpoint.events.registry-*, logs-windows.sysmon_operational-*
| WHERE @timestamp > NOW() - 30 days
  AND registry.path RLIKE ".*(RunAsPPL|UseLogonCredential|LmCompatibilityLevel|RequireSecuritySignature|EnableMulticast|UserAuthentication)"
  AND NOT process.name IN ("svchost.exe", "CcmExec.exe", "IntuneManagementExtension.exe")
| KEEP @timestamp, host.name, user.name, process.name, process.command_line, registry.path, registry.data.strings
| SORT @timestamp DESC
```

Linux: auditd watches (`-w /etc/ssh/sshd_config -p wa -k sshd_cfg`, `-w /etc/sudoers -p wa`,
`-w /etc/selinux/config -p wa`) → search `key="sshd_cfg"` etc. in the SIEM.

## 2. Impact checks before enforcement (step 5)

### SMBv1 clients still in use
**KQL (Sentinel, SMB server audit; enable `Set-SmbServerConfiguration -AuditSmb1Access $true` first)**
```kql
Event
| where TimeGenerated > ago(14d) and Source == "Microsoft-Windows-SMBServer" and EventID == 3000
| summarize hits = count() by Computer, client = extract(@"Client Address:\s*(\S+)", 1, RenderedDescription)
```
**SPL:** `index=wineventlog source="*SMBServer/Audit*" EventCode=3000 | rex "Client Address:\s*(?<client>\S+)" | stats count BY host client`
**ES|QL:** `FROM logs-windows.* | WHERE winlog.channel == "Microsoft-Windows-SMBServer/Audit" AND event.code == "3000" | STATS COUNT(*) BY host.name, message`

### NTLMv1 and NTLM usage (before LmCompatibilityLevel 5 / NTLM restriction)
**KQL (Sentinel SecurityEvent)**
```kql
SecurityEvent
| where TimeGenerated > ago(14d) and EventID == 4624 and AuthenticationPackageName == "NTLM"
| summarize logons = count() by LmPackageName, WorkstationName, TargetUserName, Computer
| order by LmPackageName asc, logons desc   // LmPackageName "NTLM V1" = must fix before enforcement
```
**SPL:** `index=wineventlog EventCode=4624 Authentication_Package=NTLM | stats count BY Package_Name__NTLM_only_, Workstation_Name, user, dest`
**ES|QL:** `FROM logs-system.security-* | WHERE event.code == "4624" AND winlog.event_data.AuthenticationPackageName == "NTLM" | STATS COUNT(*) BY winlog.event_data.LmPackageName, source.domain, user.name, host.name`

### ASR audit hits that would become blocks
**KQL (Defender XDR)**
```kql
DeviceEvents
| where Timestamp > ago(30d) and ActionType startswith "Asr" and ActionType endswith "Audited"
| summarize hits = count(), devices = dcount(DeviceName), samples = make_set(InitiatingProcessCommandLine, 5)
    by ActionType, FileName, FolderPath
| order by devices desc
```
**SPL:** `index=wineventlog source="*Windows Defender/Operational*" EventCode=1122 | rex "ID:\s*(?<asr_id>[0-9a-fA-F-]{36})" | stats count dc(host) AS devices values(Path) BY asr_id`
**ES|QL:** `FROM logs-windows.* | WHERE event.code == "1122" | STATS hits = COUNT(*), devices = COUNT_DISTINCT(host.name) BY message`
(Defender events: 1121 = ASR block, 1122 = ASR audit.)

## 3. GPO / policy changes (policy_wrong or malicious GPO)
**KQL:** `SecurityEvent | where EventID in (5136, 5137, 5141) and ObjectClass == "groupPolicyContainer" | project TimeGenerated, SubjectUserName, ObjectDN, AttributeLDAPDisplayName, AttributeValue`
**SPL:** `index=wineventlog EventCode IN (5136,5137,5141) Class=groupPolicyContainer | table _time user DN Attribute_Name Attribute_Value`
**ES|QL:** `FROM logs-system.security-* | WHERE event.code IN ("5136","5137","5141") AND winlog.event_data.ObjectClass == "groupPolicyContainer" | KEEP @timestamp, user.name, winlog.event_data.ObjectDN, winlog.event_data.AttributeLDAPDisplayName`
(Requires "Audit Directory Service Changes" and a SACL on the Policies container.)
