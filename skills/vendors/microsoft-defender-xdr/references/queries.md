# Microsoft Defender XDR Advanced Hunting (KQL) cookbook

Run through MCP `RunAdvancedHuntingQuery`, the script (`microsoft_defender_xdr_api.py hunt "<kql>" --timespan P7D`)
or the portal (Hunting > Advanced hunting). Check column names with `FetchAdvancedHuntingTablesDetailedSchema`
before running: schemas change (see "What's new in Defender XDR"). Defender tables use `Timestamp`; the same tables
in Sentinel use `TimeGenerated`. Default retention: 30 days.

## KQL essentials

- Filter early on time and selective columns: `| where Timestamp > ago(1d) | where DeviceName startswith "ws-"`.
- Case-insensitive equality `=~`, `in~ (...)`; substring `has` (token, fast) vs `contains` (slow); `has_any`, `matches regex`.
- Shape: `project`, `extend`, `summarize count() by X, bin(Timestamp, 1h)`, `top 50 by`, `join kind=inner (...) on DeviceId`.
- Process lineage columns: `InitiatingProcess*` = parent of the event; `InitiatingProcessParent*` = grandparent.
- Device identity: `DeviceId` (stable) over `DeviceName`. Process identity: `ProcessId` + `ProcessCreationTime` (PIDs are reused).
- Limits: 100,000 rows, 64 MB portal / 50 MB API per result; summarize before returning.

## 1. Process tree around an alerted process (edr.process_tree)
```kql
let dev = "<DeviceId>"; let t = datetime(2026-12-01T10:00:00Z);
DeviceProcessEvents
| where DeviceId == dev and Timestamp between (t - 1h .. t + 4h)
| project Timestamp, ProcessId, FileName, ProcessCommandLine, AccountName,
          InitiatingProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessParentFileName, SHA256, ProcessIntegrityLevel
| order by Timestamp asc
```

## 2. Office or browser spawning script hosts (T1566, T1204)
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","olk.exe","msedge.exe","chrome.exe")
| where FileName in~ ("powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
```

## 3. Encoded PowerShell (T1059.001, T1027)
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and FileName in~ ("powershell.exe","pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
```

## 4. Hash prevalence across the fleet (edr.file_prevalence)
```kql
let h = "<sha256>";
union DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d) and SHA256 == h
| summarize Devices = dcount(DeviceId), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Names = make_set(FileName, 10)
```

## 5. Rare outbound destinations from a host (C2 triage)
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d) and ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| summarize Hosts = dcount(DeviceId), Conns = count(), Procs = make_set(InitiatingProcessFileName, 5) by RemoteIP, RemoteUrl
| where Hosts <= 3
| order by Conns desc
```

## 6. Beaconing (regular intervals)
```kql
DeviceNetworkEvents
| where Timestamp > ago(1d) and RemoteIPType == "Public"
| summarize Times = make_list(Timestamp, 500) by DeviceId, RemoteIP, InitiatingProcessFileName
| where array_length(Times) > 20
| mv-apply t = Times to typeof(datetime) on (order by t asc | extend d = datetime_diff('second', t, prev(t)) | summarize Avg = avg(d), Std = stdev(d))
| where Std < 0.1 * Avg
```

## 7. LSASS access (T1003.001)
```kql
DeviceEvents
| where Timestamp > ago(7d) and ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ ("MsMpEng.exe","MsSense.exe","svchost.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

## 8. Persistence: new services, Run keys, scheduled tasks (T1543.003, T1547.001, T1053.005)
```kql
union
 (DeviceRegistryEvents | where RegistryKey has_any (@"\CurrentVersion\Run", @"\Services\") and ActionType == "RegistryValueSet"),
 (DeviceEvents | where ActionType in ("ScheduledTaskCreated","ServiceInstalled"))
| where Timestamp > ago(7d) and DeviceId == "<DeviceId>"
| project Timestamp, ActionType, RegistryKey, RegistryValueName, RegistryValueData, AdditionalFields, InitiatingProcessFileName
```

## 9. Defense evasion: Defender tampering and shadow copy deletion (T1562.001, T1490)
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("Set-MpPreference","Add-MpPreference -ExclusionPath","vssadmin delete shadows","wmic shadowcopy delete","bcdedit /set","wbadmin delete")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
```

## 10. Sign-ins for a user, risky or from new countries (idp.signin_logs)
```kql
EntraIdSignInEvents
| where Timestamp > ago(7d) and AccountUpn =~ "<user@contoso.com>"
| summarize Count = count(), Apps = make_set(Application, 10), Results = make_set(ErrorCode, 10) by Country, IPAddress, bin(Timestamp, 1d)
| order by Timestamp desc
```
Column names (`AccountUpn`, `ErrorCode`, `Country`) must be checked against the schema for `EntraIdSignInEvents`.

## 11. On-prem lateral movement / logons by account (MDI)
```kql
IdentityLogonEvents
| where Timestamp > ago(7d) and AccountName =~ "<sam>"
| summarize count() by ActionType, Protocol, LogonType, DeviceName, DestinationDeviceName, IPAddress
```

## 12. Phishing scope: who received a URL or sender (email.search)
```kql
EmailEvents
| where Timestamp > ago(7d) and (SenderFromAddress =~ "<sender>" or NetworkMessageId in (
    (EmailUrlInfo | where Url has "<domain>" | project NetworkMessageId)))
| project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes
| join kind=leftouter (UrlClickEvents | project NetworkMessageId, ClickUser = AccountUpn, ClickAction = ActionType) on NetworkMessageId
```

## 13. Inbox rules and forwarding (email.mailbox_rules, T1564.008)
```kql
CloudAppEvents
| where Timestamp > ago(30d) and ActionType in ("New-InboxRule","Set-InboxRule","Set-Mailbox","UpdateInboxRules")
| extend Params = tostring(RawEventData.Parameters)
| where Params has_any ("ForwardTo","RedirectTo","ForwardingSmtpAddress","DeleteMessage","MoveToFolder")
| project Timestamp, AccountDisplayName, IPAddress, ActionType, Params
```

## 14. Devices exposed to a CVE (vuln.findings)
```kql
DeviceTvmSoftwareVulnerabilities
| where CveId == "CVE-2026-XXXXX"
| summarize Devices = dcount(DeviceId), Names = make_set(DeviceName, 50) by SoftwareName, SoftwareVersion
```

## 15. Alerts and evidence for an entity in one view
```kql
AlertEvidence
| where Timestamp > ago(7d) and (DeviceName =~ "<host>" or AccountName =~ "<sam>" or RemoteIP == "<ip>")
| join kind=inner (AlertInfo | project AlertId, Title, Severity, Category, DetectionSource) on AlertId
| summarize Evidence = make_set(EntityType), First = min(Timestamp) by AlertId, Title, Severity, Category
| order by First asc
```
