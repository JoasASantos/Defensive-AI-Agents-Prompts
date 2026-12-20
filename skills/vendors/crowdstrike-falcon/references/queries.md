# CrowdStrike Falcon query cookbook

Two languages:
- **FQL** (Falcon Query Language): filters for the REST APIs and the `falcon_search_*` MCP tools (alerts, hosts,
  vulnerabilities, IOCs). Syntax `field:'value'`, `+` = AND, `,` = OR, operators `>`, `>=`, `<`, `<=`, `!`, `*`
  wildcard. The falcon-mcp server ships an FQL guide per tool as an MCP resource (for example
  `falcon_search_detections_fql_guide`, `falcon_search_hosts_fql_guide`): read it before writing complex filters.
- **CQL** (CrowdStrike Query Language, LogScale): event search in Next-Gen SIEM via `falcon_search_ngsiem` or the
  NGSIEM API. Pipeline syntax: filters, then `| function()`. Not SQL or SPL. Server resource:
  `falcon_search_ngsiem_cql_guide`.

Field names below are the common Falcon sensor (Insight) event fields. **Check them against your tenant**
(event schemas differ by platform and sensor version, and third-party data uses its own parsers).
Always set the time range on the search (MCP `start`/`end`, API `start`/`end`), not inside the query.

## FQL filters (API / MCP)

| # | Question | Tool | FQL |
|---|---|---|---|
| F1 | New high/critical alerts, last 24 h | `falcon_search_detections` | `status:'new'+severity:>=70+created_timestamp:>'2026-12-19T00:00:00Z'` |
| F2 | All alerts on one host | `falcon_search_detections` | `device.hostname:'WS-0142'` (`TODO-verify` nested field name in your tenant's FQL guide) |
| F3 | Host by name, with last seen | `falcon_search_hosts` | `hostname:'WS-0142'` |
| F4 | Hosts currently contained | `falcon_search_hosts` | `status:'contained'` |
| F5 | Windows servers not seen for 7 days | `falcon_search_hosts` | `platform_name:'Windows'+product_type_desc:'Server'+last_seen:<'2026-12-13T00:00:00Z'` |
| F6 | Open critical vulns with exploit status on a host | `falcon_search_vulnerabilities` | `status:'open'+cve.severity:'CRITICAL'+host_info.hostname:'WS-0142'` |
| F7 | Hosts exposed to one CVE | `falcon_search_vulnerabilities` | `status:'open'+cve.id:'CVE-2024-3400'` |
| F8 | Existing custom IOC for a hash | `falcon_search_iocs` | `type:'sha256'+value:'<sha256>'` |

## CQL hunts (Next-Gen SIEM)

### C1. Process tree: children and ancestry of one process
```
// Descendants of a process (set TargetProcessId of the anchor)
#event_simpleName=ProcessRollup2 aid=?aid ParentProcessId=?pid
| table([@timestamp, ComputerName, UserName, ImageFileName, CommandLine, TargetProcessId, SHA256HashData])
```
```
// Ancestor: the process whose TargetProcessId equals the anchor's ParentProcessId; repeat upward
#event_simpleName=ProcessRollup2 aid=?aid TargetProcessId=?parent_pid
| table([@timestamp, ImageFileName, CommandLine, ParentBaseFileName, ParentProcessId, UserName])
```

### C2. Everything one process did (network, DNS, files)
```
aid=?aid ContextProcessId=?pid
| in(field="#event_simpleName", values=[NetworkConnectIP4, DnsRequest, NewExecutableWritten, PeFileWritten, AsepValueUpdate])
| table([@timestamp, #event_simpleName, RemoteAddressIP4, RemotePort, DomainName, TargetFileName, RegObjectName])
```

### C3. Hash prevalence across the fleet (30 days)
```
#event_simpleName=ProcessRollup2 SHA256HashData=?sha256
| groupBy([SHA256HashData], function=[count(aid, distinct=true, as=hosts), min(@timestamp, as=first_seen), collect([ComputerName], limit=20)])
```

### C4. Office or mail client spawning a shell or script host (T1566, T1204)
```
#event_simpleName=ProcessRollup2 event_platform=Win
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook|olk|onenote)\.exe$/i
| FileName=/^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$/i
| table([@timestamp, ComputerName, UserName, ParentBaseFileName, FileName, CommandLine])
```

### C5. Encoded PowerShell (T1059.001, T1027)
```
#event_simpleName=ProcessRollup2 FileName=/^(powershell|pwsh)\.exe$/i
| CommandLine=/\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/i
| groupBy([ComputerName, UserName, CommandLine], limit=200)
```

### C6. LSASS access / credential dumping tools (T1003.001)
```
#event_simpleName=ProcessRollup2
| CommandLine=/(comsvcs\.dll.*MiniDump|sekurlsa|procdump.*lsass|nanodump)/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine, ParentBaseFileName])
```

### C7. Ransomware precursors: shadow copy and backup tampering (T1490)
```
#event_simpleName=ProcessRollup2
| CommandLine=/(vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete|wbadmin.*delete|bcdedit.*recoveryenabled\s+no)/i
| groupBy([ComputerName], function=[count(as=events), collect([UserName, CommandLine], limit=10)])
```

### C8. Rare outbound destinations from one host (beaconing candidates, T1071)
```
#event_simpleName=NetworkConnectIP4 aid=?aid
| !cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"])
| groupBy([RemoteAddressIP4, RemotePort, ContextBaseFileName], function=[count(as=conns), min(@timestamp, as=first), max(@timestamp, as=last)])
| sort(conns, order=desc, limit=50)
```
(`ContextBaseFileName` may not exist on network events in every tenant; join on `ContextProcessId` to
`ProcessRollup2.TargetProcessId` if needed.)

### C9. Persistence: new services and Run keys (T1543.003, T1547.001)
```
#event_simpleName=/^(ServiceInstalled|AsepValueUpdate)$/ aid=?aid
| table([@timestamp, #event_simpleName, ServiceDisplayName, ImageFileName, RegObjectName, RegValueName, RegStringValue])
```
(`TODO-verify` event names for your sensor version.)

### C10. Discovery burst: hands-on-keyboard (T1087, T1018, T1016)
```
#event_simpleName=ProcessRollup2 event_platform=Win
| FileName=/^(whoami|net|net1|nltest|ipconfig|systeminfo|quser|tasklist|arp|route)\.exe$/i
| bucket(span=10m, field=[ComputerName, UserName], function=count(as=cmds))
| cmds >= 5
```

### C11. Remote interactive logons to a host (T1021.001)
```
#event_simpleName=UserLogon aid=?aid LogonType=10
| table([@timestamp, UserName, UserSid, RemoteAddressIP4, LogonDomain])
```

### C12. Same command-line pattern on other hosts (fleet scope)
```
#event_simpleName=ProcessRollup2 CommandLine=/<escaped distinctive fragment>/i
| groupBy([ComputerName], function=[count(as=hits), min(@timestamp, as=first), max(@timestamp, as=last)])
| sort(hits, order=desc)
```

### C13. DNS lookups for a suspicious domain (who resolved it)
```
#event_simpleName=DnsRequest DomainName=/(^|\.)evil-domain\.example$/i
| groupBy([ComputerName, ContextProcessId], function=count(as=lookups))
```

Replace `?aid`, `?pid`, `?sha256` with values (or use them as query parameters where your UI supports it).
Never paste attacker-controlled strings into a regex unescaped.
