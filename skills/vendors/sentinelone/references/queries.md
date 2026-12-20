# SentinelOne PowerQuery / S1QL query pack

Run these in **Event Search** (Singularity Data Lake / AI SIEM), through the MCP tool `powerquery`, or with
`sentinelone_api.py powerquery '<query>' --since 7d`. `purple_ai` can draft a query from plain English; check what it
produced before you trust the results. **Check field names against your tenant** (the field picker in Event Search):
some fields depend on agent version, OS and data source.

## Essentials

```
event.type = 'Process Creation' and tgt.process.name in:anycase ('powershell.exe','pwsh.exe')   // S1QL v2 filter
| filter tgt.process.cmdline contains:anycase '-enc'                                              // more filtering
| columns event.time, endpoint.name, src.process.user, src.process.name, tgt.process.cmdline      // pick fields
| group n = count(), hosts = estimate_distinct(endpoint.name) by tgt.process.image.sha256          // aggregate
| sort -n
| limit 100
```
- Operators: `=`, `!=`, `in ()`, `contains`, `contains:anycase`, `in:anycase`, `matches` (regex), `and`/`or`/`not`, `*` wildcard in `contains`.
- Pipe commands: `filter`, `columns`, `let` (computed field), `group … by …`, `sort` (`-` = descending), `limit`, `parse`, `nolimit` (`TODO-verify` availability).
- Entity model: `src.process.*` = actor, `tgt.process.*` = launched process, `tgt.file.*`, `registry.*`, `dst.*`/`src.*` network. `src.process.storyline.id` ties a whole Storyline together (the process tree).
- `event.type` values used below: `Process Creation`, `IP Connect`, `DNS Resolved`, `File Creation`, `File Modification`, `Registry Value Modified`, `Registry Key Create`, `Login`, `Scheduled Task Register`, `Behavioral Indicators`.

## Ready queries

**1. Storyline / process tree for an alert**
```
src.process.storyline.id = '<storyline-id>'
| columns event.time, event.type, src.process.parent.name, src.process.name, src.process.cmdline, tgt.process.name, tgt.process.cmdline, tgt.file.path, dst.ip.address, event.dns.request
| sort event.time
```

**2. Office or mail client spawning a shell or script host**
```
event.type = 'Process Creation' and src.process.name in:anycase ('winword.exe','excel.exe','powerpnt.exe','outlook.exe','olk.exe')
  and tgt.process.name in:anycase ('cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe')
| columns event.time, endpoint.name, src.process.user, src.process.name, tgt.process.cmdline
```

**3. Encoded or hidden PowerShell**
```
event.type = 'Process Creation' and tgt.process.name in:anycase ('powershell.exe','pwsh.exe')
  and tgt.process.cmdline matches '(?i)(-e(nc|ncodedcommand)?\s|frombase64string|-w(indowstyle)?\s+hidden|iex|downloadstring)'
| columns event.time, endpoint.name, src.process.name, tgt.process.cmdline
```

**4. Hash prevalence (edr.file_prevalence)**
```
tgt.file.sha256 = '<sha256>' or src.process.image.sha256 = '<sha256>' or tgt.process.image.sha256 = '<sha256>'
| group hosts = estimate_distinct(endpoint.name), first = min(event.time), last = max(event.time) by endpoint.os
```

**5. Outbound connections from a host to public IPs**
```
event.type = 'IP Connect' and endpoint.name = 'WS-0142' and event.network.direction = 'OUTGOING'
  and not (dst.ip.address matches '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.)')
| group conns = count() by src.process.name, dst.ip.address, dst.port.number
| sort -conns
```

**6. Rare DNS domains in the fleet (7 days)**
```
event.type = 'DNS Resolved'
| group hosts = estimate_distinct(endpoint.name), q = count() by event.dns.request
| filter hosts <= 2
| sort -q
| limit 200
```

**7. Persistence: Run keys and services**
```
event.type in ('Registry Value Modified','Registry Key Create')
  and registry.keyPath matches '(?i)(currentversion\\run|currentversion\\runonce|\\services\\|image file execution options)'
| columns event.time, endpoint.name, src.process.name, registry.keyPath, registry.value
```

**8. Scheduled tasks created**
```
event.type = 'Scheduled Task Register' or (event.type = 'Process Creation' and tgt.process.name = 'schtasks.exe' and tgt.process.cmdline contains:anycase '/create')
| columns event.time, endpoint.name, src.process.user, src.process.name, tgt.process.cmdline, task.name
```

**9. Credential dumping patterns (LSASS)**
```
event.type = 'Process Creation'
  and tgt.process.cmdline matches '(?i)(comsvcs\.dll.*minidump|procdump.*lsass|sekurlsa|lsass\.dmp)'
| columns event.time, endpoint.name, src.process.user, src.process.name, tgt.process.cmdline
```

**10. Ransomware precursors**
```
event.type = 'Process Creation'
  and tgt.process.cmdline matches '(?i)(vssadmin.*delete|wmic.*shadowcopy.*delete|wbadmin.*delete|bcdedit.*recoveryenabled.*no)'
| columns event.time, endpoint.name, src.process.user, tgt.process.cmdline
```

**11. Remote interactive and network logons to a server**
```
event.type = 'Login' and endpoint.name = 'SRV-01' and event.login.type in ('REMOTE_INTERACTIVE','NETWORK')
| group n = count() by event.login.userName, src.endpoint.ip.address, event.login.loginIsSuccessful
| sort -n
```
(`TODO-verify` login field names and type values for your agent version.)

**12. Executables dropped in user-writable paths by script hosts**
```
event.type = 'File Creation' and src.process.name in:anycase ('powershell.exe','wscript.exe','mshta.exe','cmd.exe')
  and tgt.file.path matches '(?i)\\(appdata|temp|programdata|users\\public)\\.*\.(exe|dll|ps1|js|vbs|hta|bat)$'
| columns event.time, endpoint.name, src.process.name, tgt.file.path, tgt.file.sha256
```

**13. Behavioral indicators by MITRE technique (fleet view)**
```
event.type = 'Behavioral Indicators'
| group n = count(), hosts = estimate_distinct(endpoint.name) by indicator.name, indicator.category
| sort -hosts
```

**14. Fleet scope for a command-line pattern**
```
event.type = 'Process Creation' and tgt.process.cmdline contains:anycase '<normalized pattern>'
| group events = count(), first = min(event.time), last = max(event.time) by endpoint.name
| sort -events
```

**15. Linux: curl or wget piped to a shell**
```
event.type = 'Process Creation' and endpoint.os = 'linux'
  and tgt.process.cmdline matches '(curl|wget)[^|]*\|\s*(ba|z|da)?sh'
| columns event.time, endpoint.name, src.process.user, src.process.name, tgt.process.cmdline
```
