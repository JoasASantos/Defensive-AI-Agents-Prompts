# Trellix query cookbook

Three languages:
- **RTS (Real-Time Search)** syntax for Trellix EDR: queries **online endpoints now** (current state plus the
  endpoint's own short history collectors). Shape: `Collector field, field [AND Collector2 field] WHERE Collector field
  <operator> "value" [AND|OR ...]`. Operators seen in Trellix's examples: `equals`, `not equals`, `contains`,
  `starts with`, `ends with`. Collectors used below (from Trellix's RTS-Queries repo,
  https://github.com/trellix-enterprise/RTS-Queries): `HostInfo`, `Processes`, `ProcessHistory`, `CommandLineHistory`,
  `Files`, `NetworkFlow`, `DnsCache`, `AutoRun`, `ScheduledTasks`, `Services`, `InteractiveSessions`.
  Run with `trellix_api.py rts "<query>"` or EDR console → Real-Time Search.
- **Historical search** syntax for Trellix EDR stored telemetry: `Field = value and Field2 = value` with
  `startTime`/`endTime` set on the request (examples from Trellix samples: `ProcessName = powershell.exe and
  DeviceName = WS-0142`, `ProcessName contains exe`). The full field list is in the EDR console → Historical Search
  (`TODO-verify` field names other than `ProcessName` and `DeviceName`). Run with `trellix_api.py hsearch`.
- **MQL** (Helix) for SIEM events: `field=value field2:[a,b] | groupby field | ...`. Common fields: `class`,
  `metaclass`, `srcipv4`, `dstipv4`, `dstport`, `domain`, `uri`, `username`, `hostname`, `process`, `args`, `md5`,
  `sha256`, `eventid`. Field names depend on parser `class`: validate with `get_search_fields` / the Helix UI.
  Run with `trellix_api.py helix-search "<mql>"`.

RTS hits every online host and returns only what is on the endpoint now: absence of a hit on an offline host proves
nothing. Never paste attacker-controlled strings unescaped into a query (quote them, strip `"`).

## Real-Time Search (EDR)

### R1. Hash prevalence: which hosts have this file now (`edr.file_prevalence`)
```
HostInfo hostname, ip_address AND Files name, sha256, status, full_name
    WHERE Files sha256 equals "<sha256>"
```

### R2. Hash executed recently (process history)
```
HostInfo hostname AND ProcessHistory sha256, started_at, name, cmdline
    WHERE ProcessHistory sha256 equals "<sha256>"
```

### R3. Credential-dumping command lines (T1003.001)
```
HostInfo hostname AND CommandLineHistory command_line
    WHERE CommandLineHistory command_line contains "sekurlsa::"
        OR CommandLineHistory command_line contains "lsadump::"
        OR CommandLineHistory command_line contains "comsvcs.dll"
```

### R4. Imposter svchost.exe (T1036.005)
```
HostInfo hostname AND ProcessHistory parentname, name, id, cmdline
    WHERE ProcessHistory parentname not equals "services.exe"
        AND ProcessHistory name equals "svchost.exe"
```

### R5. Encoded PowerShell (T1059.001, T1027)
```
HostInfo hostname AND CommandLineHistory command_line
    WHERE CommandLineHistory command_line contains "-enc"
        OR CommandLineHistory command_line contains "-encodedcommand"
```

### R6. Connections to a suspicious IP (T1071)
```
HostInfo hostname AND NetworkFlow status, proto, direction, src_ip, src_port, dst_ip, dst_port, process
    WHERE NetworkFlow dst_ip equals "<ip>"
```
(`process` on NetworkFlow: `TODO-verify` field name in your tenant.)

### R7. Who resolved a domain (DNS cache)
```
HostInfo hostname AND DnsCache hostname, ipaddress
    WHERE DnsCache hostname equals "evil.example"
```

### R8. Autoruns from user-writable paths (T1547.001)
```
HostInfo hostname AND AutoRun entry, entry_location, image_path, category, enabled
    WHERE AutoRun image_path contains "\Users\"
        AND AutoRun image_path ends with ".exe"
```

### R9. Suspicious scheduled tasks (T1053.005)
```
HostInfo hostname AND ScheduledTasks status, logon_type, taskname, last_run, username, folder, taskrun
    WHERE ScheduledTasks taskrun contains "powershell"
        OR ScheduledTasks taskrun contains "\AppData\"
```

### R10. Services running as non-system accounts (T1543.003)
```
HostInfo hostname AND Services startuptype, name, user, status
    WHERE Services status equals "Running"
        AND Services user not equals "LocalSystem"
```

### R11. Where has a user logged on (lateral movement scope)
```
HostInfo hostname AND InteractiveSessions userid, name
    WHERE InteractiveSessions userid equals "jdoe"
```

## Historical Search (EDR)

| # | Question | Query (`startTime`/`endTime` on the request) |
|---|---|---|
| H1 | Process activity on one host | `DeviceName = WS-0142` |
| H2 | A process name anywhere | `ProcessName = rundll32.exe` |
| H3 | Process on one host | `ProcessName = powershell.exe and DeviceName = WS-0142` |
| H4 | Partial match | `ProcessName contains mimikatz` |

Parent/child, command-line, hash and network fields: `TODO-verify` in the Historical Search UI field picker before
building process trees through the API. Until then, rebuild trees from alert/detection `traceId`, `parentTraceId`,
`parentsTraceId` and the console's process graph.

## Threat / alert filters (API)

| # | Question | Call |
|---|---|---|
| F1 | Threats, last 24 h, score ≥ 30 | `trellix_api.py threats --since 24h --min-score 30` (filter `{"severities":[...],"scoreRange":[30]}`) |
| F2 | High and above | `--min-severity 3` (severities `s3`–`s5`; banding `TODO-verify`) |
| F3 | Alerts of high severity | `trellix_api.py alerts --filter '{"severities":["s3","s4","s5"]}'` |
| F4 | Everything about one threat | `trellix_api.py threat <id>` (affected hosts + detections) |

## Helix MQL

### M1. Failed Windows logons by source (T1110)
```
class=ms_windows_event eventid=4625 | groupby [srcipv4, username]
```

### M2. Hosts talking to an IP
```
dstipv4=<ip> | groupby [srcipv4, hostname]
```

### M3. DNS queries for a domain
```
domain=evil.example | groupby [srcipv4]
```

### M4. Process with a hash (EDR/Windows data in Helix)
```
sha256=<sha256> | groupby [hostname, process]
```

`groupby` list syntax, `metaclass` values and time directives: `TODO-verify` with `validate_mql` (mcp-helix) or the
Helix search bar. Set the time range in the UI or API, not inside the query.

## ePO on-prem Web API quick lookups

| Question | Call |
|---|---|
| Find a system by name, IP or user | `/remote/system.find?searchText=WS-0142&:output=json` |
| Systems in a group | `/remote/epogroup.findSystems?groupId=<id>&:output=json` |
| Tables available for queries | `/remote/core.listTables?:output=json` |
| Parameters of any command | `/remote/core.help?command=core.executeQuery&:output=json` |
