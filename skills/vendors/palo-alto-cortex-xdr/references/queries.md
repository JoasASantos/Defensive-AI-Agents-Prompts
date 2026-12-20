# Cortex XQL query pack (XDR / XSIAM)

Run these in **Investigation → Query Builder → XQL Search**, or through the API (`start_xql_query`, or
`palo_alto_cortex_xdr_api.py xql '<query>' --since 7d`). Field names follow the `xdr_data` dataset. **Check them
against your tenant's schema** (the field list in the query builder) before you rely on the results: datasets and
fields differ between XDR, XSIAM and added data sources.

## Essentials

```
config case_sensitive = false            // first line, optional
| dataset = xdr_data                     // endpoint telemetry; other datasets: endpoints, alerts (XSIAM), third-party
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name in ("powershell.exe", "pwsh.exe")
| filter action_process_image_command_line contains "-enc"      // also: ~= "regex", not contains, incidr()
| alter cmd_len = len(action_process_image_command_line)
| fields _time, agent_hostname, actor_effective_username, action_process_image_command_line
| comp count() as n, count_distinct(agent_hostname) as hosts by action_process_image_sha256
| sort desc n
| limit 100
```

- Time range comes from the UI picker or the API `timeframe`. In the query text you can write `config timeframe = 7d` (`TODO-verify` support in your version).
- Actor model: `causality_actor_*` is the root of the chain (CGO), `actor_*` is the process doing the action, and `action_*` is the target (child process, file, registry, network).
- `event_type` values used below: `ENUM.PROCESS`, `ENUM.NETWORK`, `ENUM.FILE`, `ENUM.REGISTRY`, `ENUM.LOAD_IMAGE`, `ENUM.EVENT_LOG`.
- `comp` aggregates, `dedup` removes duplicates, `bin _time span = 1h` buckets time, `join` and `union` combine datasets.

## Ready queries

**1. Process tree around an alert (children of a process on one host)**
```
dataset = xdr_data
| filter agent_hostname = "WS-0142" and event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name = "winword.exe" or causality_actor_process_image_name = "winword.exe"
| fields _time, causality_actor_process_image_name, actor_process_image_name, actor_process_command_line,
         action_process_image_name, action_process_image_command_line, action_process_image_sha256, actor_effective_username
| sort asc _time
```

**2. Office or mail client spawning a shell or script host (fleet)**
```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter actor_process_image_name in ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","olk.exe")
| filter action_process_image_name in ("cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe")
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_command_line
```

**3. Encoded or hidden PowerShell**
```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and event_sub_type = ENUM.PROCESS_START
| filter action_process_image_name in ("powershell.exe","pwsh.exe")
| filter action_process_image_command_line ~= "(?i)(-e(nc|ncodedcommand)?\s|frombase64string|-w(indowstyle)?\s+hidden|iex|downloadstring)"
| fields _time, agent_hostname, actor_process_image_name, action_process_image_command_line
```

**4. Hash prevalence (edr.file_prevalence)**
```
dataset = xdr_data
| filter action_process_image_sha256 = "<sha256>" or action_file_sha256 = "<sha256>"
| comp count_distinct(agent_hostname) as hosts, min(_time) as first_seen, max(_time) as last_seen by action_process_image_name
```

**5. Network connections from a process (rare external destinations)**
```
dataset = xdr_data
| filter event_type = ENUM.NETWORK and agent_hostname = "WS-0142"
| filter incidr(action_remote_ip, "10.0.0.0/8") = false and incidr(action_remote_ip, "172.16.0.0/12") = false and incidr(action_remote_ip, "192.168.0.0/16") = false
| comp count() as conns, sum(action_upload) as bytes_out by actor_process_image_name, action_remote_ip, action_remote_port, dst_action_external_hostname
| sort desc conns
```

**6. Beaconing candidates (regular hourly connections to one destination)**
```
dataset = xdr_data
| filter event_type = ENUM.NETWORK and action_remote_ip != null
| bin _time span = 1h
| comp count() as c by agent_hostname, actor_process_image_name, action_remote_ip, _time
| comp count() as active_hours, avg(c) as avg_per_hour by agent_hostname, actor_process_image_name, action_remote_ip
| filter active_hours >= 20
| sort desc active_hours
```

**7. Persistence: Run keys and services written**
```
dataset = xdr_data
| filter event_type = ENUM.REGISTRY
| filter action_registry_key_name ~= "(?i)\\(currentversion\\run|currentversion\\runonce|services\\[^\\]+$|image file execution options)"
| fields _time, agent_hostname, actor_process_image_name, action_registry_key_name, action_registry_value_name, action_registry_data
```

**8. Scheduled task creation**
```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and action_process_image_name = "schtasks.exe" and action_process_image_command_line contains "/create"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_command_line
```

**9. LSASS access or dumping tools (credential access)**
```
dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_command_line ~= "(?i)(comsvcs\.dll.*minidump|procdump.*lsass|sekurlsa|lsass\.dmp)"
| fields _time, agent_hostname, actor_effective_username, actor_process_image_name, action_process_image_command_line
```

**10. Ransomware precursors (shadow copies, backup, recovery)**
```
dataset = xdr_data
| filter event_type = ENUM.PROCESS
| filter action_process_image_command_line ~= "(?i)(vssadmin.*delete|wmic.*shadowcopy.*delete|wbadmin.*delete|bcdedit.*recoveryenabled.*no)"
| fields _time, agent_hostname, actor_effective_username, action_process_image_command_line
```

**11. Files dropped in user-writable paths by script hosts**
```
dataset = xdr_data
| filter event_type = ENUM.FILE and event_sub_type in (ENUM.FILE_CREATE_NEW, ENUM.FILE_WRITE)
| filter actor_process_image_name in ("powershell.exe","wscript.exe","mshta.exe","cmd.exe")
| filter action_file_path ~= "(?i)\\(appdata|temp|programdata|users\\public)\\.*\.(exe|dll|ps1|js|vbs|hta|bat)$"
| fields _time, agent_hostname, actor_process_image_name, action_file_path, action_file_sha256
```

**12. Remote logons to a host (Windows event log 4624 types 3/10)**
```
dataset = xdr_data
| filter event_type = ENUM.EVENT_LOG and action_evtlog_event_id = 4624 and agent_hostname = "SRV-01"
| fields _time, agent_hostname, action_evtlog_message
```
(Logon type and source IP sit inside the event log message or data fields. `TODO-verify` the parsed field names in your tenant.)

**13. Fleet scope for a command-line pattern (7 days)**
```
dataset = xdr_data
| filter event_type = ENUM.PROCESS and action_process_image_command_line contains "<normalized pattern>"
| comp count() as events, min(_time) as first_seen, max(_time) as last_seen by agent_hostname
| sort desc events
```

**14. DNS lookups for a domain**
```
dataset = xdr_data
| filter dns_query_name contains "example-bad.com"
| comp count() as q by agent_hostname, actor_process_image_name, dns_query_name
```

**15. Endpoint inventory: unprotected or disconnected agents**
```
dataset = endpoints
| filter endpoint_status != ENUM.CONNECTED
| fields endpoint_name, endpoint_status, last_seen, operating_system, agent_version
```
(`TODO-verify` the `endpoints` dataset field names. The API alternative is `get_endpoint` with the `endpoint_status` filter.)
