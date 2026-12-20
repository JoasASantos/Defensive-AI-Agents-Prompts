# Carbon Black Cloud query cookbook (Enterprise EDR process search)

Syntax: Lucene-like `field:value`, `AND` / `OR` / `NOT` (uppercase), `*` wildcards, quotes for phrases,
`-field:value` to exclude, ranges `[a TO b]`. Most text fields are case-insensitive. Paths need escaping of
backslashes and spaces (`process_name:c\:\\windows\\system32\\cmd.exe` or use the leaf name).

Run in the console (**Investigate → Processes**) or with
`vmware_carbon_black_api.py processes "<query>" --since 7d`. Check field names against your tenant
(Investigate → search field list) before relying on a query: fields can differ by sensor version.

## Core fields

| Field | Meaning |
|---|---|
| `process_name`, `process_cmdline`, `process_hash`, `process_username`, `process_guid`, `process_pid` | The process |
| `parent_name`, `parent_hash`, `parent_guid` | Parent process |
| `childproc_name`, `childproc_count` | Children |
| `netconn_ipv4`, `netconn_domain`, `netconn_port`, `netconn_count` | Network connections |
| `filemod_name`, `filemod_count` | File modifications |
| `regmod_name`, `regmod_count` | Registry modifications |
| `modload_name`, `modload_count` | Module loads |
| `crossproc_name` | Cross-process (handle open, injection) targets |
| `device_name`, `device_os`, `device_id` | Endpoint |
| `process_publisher`, `process_publisher_state` | Signature |
| `alert_id`, `watchlist_hit` | Links to alerts and watchlists `TODO-verify` |

## Ready queries

1. **Encoded PowerShell**
   `process_name:powershell.exe AND (process_cmdline:-enc OR process_cmdline:-encodedcommand OR process_cmdline:frombase64string)`
2. **Office spawning a shell or script host (phishing, T1566.001)**
   `parent_name:(winword.exe OR excel.exe OR powerpnt.exe OR outlook.exe) AND process_name:(cmd.exe OR powershell.exe OR wscript.exe OR cscript.exe OR mshta.exe OR rundll32.exe)`
3. **Web server spawning a shell (web shell, T1505.003)**
   `parent_name:(w3wp.exe OR httpd.exe OR nginx.exe OR tomcat*.exe OR java.exe) AND process_name:(cmd.exe OR powershell.exe OR whoami.exe OR net.exe)`
4. **LSASS access (credential dumping, T1003.001)**
   `crossproc_name:lsass.exe AND -process_name:(MsMpEng.exe OR csrss.exe OR wininit.exe OR svchost.exe)`
5. **comsvcs.dll MiniDump**
   `process_name:rundll32.exe AND process_cmdline:comsvcs* AND process_cmdline:minidump`
6. **LOLBin downloads (T1105)**
   `process_name:(certutil.exe OR bitsadmin.exe OR curl.exe) AND process_cmdline:(urlcache OR transfer OR http*)`
7. **Scheduled task / service creation (persistence)**
   `process_name:schtasks.exe AND process_cmdline:/create` · `process_name:sc.exe AND process_cmdline:create`
8. **Run-key persistence (T1547.001)**
   `regmod_name:*\\currentversion\\run*`
9. **Shadow copy deletion (ransomware precursor, T1490)**
   `(process_name:vssadmin.exe AND process_cmdline:delete) OR (process_name:wmic.exe AND process_cmdline:shadowcopy) OR (process_name:wbadmin.exe AND process_cmdline:delete)`
10. **Hash prevalence (scope)**
    `process_hash:<sha256>`: count distinct `device_name` (script `prevalence <sha256>`)
11. **Connections to a domain or IP**
    `netconn_domain:*evil.example*` · `netconn_ipv4:203.0.113.10`
12. **Remote execution tools (lateral movement, T1021/T1569.002)**
    `process_name:(psexesvc.exe OR wmiprvse.exe OR wsmprovhost.exe) AND childproc_name:(cmd.exe OR powershell.exe)`
13. **RMM tools (T1219)**
    `process_name:(anydesk.exe OR teamviewer.exe OR screenconnect*.exe OR atera*.exe OR splashtop*.exe OR rustdesk.exe)`
14. **Unsigned binaries from user-writable paths**
    `process_publisher_state:FILE_SIGNATURE_STATE_NOT_SIGNED AND process_name:(*\\appdata\\* OR *\\temp\\* OR *\\downloads\\*)` (`TODO-verify` enum value)
15. **Linux reverse shell patterns**
    `device_os:LINUX AND process_cmdline:("/dev/tcp/" OR "nc -e" OR "bash -i")`

## Alert search criteria (alerts v7 `_search`)

```json
{"time_range": {"range": "-1d"}, "criteria": {"minimum_severity": 7, "device_os": ["WINDOWS"]},
 "exclusions": {"type": ["WATCHLIST"]}, "rows": 100}
```
Alert types include `CB_ANALYTICS`, `WATCHLIST`, `DEVICE_CONTROL`, `HOST_BASED_FIREWALL`, `INTRUSION_DETECTION_SYSTEM`,
`CONTAINER_RUNTIME` (`TODO-verify` the list for your license).
