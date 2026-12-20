# Velociraptor VQL cookbook

VQL is SQL-like: `SELECT ... FROM plugin(args) WHERE ... LIMIT n`. `=~` is a regex match, `LET` defines
reusable queries, `foreach()` iterates. **Server-side** queries (run through the API) read the datastore;
**client-side** queries run on endpoints only inside an artifact collection or hunt.
Check artifact names against your server (`SELECT name FROM artifact_definitions()`); built-in names change
between releases. All times UTC.

## Server-side (read, safe for the API / `query` subcommand)

1. **Find a host and when it was last seen**
```sql
SELECT client_id, os_info.fqdn AS fqdn, os_info.system AS os, labels, last_ip,
       timestamp(epoch=last_seen_at) AS last_seen
FROM clients(search='host:WS-0142*')
```

2. **Hosts not seen for more than 7 days (sensor health)**
```sql
SELECT client_id, os_info.fqdn AS fqdn, timestamp(epoch=last_seen_at) AS last_seen
FROM clients()
WHERE last_seen_at / 1000000 < now() - 7 * 86400
```

3. **Collections recently run on a host**
```sql
SELECT session_id, request.artifacts AS artifacts, state, timestamp(epoch=create_time) AS created
FROM flows(client_id='C.0123456789abcdef') ORDER BY create_time DESC LIMIT 20
```

4. **Process list from a finished collection, suspicious parents**
```sql
SELECT Pid, Ppid, Name, CommandLine, Username, CreateTime, Exe
FROM source(client_id='C.0123456789abcdef', flow_id='F.ABC123', artifact='Windows.System.Pslist')
WHERE Name =~ '(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\\.exe$'
```

5. **Rebuild a process tree around one PID (ancestors)**
```sql
LET procs <= SELECT Pid, Ppid, Name, CommandLine FROM source(client_id='C.0123456789abcdef', flow_id='F.ABC123', artifact='Windows.System.Pslist')
SELECT * FROM procs WHERE Pid IN (4242, 1180) OR Ppid = 4242
```
(Iterate: take the `Ppid` of each row and query again until you reach `services.exe`/`explorer.exe`/`systemd`.)

6. **Hash prevalence across a hunt**
```sql
SELECT Fqdn, OSPath, Hash.SHA256 AS sha256
FROM hunt_results(hunt_id='H.ABC123', artifact='Windows.Search.FileFinder')
WHERE Hash.SHA256 = '<sha256>'
```

7. **Which hunts touched a host's artifacts recently**
```sql
SELECT hunt_id, hunt_description, artifacts, state, timestamp(epoch=create_time) AS created
FROM hunts() WHERE create_time / 1000000 > now() - 14 * 86400
```

8. **Autoruns entries that are unsigned (from a collection)**
```sql
SELECT Category, Entry, `Image Path` AS image, `Launch String` AS launch, Signer
FROM source(client_id='C.0123456789abcdef', flow_id='F.ABC123', artifact='Windows.Sysinternals.Autoruns')
WHERE NOT Signer =~ '(?i)verified'
```

## Artifacts to collect (gated: they run on the endpoint)

| Question | Artifact (verify name) | Key parameters |
|---|---|---|
| 9. Running processes | `Windows.System.Pslist`, `Linux.Sys.Pslist`, `MacOS.System.Pslist` | `ProcessRegex` |
| 10. Network connections | `Windows.Network.Netstat`, `Linux.Network.Netstat` | |
| 11. Persistence | `Windows.Sysinternals.Autoruns`, `Windows.System.TaskScheduler`, `Linux.Sys.Crontab` | |
| 12. Event log hunting | `Windows.EventLogs.EvtxHunter` | `IocRegex`, `DateAfter` |
| 13. Triage package | `Windows.KapeFiles.Targets` | `KapeTriage=Y`, `Device=C:` |
| 14. Find files by name/hash | `Windows.Search.FileFinder`, `Generic.Forensic.LocalHashes.Query` (TODO-verify) | `SearchFilesGlob`, `Calculate_Hash` |
| 15. Execution evidence | `Windows.Forensics.Prefetch`, `Windows.Registry.AppCompatCache`, `Windows.Forensics.Amcache` (TODO-verify) | |

Client-side example inside a custom artifact (do not send through `query`; it runs on the server):
```sql
SELECT Pid, Name, CommandLine FROM pslist() WHERE CommandLine =~ '(?i)-enc(odedcommand)?\\s'
```
