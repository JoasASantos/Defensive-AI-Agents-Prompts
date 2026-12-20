# Sophos Central query pack (XDR Data Lake SQL and Live Discover osquery)

**Check column names against your tenant before use.** Data Lake rows come from many Sophos queries (`query_name`)
and each has its own columns; the query editor in Threat Analysis Center shows the schema. Columns used here
(`meta_hostname`, `calendar_time`, `name`, `path`, `cmd_line`, `sha256`, `parent_name`, `username`, `sophos_pid`,
`parent_sophos_pid`, `remote_address`, `remote_port`) are common but `TODO-verify` per query_name.
Replace `<…>` placeholders. Always bound time and add `LIMIT`.

## A. XDR Data Lake (`sophos_central_api.py xdr-query "<sql>"`, MCP `sophos_run_xdr_query`)

### 1. Discover which data sources exist for a host (start here)
```sql
SELECT query_name, COUNT(*) AS rows_seen, MIN(calendar_time) AS first_seen, MAX(calendar_time) AS last_seen
FROM xdr_data
WHERE meta_hostname = '<HOST>' AND calendar_time > '<YYYY-MM-DD HH:MM:SS>'
GROUP BY query_name ORDER BY rows_seen DESC LIMIT 200
```

### 2. Process ancestry / children for a PID (process tree rebuild)
```sql
SELECT calendar_time, sophos_pid, parent_sophos_pid, name, path, cmd_line, username, sha256
FROM xdr_data
WHERE meta_hostname = '<HOST>'
  AND (sophos_pid = '<SOPHOS_PID>' OR parent_sophos_pid = '<SOPHOS_PID>' OR sophos_pid = '<PARENT_SOPHOS_PID>')
ORDER BY calendar_time LIMIT 500
```

### 3. Network activity by a process on a host
```sql
SELECT calendar_time, name, cmd_line, remote_address, remote_port, query_name
FROM xdr_data
WHERE meta_hostname = '<HOST>' AND name = '<process.exe>' AND remote_address IS NOT NULL
  AND calendar_time BETWEEN '<START>' AND '<END>'
ORDER BY calendar_time LIMIT 1000
```

### 4. Files written in user-writable paths around the alert
```sql
SELECT calendar_time, name, path, sha256, query_name
FROM xdr_data
WHERE meta_hostname = '<HOST>' AND calendar_time BETWEEN '<START>' AND '<END>'
  AND (LOWER(path) LIKE '%\appdata\%' OR LOWER(path) LIKE '%\temp\%' OR LOWER(path) LIKE '%\programdata\%' OR path LIKE '/tmp/%')
LIMIT 1000
```

### 5. Fleet prevalence of a hash (edr.file_prevalence)
```sql
SELECT sha256, COUNT(DISTINCT meta_hostname) AS hosts, MIN(calendar_time) AS first_seen, MAX(calendar_time) AS last_seen
FROM xdr_data WHERE sha256 = '<SHA256>' GROUP BY sha256
```

### 6. Same command-line pattern across the fleet (scope)
```sql
SELECT meta_hostname, username, name, cmd_line, MIN(calendar_time) AS first_seen, COUNT(*) AS n
FROM xdr_data
WHERE LOWER(cmd_line) LIKE '%<distinctive substring>%' AND calendar_time > '<START>'
GROUP BY meta_hostname, username, name, cmd_line ORDER BY n DESC LIMIT 500
```

### 7. Encoded PowerShell anywhere (hunt, T1059.001 / T1027)
```sql
SELECT meta_hostname, username, calendar_time, cmd_line
FROM xdr_data
WHERE LOWER(name) IN ('powershell.exe','pwsh.exe')
  AND (LOWER(cmd_line) LIKE '% -enc%' OR LOWER(cmd_line) LIKE '%frombase64string%' OR LOWER(cmd_line) LIKE '%-w hidden%')
  AND calendar_time > '<START>'
LIMIT 500
```

### 8. Office or browser spawning a shell (initial access, T1566 / T1204)
```sql
SELECT meta_hostname, calendar_time, parent_name, name, cmd_line
FROM xdr_data
WHERE LOWER(parent_name) IN ('winword.exe','excel.exe','powerpnt.exe','outlook.exe','chrome.exe','msedge.exe')
  AND LOWER(name) IN ('cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe')
  AND calendar_time > '<START>'
LIMIT 500
```

## B. Live Discover (`sophos_central_api.py live-discover "<sql>" --hostname <HOST>`, MCP `sophos_run_live_discover_query`)

Runs on online endpoints only. Quota: 10 runs/min, 500/day per tenant. Sophos journal columns are `TODO-verify`
in the Live Discover schema browser.

### 9. Process journal for a time window (exact tree on the device)
```sql
SELECT datetime(time,'unixepoch') AS utc, sophos_pid, parent_sophos_pid, path_name, cmd_line, sid, sha256
FROM sophos_process_journal
WHERE time > strftime('%s','now','-2 hours')
ORDER BY time LIMIT 2000
```

### 10. Autostart persistence (Windows, T1547 / T1543)
```sql
SELECT name, path, source, status, username FROM startup_items
UNION ALL
SELECT name, path, 'service' AS source, start_type AS status, user_account AS username FROM services
WHERE start_type IN ('AUTO_START','DEMAND_START') AND path NOT LIKE 'C:\Windows\%'
```

### 11. Scheduled tasks pointing outside system folders (T1053.005)
```sql
SELECT name, action, path, enabled, last_run_time, next_run_time
FROM scheduled_tasks
WHERE enabled = 1 AND action NOT LIKE '%\Windows\%' AND action NOT LIKE '%\Program Files%'
```

### 12. Live network connections with owning process (current C2 check)
```sql
SELECT p.pid, p.name, p.path, p.cmdline, s.remote_address, s.remote_port, s.state
FROM process_open_sockets s JOIN processes p USING (pid)
WHERE s.remote_address NOT IN ('', '0.0.0.0', '127.0.0.1', '::', '::1')
```

### 13. Processes running from user-writable or deleted binaries (T1036)
```sql
SELECT pid, name, path, cmdline, on_disk, parent
FROM processes
WHERE on_disk = 0 OR LOWER(path) LIKE '%\appdata\%' OR LOWER(path) LIKE '%\temp\%' OR path LIKE '/tmp/%' OR path LIKE '/dev/shm/%'
```

### 14. Hash a suspicious file on the device
```sql
SELECT path, sha256, size, mtime FROM hash JOIN file USING (path) WHERE path = '<C:\path\to\file.exe>'
```

### 15. Local admins and recently created accounts (T1136 / T1098)
```sql
SELECT u.username, u.uid, g.groupname FROM users u
JOIN user_groups ug ON u.uid = ug.uid JOIN groups g ON g.gid = ug.gid
WHERE g.groupname IN ('Administrators','sudo','wheel','admin')
```

## C. Central filters (no SQL)
- Alerts last 24 h, high severity: `sophos_central_api.py alerts --since 24h --severity high` (filter name TODO-verify).
- Isolated endpoints: `sophos_central_api.py endpoints --isolated`.
- XDR detections with severity ≥ 8 in 7 days: `sophos_central_api.py detections --since 7d --severity 8,9,10`.
