# osquery SQL cookbook (Fleet live reports and policies)

osquery SQL is SQLite over virtual tables. Check table availability per platform with the schema
(`get_osquery_schema` MCP tool or https://fleetdm.com/tables). Live reports see **current state** on
**online** hosts. Event tables (`process_events`, `es_process_events`, `socket_events`) need evented
tables enabled in agent options. Keep queries light: no full-disk `file`/`hash` scans without a path.

1. **Processes whose binary is no longer on disk (common for implants)**
```sql
SELECT pid, name, path, cmdline, parent FROM processes WHERE on_disk = 0;
```

2. **Process tree context for a PID (parent and children)**
```sql
SELECT p.pid, p.name, p.cmdline, p.parent, pp.name AS parent_name, pp.cmdline AS parent_cmdline
FROM processes p LEFT JOIN processes pp ON p.parent = pp.pid
WHERE p.pid = 4242 OR p.parent = 4242;
```

3. **Processes with external network connections**
```sql
SELECT DISTINCT p.pid, p.name, p.path, s.remote_address, s.remote_port
FROM process_open_sockets s JOIN processes p USING (pid)
WHERE s.remote_address NOT IN ('', '0.0.0.0', '127.0.0.1', '::', '::1') AND s.remote_port != 0;
```

4. **Listening ports and owning process**
```sql
SELECT l.port, l.protocol, l.address, p.name, p.path FROM listening_ports l JOIN processes p USING (pid)
WHERE l.address NOT IN ('127.0.0.1', '::1');
```

5. **Hash prevalence for a known-bad file (scoped path)**
```sql
SELECT f.path, h.sha256 FROM file f JOIN hash h USING (path)
WHERE f.path LIKE 'C:\Users\%\AppData\Local\Temp\%.exe' AND h.sha256 = '<sha256>';
```

6. **Encoded PowerShell running now (Windows)**
```sql
SELECT pid, parent, cmdline FROM processes
WHERE name IN ('powershell.exe', 'pwsh.exe') AND (cmdline LIKE '%-enc%' OR cmdline LIKE '%FromBase64String%');
```

7. **Windows autoruns: Run keys**
```sql
SELECT name, path, data FROM registry
WHERE key IN ('HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run',
              'HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce')
   OR key LIKE 'HKEY_USERS\%\Software\Microsoft\Windows\CurrentVersion\Run';
```

8. **Scheduled tasks running from user-writable paths (Windows)**
```sql
SELECT name, action, path, enabled, last_run_time FROM scheduled_tasks
WHERE action LIKE '%\AppData\%' OR action LIKE '%\Temp\%' OR action LIKE '%\ProgramData\%';
```

9. **Services with unusual binaries (Windows)**
```sql
SELECT name, display_name, path, start_type, user_account FROM services
WHERE path NOT LIKE 'C:\Windows\%' AND path NOT LIKE '"C:\Program Files%' AND path NOT LIKE 'C:\Program Files%';
```

10. **macOS persistence: launch daemons/agents**
```sql
SELECT label, path, program, program_arguments, run_at_load FROM launchd
WHERE run_at_load = '1' AND path NOT LIKE '/System/%';
```

11. **Linux persistence: cron, systemd units, authorized_keys**
```sql
SELECT command, path FROM crontab;
SELECT id, description, fragment_path, active_state FROM systemd_units WHERE fragment_path LIKE '/etc/systemd/system/%';
SELECT u.username, k.key_file, k.key FROM users u CROSS JOIN authorized_keys k USING (uid);
```

12. **Local admins / sudoers changes**
```sql
SELECT u.username, g.groupname FROM user_groups ug JOIN users u USING (uid) JOIN groups g USING (gid)
WHERE g.groupname IN ('Administrators', 'admin', 'sudo', 'wheel');
```

13. **Recent logins (Linux/macOS)**
```sql
SELECT username, tty, host, time, type FROM last ORDER BY time DESC LIMIT 50;
```

14. **Browser extensions (data theft / adware)**
```sql
SELECT u.username, c.name, c.identifier, c.permissions FROM users u CROSS JOIN chrome_extensions c USING (uid);
```

15. **Policy-style check (returns a row = pass): EDR agent running**
```sql
SELECT 1 FROM processes WHERE name IN ('CSFalconService.exe', 'SentinelAgent.exe', 'MsSense.exe') LIMIT 1;
```
(Fleet policies pass when the query returns at least one row. Adjust process names to your EDR.)

## Fleet API filters that answer questions without SQL
- Hosts with a CVE: `GET /api/v1/fleet/hosts?vulnerability=CVE-2024-3094`
- KEV vulns by exploit probability: `GET /api/v1/fleet/vulnerabilities?exploit=true&order_key=epss_probability&order_direction=desc`
- Hosts failing policy 42: `GET /api/v1/fleet/hosts?policy_id=42&policy_response=failing`
- Offline/missing hosts (coverage gaps): `GET /api/v1/fleet/hosts?status=missing`
