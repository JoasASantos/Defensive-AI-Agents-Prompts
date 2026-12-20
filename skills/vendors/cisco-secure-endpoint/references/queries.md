# Cisco Secure Endpoint hunting recipes

Secure Endpoint has no free-text query language over raw telemetry. Hunting uses three tools:
1. **API IOC searches**: `computers/activity?q=` (fleet), `computers/{guid}/trajectory?q=` (one host), `events` filters.
2. **Orbital Advanced Search** (Advantage tier and above): osquery SQL run live on endpoints (console → Orbital).
   Orbital API endpoints are `TODO-verify`; give the SQL to the analyst.
3. **Cisco XDR** `xdr_investigate` / `xdr_intel_sightings` (MCP) for cross-product sightings.

Check table and column names against your osquery/Orbital version before running.

## API recipes

| # | Question | Call |
|---|---|---|
| 1 | Which computers saw this SHA-256? (prevalence) | `activity <sha256>` → `GET /v1/computers/activity?q=<sha256>` |
| 2 | Which computers contacted this IP / URL? | `activity 203.0.113.10` · `activity hxxps://evil[.]example/x` (refang for the call) |
| 3 | Which computers ran a file named X? | `activity invoice.js` |
| 4 | Everything a host did with an IOC | `trajectory <guid> --q <ioc>` |
| 5 | Detections in the last 24 h | `event-types` (find "Threat Detected" ids) then `events --event-type <id> --since 24h` |
| 6 | Detections for one hash | `events --sha256 <sha256> --since 7d` |
| 7 | Events on one host | `events --connector-guid <guid> --since 48h` |
| 8 | Is the host isolated / can it be? | `isolation <guid>` |
| 9 | What is already blocked? | `file-lists --kind scd`, `file-lists --kind appblock` |
| 10 | Vulnerable software on a host | `vulns --guid <guid>` |
| 11 | Activity of a user | `GET /v1/computers/user_activity?q=<username>` |

## Orbital (osquery SQL) recipes

12. **Running processes with no binary on disk (fileless / deleted)**
    ```sql
    SELECT pid, name, path, cmdline FROM processes WHERE on_disk = 0;
    ```
13. **Encoded PowerShell running now**
    ```sql
    SELECT pid, parent, cmdline FROM processes
    WHERE name LIKE 'powershell%' AND (cmdline LIKE '%-enc%' OR cmdline LIKE '%FromBase64String%');
    ```
14. **Listening ports and owning process**
    ```sql
    SELECT p.name, p.path, l.port, l.address FROM listening_ports l JOIN processes p USING (pid) WHERE l.port <> 0;
    ```
15. **Run-key persistence (Windows)**
    ```sql
    SELECT name, path, data FROM registry
    WHERE key LIKE 'HKEY_USERS\%\Software\Microsoft\Windows\CurrentVersion\Run%'
       OR key LIKE 'HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run%';
    ```
16. **Scheduled tasks pointing to user-writable paths**
    ```sql
    SELECT name, action, path FROM scheduled_tasks WHERE action LIKE '%AppData%' OR action LIKE '%\Temp\%';
    ```
17. **Recently created local admin accounts**
    ```sql
    SELECT u.username, g.groupname FROM users u JOIN user_groups ug USING (uid) JOIN groups g USING (gid)
    WHERE g.groupname = 'Administrators';
    ```
18. **Linux cron and authorized_keys persistence**
    ```sql
    SELECT * FROM crontab; SELECT * FROM authorized_keys;
    ```

## Console pivots
- **Device Trajectory** (per computer): process lineage, file and network events; best process-tree view.
- **File Trajectory** (per SHA-256): first seen, all computers, parent processes.
- **Events** page filters: event type, group, computer, hash.
