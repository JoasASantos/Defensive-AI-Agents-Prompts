# QRadar AQL cookbook

Custom event properties (quoted names such as `"Process CommandLine"`, `"Parent Process Path"`, `"File Hash"`)
depend on your DSMs, DSM extensions and content packs (e.g. Windows/Sysmon content). Check names in
**Admin > Custom Event Properties** before running. Replace `<>` values. Always keep a time bound.

1. **Events that built an offense**
```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS t, LOGSOURCENAME(logsourceid) AS src, QIDNAME(qid) AS event,
       sourceip, destinationip, username
FROM events WHERE INOFFENSE(<offense_id>) ORDER BY starttime LIMIT 500 LAST 7 DAYS
```

2. **Everything for a host IP, summarized**
```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type, QIDNAME(qid) AS event, COUNT(*) AS n
FROM events WHERE sourceip = '<ip>' OR destinationip = '<ip>'
GROUP BY devicetype, qid ORDER BY n DESC LAST 24 HOURS
```

3. **Failed logons then success (brute force / spray)**
```sql
SELECT username, sourceip, COUNT(*) AS failures
FROM events WHERE CATEGORYNAME(category) ILIKE '%Authentication Failed%' OR QIDNAME(qid) ILIKE '%failed%logon%'
GROUP BY username, sourceip HAVING failures > 20 ORDER BY failures DESC LAST 1 HOURS
```

4. **Password spray: one source, many users**
```sql
SELECT sourceip, UNIQUECOUNT(username) AS users, COUNT(*) AS attempts
FROM events WHERE CATEGORYNAME(category) ILIKE '%Authentication Failed%'
GROUP BY sourceip HAVING users > 10 ORDER BY users DESC LAST 2 HOURS
```

5. **Windows process creation with encoded PowerShell** (Sysmon EID 1 / 4688; property names vary)
```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS t, "Machine Identifier" AS host, username,
       "Process CommandLine" AS cmd
FROM events WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'
  AND "Process CommandLine" IMATCHES '.*powershell.*\s-(e|en|enc|encodedcommand)\s.*'
LAST 24 HOURS
```

6. **Office spawning a shell**
```sql
SELECT "Machine Identifier" AS host, username, "Parent Process Path" AS parent, "Process Path" AS child, "Process CommandLine" AS cmd
FROM events WHERE "Parent Process Path" IMATCHES '.*\\(winword|excel|powerpnt|outlook)\.exe'
  AND "Process Path" IMATCHES '.*\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32)\.exe'
LAST 7 DAYS
```

7. **New service / scheduled task**
```sql
SELECT "Machine Identifier" AS host, username, QIDNAME(qid) AS event, UTF8(payload) AS raw
FROM events WHERE "EventID" IN ('7045','4697','4698') LAST 24 HOURS
```

8. **Privileged group membership changes**
```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS t, username AS actor, "Group Name" AS grp, "Target Username" AS member
FROM events WHERE "EventID" IN ('4728','4732','4756') AND "Group Name" ILIKE '%admin%' LAST 7 DAYS
```

9. **Traffic to an IOC list in a reference set**
```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS n
FROM events WHERE REFERENCESETCONTAINS('<IOC IPs>', destinationip)
GROUP BY sourceip, destinationip, destinationport LAST 24 HOURS
```

10. **Large outbound flows (possible exfiltration)**
```sql
SELECT sourceip, destinationip, APPLICATIONNAME(applicationid) AS app, SUM(sourcebytes) AS bytes_out
FROM flows WHERE NOT INCIDR('10.0.0.0/8', destinationip) AND NOT INCIDR('172.16.0.0/12', destinationip)
  AND NOT INCIDR('192.168.0.0/16', destinationip)
GROUP BY sourceip, destinationip, applicationid HAVING bytes_out > 1000000000 ORDER BY bytes_out DESC LAST 24 HOURS
```

11. **Beaconing candidates (regular connections to one destination)**
```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS conns, MIN(starttime) AS first, MAX(starttime) AS last
FROM flows WHERE NOT INCIDR('10.0.0.0/8', destinationip)
GROUP BY sourceip, destinationip, destinationport HAVING conns > 200 ORDER BY conns DESC LAST 24 HOURS
```
Review interval regularity offline (connection count per hour bucket).

12. **DNS queries for a domain** (proxy/DNS log source property names vary)
```sql
SELECT sourceip, "DNS Query" AS q, COUNT(*) AS n FROM events WHERE "DNS Query" ILIKE '%<domain.tld>' GROUP BY sourceip, "DNS Query" LAST 7 DAYS
```

13. **Log source silence check (before concluding "nothing happened")**
```sql
SELECT LOGSOURCENAME(logsourceid) AS src, MAX(starttime) AS last_event, COUNT(*) AS n
FROM events GROUP BY logsourceid ORDER BY last_event ASC LAST 24 HOURS
```

14. **Full-text search in payloads**
```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS t, LOGSOURCENAME(logsourceid) AS src, UTF8(payload) AS raw
FROM events WHERE TEXT SEARCH '<string>' LIMIT 200 LAST 24 HOURS
```
