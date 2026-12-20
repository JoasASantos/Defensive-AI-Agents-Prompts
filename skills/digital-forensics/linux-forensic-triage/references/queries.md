# Linux triage query pack

Use to confirm host findings in centralized telemetry (which survives local log wiping) and to scope the
same behavior across the fleet. Tables/fields are **examples**: Microsoft Sentinel `Syslog` and Defender XDR
`DeviceProcessEvents` (Linux sensor), Splunk `linux_secure`/`syslog`/`auditd`/Sysmon for Linux, Elastic ECS
(`logs-system.auth-*`, `logs-auditd*`, Elastic Defend `logs-endpoint.events.*`), osquery. **Validate every
table, index and field name against your local schema before running.** Replace `<…>` placeholders.

## 1. SSH brute force followed by success (T1110 → T1078)

**KQL (Sentinel Syslog)**
```kql
let window = 1h;
let fails = Syslog
| where TimeGenerated > ago(7d) and Facility in ("auth","authpriv") and SyslogMessage has_any ("Failed password","Invalid user")
| extend SrcIp = extract(@"from (\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage)
| summarize failCount = count(), firstFail = min(TimeGenerated), lastFail = max(TimeGenerated) by HostName, SrcIp
| where failCount >= 20;
Syslog
| where TimeGenerated > ago(7d) and SyslogMessage has "Accepted "
| extend SrcIp = extract(@"from (\d{1,3}(?:\.\d{1,3}){3})", 1, SyslogMessage),
         User = extract(@"for (\S+) from", 1, SyslogMessage),
         Method = extract(@"Accepted (\S+)", 1, SyslogMessage)
| join kind=inner fails on HostName, SrcIp
| where TimeGenerated between (firstFail .. (lastFail + window))
| project TimeGenerated, HostName, User, SrcIp, Method, failCount
```

**SPL**
```spl
index=* (sourcetype=linux_secure OR sourcetype=syslog) ("Failed password" OR "Invalid user" OR "Accepted ") earliest=-7d
| rex "(?<action>Accepted|Failed) (?<method>\S+) for (invalid user )?(?<user>\S+) from (?<src>\d+\.\d+\.\d+\.\d+)"
| rex "Invalid user (?<user2>\S+) from (?<src2>\d+\.\d+\.\d+\.\d+)"
| eval src=coalesce(src,src2), user=coalesce(user,user2), action=coalesce(action,"Failed")
| stats count(eval(action="Failed")) AS fails count(eval(action="Accepted")) AS ok min(_time) AS first max(_time) AS last values(user) AS users BY host src
| where fails>=20 AND ok>0
```

**ES|QL**
```esql
FROM logs-system.auth-*
| WHERE @timestamp > NOW() - 7 days AND event.category == "authentication" AND system.auth.ssh.event IS NOT NULL
| STATS fails = COUNT_IF(event.outcome == "failure"), ok = COUNT_IF(event.outcome == "success"),
        users = VALUES(user.name) BY host.name, source.ip
| WHERE fails >= 20 AND ok > 0
```
(`COUNT_IF` may be unavailable in older ES|QL versions; use `EVAL f = CASE(event.outcome == "failure", 1, 0)` then `SUM(f)`.)

## 2. Web server user spawning a shell (webshell / RCE) — T1505.003, T1190

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessAccountName in~ ("www-data","apache","nginx","httpd","tomcat","jboss","wildfly","nobody")
   or InitiatingProcessFileName in~ ("php-fpm","php","httpd","apache2","nginx","java","node","python3","gunicorn","uwsgi")
| where FileName in~ ("sh","bash","dash","zsh","nc","ncat","netcat","socat","curl","wget","python","python3","perl","base64","whoami","id","uname")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine
```

**SPL (auditd execve or Sysmon for Linux EventID 1)**
```spl
index=* (sourcetype=linux:audit type=SYSCALL syscall=59) OR (sourcetype="sysmon:linux" EventCode=1)
| eval user=coalesce(User, auid_name, uid), parent=coalesce(ParentImage, ppid_comm), image=coalesce(Image, exe)
| search user IN ("www-data","apache","nginx","tomcat") image IN ("*/sh","*/bash","*/dash","*/nc","*/ncat","*/socat","*/curl","*/wget","*/python*","*/perl")
| table _time host user parent image CommandLine
```

**EQL (Elastic Defend)**
```eql
process where host.os.type == "linux" and event.type == "start" and
  (user.name in ("www-data","apache","nginx","httpd","tomcat") or
   process.parent.name in ("php-fpm*","httpd","apache2","nginx","java","node")) and
  process.name in ("sh","bash","dash","zsh","nc","ncat","socat","curl","wget","python","python3","perl","whoami","id")
```

**Sigma**
```yaml
title: Linux Web Server Process Spawns Shell or Network Utility
id: c285d5ab-df58-446b-ab98-8fd080270eb8
status: experimental
description: Web server or application runtime process spawning a shell or network utility, typical of webshells and RCE.
logsource:
  product: linux
  category: process_creation
detection:
  parent:
    ParentImage|endswith:
      - '/httpd'
      - '/apache2'
      - '/nginx'
      - '/php-fpm'
      - '/lighttpd'
  parent_user:
    User:
      - 'www-data'
      - 'apache'
      - 'nginx'
  child:
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/dash'
      - '/nc'
      - '/ncat'
      - '/socat'
      - '/curl'
      - '/wget'
      - '/perl'
      - '/python3'
  condition: (parent or parent_user) and child
falsepositives:
  - CGI applications or admin panels that legitimately shell out (document and exclude by exact command line)
level: high
tags:
  - attack.persistence
  - attack.t1505.003
  - attack.initial-access
  - attack.t1190
```

## 3. Execution from deleted file, memfd or temp paths — T1620, T1036

**osquery (live, per host or fleet)**
```sql
-- binaries deleted from disk but still running
SELECT pid, name, path, cmdline, uid, parent, start_time FROM processes WHERE on_disk = 0;
-- memfd / tmp-path execution
SELECT pid, name, path, cmdline FROM processes
 WHERE path LIKE '/memfd:%' OR path LIKE '/tmp/%' OR path LIKE '/dev/shm/%' OR path LIKE '/var/tmp/%';
-- process with LD_PRELOAD
SELECT p.pid, p.name, e.value FROM process_envs e JOIN processes p USING (pid) WHERE e.key = 'LD_PRELOAD';
```
(Exclude `runc` `/memfd:runc_cloned` and known JIT runtimes.)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d) and DeviceName =~ "<host>"
| where FolderPath startswith "/tmp/" or FolderPath startswith "/dev/shm/" or FolderPath startswith "/var/tmp/"
     or FolderPath has "memfd:" or FileName startswith "."
| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, InitiatingProcessCommandLine, SHA256
```

**SPL**
```spl
index=* (sourcetype=linux:audit type=EXECVE) OR (sourcetype="sysmon:linux" EventCode=1)
| eval image=coalesce(Image, exe)
| where match(image, "^(/tmp/|/dev/shm/|/var/tmp/|/memfd:)") OR match(image, "/\.[^/]+$")
| stats min(_time) AS first max(_time) AS last values(CommandLine) AS cmd BY host image
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 7 days AND host.os.type == "linux" AND event.type == "start"
  AND (process.executable LIKE "/tmp/*" OR process.executable LIKE "/dev/shm/*" OR process.executable LIKE "/var/tmp/*" OR process.executable LIKE "*memfd:*")
| STATS first = MIN(@timestamp), n = COUNT(*), cmd = VALUES(process.command_line) BY host.name, process.executable
```

## 4. Persistence changes: cron, systemd, SSH keys, ld.so.preload — T1053.003, T1543.002, T1098.004, T1574.006

**osquery**
```sql
SELECT * FROM crontab;
SELECT name, path, source_path, fragment_path, active_state, sub_state FROM systemd_units
 WHERE fragment_path NOT LIKE '/usr/lib/systemd/%' AND fragment_path NOT LIKE '/lib/systemd/%';
SELECT u.username, k.key_file, k.algorithm, k.comment FROM users u CROSS JOIN authorized_keys k USING (uid);
SELECT path, mtime, size FROM file WHERE path = '/etc/ld.so.preload';
SELECT path, mtime, ctime, uid FROM file WHERE path LIKE '/etc/cron.d/%%' OR path LIKE '/etc/systemd/system/%%';
```

**KQL (Defender XDR file events)**
```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_any ("/etc/cron", "/var/spool/cron", "/etc/systemd/system", "/.config/systemd/user", "/.ssh/authorized_keys", "/etc/ld.so.preload", "/etc/profile.d", "/etc/update-motd.d", "/etc/rc.local")
| where ActionType in ("FileCreated","FileModified","FileRenamed")
| project Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessAccountName, InitiatingProcessCommandLine
```

**SPL (auditd with file watch keys — requires rules such as `-w /etc/cron.d -p wa -k cron`)**
```spl
index=* sourcetype=linux:audit key IN ("cron","systemd","sshkeys","preload","sudoers")
| stats min(_time) AS first max(_time) AS last values(exe) AS exe values(auid) AS auid BY host key name
```

**ES|QL**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 30 days AND host.os.type == "linux"
  AND (file.path LIKE "/etc/cron*" OR file.path LIKE "/var/spool/cron/*" OR file.path LIKE "/etc/systemd/system/*"
       OR file.path LIKE "*/.ssh/authorized_keys*" OR file.path == "/etc/ld.so.preload")
| KEEP @timestamp, host.name, event.action, file.path, process.executable, user.name
```

**Sigma**
```yaml
title: Creation or Modification of ld.so.preload
id: 3ba00750-0d67-4a66-af83-3b473a770576
status: experimental
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename: '/etc/ld.so.preload'
  condition: selection
falsepositives:
  - Rare; some security/monitoring agents (verify vendor)
level: high
tags:
  - attack.persistence
  - attack.defense-evasion
  - attack.t1574.006
```

## 5. Log and history tampering — T1070.002, T1070.003

**SPL**
```spl
index=* (sourcetype=linux:audit OR sourcetype="sysmon:linux" OR sourcetype=linux_secure)
  ("history -c" OR "HISTFILE=/dev/null" OR "unset HISTFILE" OR "shred" OR "truncate -s 0" OR "> /var/log/" OR "journalctl --vacuum" OR "rm -rf /var/log" OR "ln -sf /dev/null")
| table _time host user CommandLine
```

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_any ("history -c","HISTFILE=/dev/null","unset HISTFILE","journalctl --vacuum","shred ","/var/log/wtmp","/var/log/auth.log","/var/log/secure")
     and (ProcessCommandLine has_any ("rm ","shred","truncate",">","ln -sf"))
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND host.os.type == "linux"
  AND (process.command_line LIKE "*history -c*" OR process.command_line LIKE "*HISTFILE=/dev/null*"
       OR process.command_line LIKE "*journalctl --vacuum*" OR process.command_line LIKE "*shred*/var/log*")
| KEEP @timestamp, host.name, user.name, process.command_line
```

## 6. Cryptominer indicators — T1496

**osquery**
```sql
SELECT p.pid, p.name, p.path, p.cmdline, s.remote_address, s.remote_port
FROM processes p JOIN process_open_sockets s USING (pid)
WHERE s.remote_port IN (3333, 4444, 5555, 7777, 14444, 45700) OR p.cmdline LIKE '%stratum+tcp%' OR p.cmdline LIKE '%donate-level%';
```

**KQL (Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d) and RemotePort in (3333, 4444, 5555, 7777, 14444, 45700)
| join kind=leftouter (DeviceProcessEvents | where ProcessCommandLine has_any ("stratum+tcp","--donate-level","xmrig") | project DeviceId, ProcessCommandLine) on DeviceId
| summarize n=count(), ips=make_set(RemoteIP, 20) by DeviceName, InitiatingProcessFileName, InitiatingProcessFolderPath
```

**SPL**
```spl
index=* (CommandLine="*stratum+tcp*" OR CommandLine="*donate-level*" OR CommandLine="*xmrig*" OR dest_port IN (3333,4444,5555,7777,14444,45700))
| stats count values(dest_ip) AS dest BY host process_name
```

## 7. Kernel module loads — T1547.006

**osquery**
```sql
SELECT name, size, used_by, status, address FROM kernel_modules;
```

**SPL (auditd with `-a always,exit -F arch=b64 -S init_module -S finit_module -k modules`)**
```spl
index=* sourcetype=linux:audit key=modules | table _time host exe auid comm
```

**KQL (Syslog)**
```kql
Syslog
| where TimeGenerated > ago(30d)
| where SyslogMessage has_any ("module verification failed","taints kernel","out-of-tree module")
| project TimeGenerated, HostName, SyslogMessage
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND host.os.type == "linux"
  AND (message LIKE "*module verification failed*" OR message LIKE "*taints kernel*")
| KEEP @timestamp, host.name, message
```

## 8. Prevalence of a recovered ELF

**KQL (Defender XDR)**
```kql
DeviceFileEvents
| where Timestamp > ago(30d) and SHA256 == "<sha256>"
| summarize hosts=dcount(DeviceName), first=min(Timestamp), paths=make_set(FolderPath, 20)
```

**osquery (fleet)**
```sql
SELECT path, sha256 FROM hash WHERE path IN (SELECT path FROM file WHERE directory IN ('/tmp','/dev/shm','/var/tmp')) AND sha256 = '<sha256>';
```
