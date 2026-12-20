# Persistence hunt query pack

Same logic in several dialects. Tables, indexes and fields are **examples** from common default schemas
(Defender XDR advanced hunting, Sentinel `SecurityEvent`/`AuditLogs`/`AWSCloudTrail`, Splunk Sysmon TA and
CloudTrail add-on, Elastic Defend/ECS, osquery). **Validate every field name and index against your local
schema before running.** Use `query-translator` for other dialects. Placeholders: `<…>`.

## 1. Fleet stacking of autostart entries (long tail)

**osquery** (run fleet-wide, e.g. as a scheduled pack; stack centrally)
```sql
-- Windows: Run keys, startup folders, services, tasks
SELECT 'startup' AS mech, name, path, source, username FROM startup_items;
SELECT 'service' AS mech, name, path, module_path, start_type, user_account FROM services
  WHERE start_type IN ('AUTO_START','DEMAND_START') ;
SELECT 'task' AS mech, name, action, path, enabled, hidden, last_run_time FROM scheduled_tasks WHERE enabled = 1;
-- Hash + signature of targets (Windows)
SELECT f.path, h.sha256, a.result AS signed, a.subject_name
  FROM file f JOIN hash h USING (path) LEFT JOIN authenticode a USING (path)
  WHERE f.path IN (SELECT path FROM startup_items);
```

**KQL (Defender XDR)**: registry autostart values, stacked by normalized value
```kql
DeviceRegistryEvents
| where Timestamp > ago(30d) and ActionType in ("RegistryValueSet", "RegistryKeyCreated")
| where RegistryKey has_any (@"\CurrentVersion\Run", @"\CurrentVersion\RunOnce", @"\Policies\Explorer\Run",
        @"\Winlogon", @"\Image File Execution Options", @"\SilentProcessExit", @"\AppCertDlls", @"\Control\Lsa")
| extend Norm = tolower(replace_regex(RegistryValueData, @"(?i)c:\\users\\[^\\]+", @"c:\users\<u>"))
| extend Norm = replace_regex(Norm, @"\d+\.\d+\.\d+(\.\d+)?", "<ver>")
| summarize hosts = dcount(DeviceId), sample_hosts = make_set(DeviceName, 5),
            creators = make_set(InitiatingProcessFileName, 5), first = min(Timestamp)
            by RegistryKeyNorm = tolower(replace_regex(RegistryKey, @"S-1-5-21-[\d-]+", "<sid>")), RegistryValueName, Norm
| where hosts <= 3
| order by hosts asc, first desc
```

**SPL (Sysmon EventCode 13)**
```spl
index=sysmon EventCode=13 earliest=-30d
  (TargetObject="*\\CurrentVersion\\Run*" OR TargetObject="*\\Winlogon\\*" OR TargetObject="*\\Image File Execution Options\\*"
   OR TargetObject="*\\SilentProcessExit\\*" OR TargetObject="*\\AppCertDlls\\*" OR TargetObject="*\\Control\\Lsa\\*")
| eval norm=lower(replace(Details, "(?i)c:\\\\users\\\\[^\\\\]+", "c:\\users\\<u>"))
| eval key=lower(replace(TargetObject, "S-1-5-21-[\d-]+", "<sid>"))
| stats dc(host) AS hosts values(host) AS hosts_list values(Image) AS creators min(_time) AS first BY key, norm
| where hosts<=3 | sort hosts, -first
```

**ES|QL (Elastic Defend)**
```esql
FROM logs-endpoint.events.registry-*
| WHERE @timestamp > NOW() - 30 days AND event.type == "change"
  AND (registry.path LIKE "*\\CurrentVersion\\Run*" OR registry.path LIKE "*\\Winlogon\\*"
       OR registry.path LIKE "*\\Image File Execution Options\\*" OR registry.path LIKE "*\\AppCertDlls\\*")
| EVAL norm = TO_LOWER(REPLACE(registry.data.strings, "(?i)c:\\\\users\\\\[^\\\\]+", "c:\\\\users\\\\<u>"))
| STATS hosts = COUNT_DISTINCT(host.id), creators = VALUES(process.name), first = MIN(@timestamp) BY registry.key, norm
| WHERE hosts <= 3
| SORT hosts ASC, first DESC
```

**Masquerading: same name, different hash/signer** (KQL, Defender XDR services/tasks via process images)
```kql
DeviceProcessEvents
| where Timestamp > ago(30d) and InitiatingProcessFileName in~ ("services.exe", "svchost.exe", "taskeng.exe")
| summarize hosts = dcount(DeviceId), signers = make_set(InitiatingProcessSignatureStatus) by FileName, SHA256
| summarize variants = count(), total_hosts = sum(hosts), detail = make_bag(bag_pack(SHA256, hosts)) by FileName
| where variants > 1
```
(Field availability varies; with no signer field, stack by `FileName, SHA256` and compare to inventory.)

## 2. New services and scheduled tasks created by non-installer processes

**KQL**
```kql
union
 (DeviceEvents | where ActionType == "ServiceInstalled"
   | extend Name = tostring(parse_json(AdditionalFields).ServiceName), Mech = "service"),
 (DeviceEvents | where ActionType == "ScheduledTaskCreated"
   | extend Name = tostring(parse_json(AdditionalFields).TaskName), Mech = "task",
            Detail = tostring(parse_json(AdditionalFields).TaskContent))
| where Timestamp > ago(30d)
| where InitiatingProcessFileName !in~ ("msiexec.exe", "trustedinstaller.exe", "tiworker.exe", "ccmexec.exe", "<your-ESD-agent>.exe")
| project Timestamp, DeviceName, Mech, Name, Detail, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

**SPL**
```spl
index=wineventlog ((EventCode=4698) OR (source="XmlWinEventLog:System" EventCode=7045)) earliest=-30d
| rex field=Task_Content "<Command>(?<task_cmd>[^<]+)</Command>(\s*<Arguments>(?<task_args>[^<]*)</Arguments>)?"
| eval target=coalesce(ImagePath, task_cmd." ".task_args)
| regex target="(?i)(\\\\appdata\\\\|\\\\temp\\\\|\\\\programdata\\\\|\\\\users\\\\public\\\\|powershell|mshta|rundll32|regsvr32|wscript|cscript|-enc|frombase64|http)"
| table _time host EventCode Task_Name ServiceName target
```

**Hidden scheduled task (SD value removed)** — Sysmon 12/13 on TaskCache
```spl
index=sysmon (EventCode=12 OR EventCode=13) TargetObject="*\\Schedule\\TaskCache\\Tree\\*\\SD" EventType=DeleteValue
| table _time host Image User TargetObject
```

**Sigma (detection candidate)**
```yaml
title: Scheduled Task Security Descriptor Deleted (Hidden Task)
status: experimental
logsource: {product: windows, category: registry_delete}
detection:
  selection:
    EventType: DeleteValue
    TargetObject|contains: '\Schedule\TaskCache\Tree\'
    TargetObject|endswith: '\SD'
  condition: selection
falsepositives: [Unknown, rare]
level: high
tags: [attack.persistence, attack.t1053.005, attack.defense_evasion, attack.t1564]
```

## 3. WMI event subscriptions

**KQL (Sentinel, Sysmon via Event table)**
```kql
Event
| where TimeGenerated > ago(30d) and Source == "Microsoft-Windows-Sysmon" and EventID in (19, 20, 21)
| extend D = parse_xml(EventData)
| project TimeGenerated, Computer, EventID, RenderedDescription, EventData
```

**Defender XDR**
```kql
DeviceEvents
| where Timestamp > ago(30d) and ActionType == "WmiBindEventFilterToConsumer"
| extend F = parse_json(AdditionalFields)
| project Timestamp, DeviceName, F, InitiatingProcessFileName, InitiatingProcessAccountName
```

**SPL**
```spl
index=sysmon EventCode IN (19,20,21) earliest=-30d
| table _time host EventCode Operation Name Query Type Destination Consumer Filter User
```

**osquery**
```sql
SELECT b.consumer, b.filter, c.name, c.command_line_template, c.executable_path
FROM wmi_filter_consumer_binding b LEFT JOIN wmi_cli_event_consumers c ON b.consumer LIKE '%' || c.name || '%';
SELECT name, scripting_engine, script_file_name, script_text FROM wmi_script_event_consumers;
```

## 4. COM hijack, IFEO, AppInit, LSA (targeted)

**KQL (Defender XDR)**
```kql
DeviceRegistryEvents
| where Timestamp > ago(30d) and ActionType == "RegistryValueSet"
| where (RegistryKey has @"HKEY_CURRENT_USER\" and RegistryKey has @"\Classes\CLSID\" and RegistryKey has_any ("InprocServer32", "LocalServer32", "TreatAs"))
     or (RegistryKey has "Image File Execution Options" and RegistryValueName in~ ("Debugger", "GlobalFlag"))
     or (RegistryKey has "SilentProcessExit" and RegistryValueName =~ "MonitorProcess")
     or (RegistryValueName in~ ("AppInit_DLLs", "LoadAppInit_DLLs"))
     or (RegistryKey has @"\Control\Lsa" and RegistryValueName in~ ("Authentication Packages", "Security Packages", "Notification Packages"))
| project Timestamp, DeviceName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
```

**EQL**
```eql
registry where registry.path : (
  "HKEY_USERS\\*\\Software\\Classes\\CLSID\\*\\InprocServer32\\",
  "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\*\\Debugger",
  "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs",
  "HKLM\\SYSTEM\\*ControlSet*\\Control\\Session Manager\\AppCertDlls\\*")
  and not process.executable : ("C:\\Windows\\System32\\msiexec.exe", "C:\\Program Files*\\*")
```

## 5. Linux and macOS

**osquery**
```sql
-- ld.so.preload (any content is suspicious)
SELECT * FROM file WHERE path = '/etc/ld.so.preload' AND size > 0;
-- cron entries, flag download/exec patterns
SELECT * FROM crontab WHERE command LIKE '%curl%' OR command LIKE '%wget%' OR command LIKE '%base64%'
   OR command LIKE '%/dev/tcp%' OR command LIKE '%/tmp/%' OR command LIKE '%/dev/shm/%' OR event = '@reboot';
-- systemd units not in vendor dirs, recently modified
SELECT u.id, u.fragment_path, u.active_state, f.mtime FROM systemd_units u JOIN file f ON f.path = u.fragment_path
WHERE u.fragment_path LIKE '/etc/systemd/system/%' OR u.fragment_path LIKE '/run/systemd/%' OR u.fragment_path LIKE '/home/%';
-- authorized_keys, stack by key across fleet
SELECT username, key, key_file, algorithm FROM users JOIN authorized_keys USING (uid);
-- UID 0 accounts other than root
SELECT username, uid, shell FROM users WHERE uid = 0 AND username != 'root';
-- PAM lines using pam_exec or non-standard modules
SELECT path, line FROM augeas WHERE path LIKE '/etc/pam.d/%' AND (value LIKE '%pam_exec%' OR value LIKE '%/tmp/%');
-- macOS launchd items with risky program paths
SELECT label, path, program, program_arguments, run_at_load, keep_alive FROM launchd
WHERE program_arguments LIKE '%/tmp/%' OR program_arguments LIKE '%/Users/Shared/%' OR program_arguments LIKE '%osascript%'
   OR program_arguments LIKE '%bash -c%' OR program_arguments LIKE '%python%-c%' OR path LIKE '/Users/%/Library/LaunchAgents/%';
```
(Package ownership: follow up with `rpm -qf <path>` / `dpkg -S <path>`; unowned files in system dirs are candidates.)

**SPL (auditd / EDR file events on Linux)**
```spl
index=linux (sourcetype=linux:audit OR sourcetype=<edr_file_events>) earliest=-30d
  (file_path IN ("/etc/ld.so.preload","/etc/crontab","/etc/rc.local") OR file_path="/etc/cron.d/*" OR file_path="/etc/systemd/system/*"
   OR file_path="/etc/pam.d/*" OR file_path="*/.ssh/authorized_keys" OR file_path="/etc/profile.d/*" OR file_path="*/.bashrc")
  action IN (created, modified, write)
| stats min(_time) AS first values(process_name) AS writers values(user) AS users BY host, file_path
| where NOT match(writers, "^(dpkg|rpm|yum|dnf|apt|puppet|chef-client|ansible.*)$")
```

**KQL (Defender for Endpoint on Linux/macOS)**
```kql
DeviceFileEvents
| where Timestamp > ago(30d) and ActionType in ("FileCreated", "FileModified")
| where FolderPath startswith "/etc/cron" or FolderPath startswith "/etc/systemd/system" or FolderPath startswith "/etc/pam.d"
     or FolderPath == "/etc" and FileName == "ld.so.preload" or FileName == "authorized_keys"
     or FolderPath has "/Library/LaunchAgents" or FolderPath has "/Library/LaunchDaemons"
| where InitiatingProcessFileName !in~ ("dpkg", "rpm", "yum", "dnf", "apt", "puppet", "installer", "softwareupdated")
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```

**ES|QL**
```esql
FROM logs-endpoint.events.file-*
| WHERE @timestamp > NOW() - 30 days AND host.os.type IN ("linux", "macos") AND event.type IN ("creation", "change")
  AND (file.path LIKE "/etc/cron*" OR file.path LIKE "/etc/systemd/system/*" OR file.path == "/etc/ld.so.preload"
       OR file.path LIKE "*/.ssh/authorized_keys" OR file.path LIKE "*/Library/LaunchAgents/*" OR file.path LIKE "/Library/LaunchDaemons/*")
  AND NOT process.name IN ("dpkg", "rpm", "yum", "dnf", "apt", "installer")
| STATS first = MIN(@timestamp), writers = VALUES(process.name) BY host.name, file.path
```

## 6. Cloud and identity persistence

**KQL (Sentinel, Entra `AuditLogs`)**
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in~ ("Add service principal credentials", "Update application – Certificates and secrets management",
        "Set domain authentication", "Set federation settings on domain", "Consent to application",
        "Add delegated permission grant", "Add app role assignment to service principal", "Add owner to application",
        "Add owner to service principal", "Add member to role", "Update conditional access policy")
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         ActorIp = tostring(InitiatedBy.user.ipAddress), Target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, ActorIp, Target, Result, CorrelationId
```

**KQL (Sentinel, `AWSCloudTrail`)**
```kql
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where EventName in ("CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "UpdateAssumeRolePolicy",
        "CreateSAMLProvider", "CreateOpenIDConnectProvider", "CreateUser", "AttachUserPolicy", "PutUserPolicy", "AttachRolePolicy")
| extend TargetUser = tostring(parse_json(RequestParameters).userName)
| where EventName != "CreateAccessKey" or TargetUser != tostring(split(UserIdentityArn, "/")[-1])  // key for someone else
| project TimeGenerated, EventName, UserIdentityArn, SourceIpAddress, UserAgent, TargetUser, RequestParameters, ErrorCode
```

**SPL (CloudTrail)**
```spl
index=aws sourcetype=aws:cloudtrail earliest=-30d
  eventName IN (CreateAccessKey, CreateLoginProfile, UpdateLoginProfile, UpdateAssumeRolePolicy, CreateSAMLProvider,
                CreateOpenIDConnectProvider, CreateUser, AttachUserPolicy, PutUserPolicy)
| eval target_user=coalesce('requestParameters.userName', "-")
| table _time eventName userIdentity.arn sourceIPAddress userAgent target_user requestParameters.policyDocument errorCode
```

**ES|QL (Elastic, AWS/Azure integrations)**
```esql
FROM logs-aws.cloudtrail-*, logs-azure.auditlogs-*
| WHERE @timestamp > NOW() - 30 days
  AND event.action IN ("CreateAccessKey", "UpdateAssumeRolePolicy", "CreateLoginProfile", "CreateSAMLProvider",
                       "Add service principal credentials", "Set domain authentication", "Consent to application")
| KEEP @timestamp, event.action, user.name, source.ip, user_agent.original, cloud.account.id
```

**Sigma (cloud, detection candidate)**
```yaml
title: AWS Access Key Created For Another IAM User
status: experimental
logsource: {product: aws, service: cloudtrail}
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  condition: selection
falsepositives: [Self-service key rotation (filter where requestParameters.userName equals the caller), identity automation]
level: medium
tags: [attack.persistence, attack.t1098.001]
```
(Sigma cannot compare two fields natively; implement the "key created for a different user" filter in the target backend, as in the KQL above.)

**Follow-up for every cloud hit:** is the new credential used? Entra `AADServicePrincipalSignInLogs` by `AppId`;
AWS CloudTrail events with `userIdentity.accessKeyId == <new key id>`; GCP logs with the new SA key id.
