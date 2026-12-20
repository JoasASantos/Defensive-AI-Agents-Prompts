# Process kill: identity, respawn and prevalence queries

> **Validate field names** against your schema before running; tables and fields vary by connector and
> parser version. Placeholders: `<HOST>`, `<PID>`, `<SHA256>`, `<IMAGE_NAME>`, `<T0>` (kill time, UTC).

## 1. Identity match (confirm the instance before the kill)

**KQL (Defender XDR / Sentinel)**
```kql
DeviceProcessEvents
| where DeviceName =~ "<HOST>" and ProcessId == <PID> and Timestamp > ago(7d)
| project Timestamp, ProcessId, ProcessCreationTime, FileName, FolderPath, SHA256, AccountName,
          ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessId
| order by Timestamp desc
```
More than one row with different `ProcessCreationTime` = PID reuse; use the one matching the evidence.

**SPL (Sysmon EventCode 1 / CIM Endpoint.Processes)**
```spl
| tstats latest(_time) as last values(Processes.process) as cmd values(Processes.process_hash) as hash
  from datamodel=Endpoint.Processes where Processes.dest="<HOST>" Processes.process_id=<PID>
  by Processes.process_name, Processes.process_path, Processes.parent_process_name, Processes.user
```

**ES|QL (Elastic Defend, ECS)**
```esql
FROM logs-endpoint.events.process-*
| WHERE host.name == "<HOST>" AND process.pid == <PID> AND event.type == "start"
| KEEP @timestamp, process.entity_id, process.executable, process.hash.sha256, process.command_line, user.name, process.parent.name
| SORT @timestamp DESC
```

## 2. Respawn check (30 min after T0)

**KQL**
```kql
DeviceProcessEvents
| where DeviceName =~ "<HOST>" and Timestamp between (datetime(<T0>) .. 30m)
| where SHA256 == "<SHA256>" or FileName =~ "<IMAGE_NAME>"
| project Timestamp, ProcessId, FolderPath, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
```
The initiating process of a respawn (`svchost.exe -k netsvcs -p -s Schedule`, `services.exe`, `systemd`,
`cron`, `launchd`) names the persistence mechanism.

**SPL**
```spl
index=* (sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventCode=1) host="<HOST>"
  (Hashes="*SHA256=<SHA256>*" OR Image="*\\<IMAGE_NAME>") earliest="<T0>" latest="<T0_PLUS_30M>"
| table _time, ProcessId, Image, CommandLine, ParentImage, ParentCommandLine
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE host.name == "<HOST>" AND @timestamp >= TO_DATETIME("<T0>") AND @timestamp <= TO_DATETIME("<T0>") + 30 minutes
| WHERE process.hash.sha256 == "<SHA256>" OR process.name == "<IMAGE_NAME>"
| KEEP @timestamp, process.pid, process.executable, process.parent.executable, process.parent.command_line
```

## 3. Fleet prevalence of the image (guard)

**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d) and SHA256 == "<SHA256>"
| summarize Hosts=dcount(DeviceId), FirstSeen=min(Timestamp), Signer=any(InitiatingProcessSignatureStatus)
```
**SPL**
```spl
| tstats dc(Processes.dest) as hosts min(_time) as first from datamodel=Endpoint.Processes
  where Processes.process_hash="*<SHA256>*" earliest=-30d
```
**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND process.hash.sha256 == "<SHA256>"
| STATS hosts = COUNT_DISTINCT(host.id), first = MIN(@timestamp)
```
