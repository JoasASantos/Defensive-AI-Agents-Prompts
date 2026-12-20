# File quarantine: prevalence and verification queries

> **Validate field names** against your schema before running; tables and fields vary by connector and
> parser version. Placeholders: `<SHA256>`, `<FILENAME>`, `<T0>` (quarantine/block time, UTC).

## 1. Prevalence: hosts, paths, signer, first/last seen (30 days)

**KQL (Defender XDR / Sentinel)**
```kql
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d) and SHA256 == "<SHA256>"
| summarize Hosts=dcount(DeviceId), HostList=make_set(DeviceName, 50), Paths=make_set(FolderPath, 20),
            FirstSeen=min(Timestamp), LastSeen=max(Timestamp)
| extend SHA256 = "<SHA256>"
| invoke FileProfile(SHA256)   // adds GlobalPrevalence, Signer, IsCertificateValid (Defender XDR advanced hunting)
```
(If `FileProfile` is not available, drop the last two lines.)

**SPL (CIM Endpoint / Sysmon)**
```spl
| tstats dc(Filesystem.dest) as hosts values(Filesystem.dest) as host_list values(Filesystem.file_path) as paths
  min(_time) as first max(_time) as last
  from datamodel=Endpoint.Filesystem where Filesystem.file_hash="*<SHA256>*" earliest=-30d
| append [| tstats dc(Processes.dest) as exec_hosts from datamodel=Endpoint.Processes
  where Processes.process_hash="*<SHA256>*" earliest=-30d]
```

**ES|QL (Elastic, ECS)**
```esql
FROM logs-endpoint.events.file-*, logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days
| WHERE file.hash.sha256 == "<SHA256>" OR process.hash.sha256 == "<SHA256>"
| STATS hosts = COUNT_DISTINCT(host.id), first = MIN(@timestamp), last = MAX(@timestamp),
        paths = VALUES(file.path), signer = VALUES(process.code_signature.subject_name)
```

## 2. Executions or writes after the block (verification, T0 → now)

**KQL**
```kql
union DeviceProcessEvents, DeviceFileEvents, DeviceEvents
| where Timestamp > datetime(<T0>) and SHA256 == "<SHA256>"
| project Timestamp, DeviceName, ActionType, FolderPath, InitiatingProcessFileName
```
Expected: only `AntivirusDetection`, `*Blocked*` or quarantine actions.

**SPL**
```spl
index=edr ("<SHA256>") earliest="<T0>"
| stats count by host, action, signature, file_path
```

**ES|QL**
```esql
FROM logs-endpoint.*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE file.hash.sha256 == "<SHA256>" OR process.hash.sha256 == "<SHA256>"
| STATS events = COUNT(*) BY host.name, event.action, event.outcome
```

## 3. Allowlist conflict check
Search the EDR allowlists/exclusions (Defender "Allow" indicators, Elastic trusted applications/event filters,
Falcon IOC `allow`, S1 exclusions, app-control allow rules) for the hash, file name and path before blocking.
Any match = conflict → stop.
