# Pre-planning query pack: telemetry availability

Before planning a procedure, confirm the data source it needs is actually collected from the candidate test
hosts. Table and field names are **examples** (Defender XDR / Sentinel, Splunk CIM, Elastic ECS).
**Validate field names and indexes against your local schema before running.**

## 1. Event types received per host, last 7 days

**KQL (Defender XDR)**
```kql
union withsource=Table DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceLogonEvents, DeviceImageLoadEvents
| where Timestamp > ago(7d) and DeviceName in~ (<"host1","host2">)
| summarize events=count(), last_seen=max(Timestamp) by DeviceName, Table
```

**SPL (Splunk)**
```spl
| tstats count max(_time) AS last_seen WHERE index=* host IN (<host1>,<host2>) earliest=-7d BY host, sourcetype
| convert ctime(last_seen)
```

**ES|QL (Elastic)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND host.name IN ("<host1>", "<host2>")
| STATS events = COUNT(*), last_seen = MAX(@timestamp) BY host.name, event.dataset
```

## 2. Data sources needed per tactic (check before planning)
| Phase | Minimum data sources |
|---|---|
| Execution / persistence | Process creation with command line; registry; scheduled task / service events; script block logging |
| Credential access | Process access (handle to lsass); DC security events 4768/4769/4662; IdP sign-ins |
| Discovery / lateral movement | Process creation; logon events (4624 type 3/10); SMB/RDP/WinRM network flows |
| Collection / exfil | File events; proxy/SWG logs; DNS; cloud storage data-plane logs; DLP |
| Impact | File modification rates; VSS / backup service events; cloud delete APIs |

## 3. Rules mapped to the actor's techniques
**KQL (Sentinel, rules exported to a watchlist or table `<RuleInventory>`)**
```kql
<RuleInventory> | mv-expand Technique = Techniques | where Technique in (<"T1059.001","T1003.001">) | summarize rules=make_set(DisplayName), enabled=countif(Enabled) by tostring(Technique)
```
**SPL**
```spl
| rest /servicesNS/-/-/saved/searches | search action.correlationsearch.enabled=1 | rex field=action.correlationsearch.annotations "(?<technique>T\d{4}(\.\d{3})?)" max_match=20 | mvexpand technique | stats values(title) AS rules BY technique
```
**ES|QL**: rules are not stored as queryable logs by default; export via the Detection Engine API and count by `threat.technique.id`.
