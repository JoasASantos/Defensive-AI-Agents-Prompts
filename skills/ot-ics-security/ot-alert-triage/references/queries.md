# OT alert triage query pack

These queries run on data **already collected** (SIEM, firewall, EDR on IT-like OT hosts). They never touch
OT devices. Table and field names are **examples** (Sentinel, Splunk CIM, Elastic ECS; OT monitor fields vary
by product). **Validate every field name and index against your local schema before running.**
Replace `<ot_subnets>` and `<dmz_subnets>`.

## 1. Flows from enterprise (Level 4/5) directly into OT subnets, skipping the DMZ (7 d)

**KQL (Sentinel `CommonSecurityLog`)**
```kql
let ot = dynamic(["10.50.0.0/16"]); let dmz = dynamic(["10.49.0.0/24"]);
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where ipv4_is_in_any_range(DestinationIP, ot) and not(ipv4_is_in_any_range(SourceIP, ot)) and not(ipv4_is_in_any_range(SourceIP, dmz))
| summarize sessions=count(), ports=make_set(DestinationPort), first=min(TimeGenerated), last=max(TimeGenerated)
    by SourceIP, DestinationIP, DeviceAction
| order by sessions desc
```

**SPL**
```spl
| tstats count AS sessions values(All_Traffic.dest_port) AS ports min(_time) AS first max(_time) AS last
  from datamodel=Network_Traffic where earliest=-7d by All_Traffic.src All_Traffic.dest All_Traffic.action
| rename All_Traffic.* AS *
| where cidrmatch("10.50.0.0/16", dest) AND NOT cidrmatch("10.50.0.0/16", src) AND NOT cidrmatch("10.49.0.0/24", src)
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
| WHERE CIDR_MATCH(destination.ip, "10.50.0.0/16") AND NOT CIDR_MATCH(source.ip, "10.50.0.0/16", "10.49.0.0/24")
| STATS sessions = COUNT(*) BY source.ip, destination.ip, destination.port, event.action
| SORT sessions DESC
```

## 2. Industrial protocol writes/changes from a given source (OT monitor events in SIEM, 24 h)

**KQL**
```kql
OTAlerts_CL   // or the OT monitor's table
| where TimeGenerated > ago(24h)
| where src_ip_s == "<src>" or dst_ip_s == "<plc>"
| project TimeGenerated, src_ip_s, dst_ip_s, protocol_s, function_s, operation_s, alert_type_s
| order by TimeGenerated asc
```

**SPL**
```spl
index=ot sourcetype=<ot_monitor> earliest=-24h (src_ip="<src>" OR dest_ip="<plc>")
| table _time src_ip dest_ip protocol function operation alert_type | sort _time
```

**ES|QL**
```esql
FROM logs-ot-*
| WHERE @timestamp > NOW() - 24 hours AND (source.ip == "<src>" OR destination.ip == "<plc>")
| KEEP @timestamp, source.ip, destination.ip, network.protocol, ot.function, ot.operation, rule.name
| SORT @timestamp ASC
```
(`ot.*` fields are illustrative; map to your OT monitor integration.)

## 3. Remote access sessions into OT around the alert (±2 h)

**KQL (IdP sign-ins to the OT remote access app)**
```kql
SigninLogs
| where TimeGenerated between (datetime(<t0>) - 2h .. datetime(<t0>) + 2h)
| where AppDisplayName has_any ("<ot remote access app>", "<jump host gateway>")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ConditionalAccessStatus, DeviceDetail
```

**SPL**
```spl
index=remote_access earliest=<t0-2h> latest=<t0+2h> (app="<ot gateway>")
| table _time user src_ip session_id target action duration
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= "<t0-2h>" AND @timestamp <= "<t0+2h>" AND event.dataset LIKE "*remote_access*"
| KEEP @timestamp, user.name, source.ip, destination.address, event.action
```

## 4. Engineering software and USB activity on EWS/HMI (EDR, ±2 h)

**KQL (Defender XDR)**
```kql
DeviceProcessEvents
| where Timestamp between (datetime(<t0>) - 2h .. datetime(<t0>) + 2h)
| where DeviceName in~ ("<ews1>","<hmi1>")
| where FileName in~ ("<vendor IDE executables>") or ProcessCommandLine has_any (".ap1", ".acd", ".s7p", ".zap")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
```
Project file extensions vary by vendor and version; confirm with the plant's engineering team.

**SPL**
```spl
| tstats count from datamodel=Endpoint.Processes where Processes.dest IN ("<ews1>","<hmi1>") earliest=<t0-2h> latest=<t0+2h>
  by _time Processes.dest Processes.user Processes.process_name Processes.process
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp >= "<t0-2h>" AND @timestamp <= "<t0+2h>" AND host.name IN ("<ews1>","<hmi1>")
| KEEP @timestamp, host.name, user.name, process.name, process.command_line, process.parent.name
```
