# Host isolation: pre-state and verification queries

> **Validate field names** against your schema before running: table and field names differ by tenant,
> connector and parser version. Replace `<HOST>`, `<HOST_IP>`, `<T0>` (isolation time, UTC) and `<T0_PLUS_15M>` placeholders (SPL time modifiers accept epoch or `%m/%d/%Y:%H:%M:%S`).
> Expected result after isolation: zero rows except EDR cloud, DHCP/DNS (if the product allows them) and
> approved exceptions.

## 1. Outbound connections from the host (pre-state: last 15 min before T0; verification: 15 min after T0)

**KQL (Microsoft Defender XDR / Sentinel)**
```kql
DeviceNetworkEvents
| where DeviceName =~ "<HOST>"
| where Timestamp between (datetime(<T0>) .. 15m)
| where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
| where RemoteIPType == "Public" or RemoteIPType == "Private"
| summarize Connections=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp) by RemoteIP, RemotePort, InitiatingProcessFileName
| order by Connections desc
```

**SPL (Splunk, CIM Network_Traffic)**
```spl
| tstats count min(_time) as first max(_time) as last
  from datamodel=Network_Traffic where All_Traffic.src="<HOST_IP>" earliest="<T0>" latest="<T0_PLUS_15M>"
  by All_Traffic.dest, All_Traffic.dest_port, All_Traffic.action
| rename All_Traffic.* as *
| sort - count
```

**ES|QL (Elastic, ECS)**
```esql
FROM logs-*
| WHERE @timestamp >= TO_DATETIME("<T0>") AND @timestamp <= TO_DATETIME("<T0>") + 15 minutes
| WHERE host.name == "<HOST>" OR source.ip == "<HOST_IP>"
| WHERE event.category == "network"
| STATS connections = COUNT(*), last = MAX(@timestamp) BY destination.ip, destination.port, process.name, event.outcome
| SORT connections DESC
```
(If date arithmetic is not supported in your version, write the absolute end time.)

## 2. Containment state changes (audit trail of the action itself)

**KQL**
```kql
DeviceEvents
| where DeviceName =~ "<HOST>" and Timestamp > ago(1d)
| where ActionType has_any ("Isolat", "Contain")
| project Timestamp, ActionType, AdditionalFields
```
Also: Defender `MachineActions` API (`type=Isolate`, `status`).

**SPL**
```spl
index=edr (host="<HOST>" OR dest="<HOST>") ("contain*" OR "isolat*" OR "network disconnect*") earliest=-24h
| table _time, sourcetype, action, status, user, comment
```

**ES|QL**
```esql
FROM .logs-endpoint.actions-*, logs-endpoint.action.responses-*
| WHERE @timestamp > NOW() - 24 hours
| WHERE EndpointActions.data.command IN ("isolate", "unisolate")
| KEEP @timestamp, agent.id, EndpointActions.data.command, EndpointActions.data.comment, error.message
```

## 3. Post-release check (re-detection in the first hour)
Run the alert search for the host for `T_release .. +1h` in your SIEM; any new high/critical alert reopens the
isolation decision.
