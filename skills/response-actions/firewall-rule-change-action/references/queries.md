# Firewall rule change: impact preview and verification queries

> **Validate field names** against your schema before running: firewall parsers differ by vendor and
> connector (CommonSecurityLog CEF, Splunk CIM Network_Traffic, Elastic integrations for PAN-OS/FortiGate).
> Replace `<OBJECT_IP>`, `<OBJECT_FQDN>`, `<T0>` (change time UTC), `<RULE_NAME>`.

## 1. Impact preview: who talks to the object (last 7 days)

**KQL (Sentinel, CommonSecurityLog)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationIP == "<OBJECT_IP>" or SourceIP == "<OBJECT_IP>" or RequestURL has "<OBJECT_FQDN>"
| summarize Sessions=count(), Bytes=sum(SentBytes + ReceivedBytes), LastSeen=max(TimeGenerated)
  by SourceIP, DestinationIP, DestinationPort, ApplicationProtocol, DeviceAction
| order by Sessions desc
```

**SPL (CIM Network_Traffic)**
```spl
| tstats count sum(All_Traffic.bytes) as bytes max(_time) as last from datamodel=Network_Traffic
  where (All_Traffic.dest="<OBJECT_IP>" OR All_Traffic.src="<OBJECT_IP>") earliest=-7d
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.app All_Traffic.action
| rename All_Traffic.* as * | sort - count
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
| WHERE destination.ip == "<OBJECT_IP>" OR source.ip == "<OBJECT_IP>" OR destination.domain == "<OBJECT_FQDN>"
| STATS sessions = COUNT(*), bytes = SUM(network.bytes), last = MAX(@timestamp)
  BY source.ip, destination.ip, destination.port, network.application, event.action
| SORT sessions DESC
```

## 2. Verification after T0: denies present, no allows

**KQL**
```kql
CommonSecurityLog
| where TimeGenerated > datetime(<T0>)
| where DestinationIP == "<OBJECT_IP>" or SourceIP == "<OBJECT_IP>"
| summarize Sessions=count() by DeviceAction, DeviceName, Activity
```

**SPL**
```spl
| tstats count from datamodel=Network_Traffic
  where (All_Traffic.dest="<OBJECT_IP>" OR All_Traffic.src="<OBJECT_IP>") earliest="<T0>"
  by All_Traffic.action All_Traffic.dvc All_Traffic.rule
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE destination.ip == "<OBJECT_IP>" OR source.ip == "<OBJECT_IP>"
| STATS sessions = COUNT(*) BY event.action, observer.name, rule.name
```
Pass: only deny/drop/block actions after T0 on every enforcement point; any `allow` row identifies the
bypass path (other device, IPv6, VPN). Note: with session-end logging, long-lived sessions opened before T0
may log as allowed after T0; check session start time, and clear sessions for the object if the platform
does not (e.g., clear session by destination).

## 3. Collateral check: top denied sources for the new rule
```kql
CommonSecurityLog
| where TimeGenerated > datetime(<T0>) and DeviceCustomString1 == "<RULE_NAME>"   // rule-name field varies by vendor
| summarize Denies=count() by SourceIP | top 20 by Denies
```
```spl
index=firewall rule="<RULE_NAME>" earliest="<T0>" | stats count by src | sort - count | head 20
```
```esql
FROM logs-* | WHERE @timestamp > TO_DATETIME("<T0>") AND rule.name == "<RULE_NAME>"
| STATS denies = COUNT(*) BY source.ip | SORT denies DESC | LIMIT 20
```
Any business source in this list that was not in the impact preview → notify owner, consider rollback.
