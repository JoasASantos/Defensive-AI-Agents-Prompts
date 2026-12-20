# Quick internal checks for briefs and flash alerts

Use these to turn "relevant in theory" into "confirmed / not present". Table and field names are
**examples** (Microsoft Sentinel / Defender XDR, Splunk CIM, Elastic ECS). **Validate every field name and
index against your local schema before running.** Replace `<…>`.

## 1. Do we run the product? (software inventory)

**KQL (Defender Vulnerability Management)**
```kql
DeviceTvmSoftwareInventory
| where SoftwareVendor has "<vendor>" and SoftwareName has "<product>"
| summarize hosts = dcount(DeviceId), versions = make_set(SoftwareVersion, 50) by SoftwareVendor, SoftwareName
```

**SPL (Splunk, inventory or vuln scanner index)**
```spl
index=<vuln_or_inventory_index> (vendor="*<vendor>*" OR product="*<product>*") earliest=-7d
| stats dc(dest) AS hosts values(version) AS versions BY vendor product
```

**ES|QL (Elastic, osquery/agent package data)**
```esql
FROM logs-osquery_manager.result-*
| WHERE @timestamp > NOW() - 7 days AND package.name LIKE "*<product>*"
| STATS hosts = COUNT_DISTINCT(host.name), versions = VALUES(package.version) BY package.name
```

## 2. Were reported indicators seen here? (last 30 days)

**KQL**
```kql
let iocs = dynamic(["<ip1>", "<domain1>"]);
union isfuzzy=true
  (DeviceNetworkEvents | where Timestamp > ago(30d) | where RemoteIP in (iocs) or RemoteUrl has_any (iocs) | project Timestamp, DeviceName, v = coalesce(RemoteUrl, RemoteIP)),
  (DnsEvents | where TimeGenerated > ago(30d) | where Name in~ (iocs) | project Timestamp = TimeGenerated, DeviceName = Computer, v = Name)
| summarize hits = count(), hosts = dcount(DeviceName), first = min(Timestamp), last = max(Timestamp) by v
```

**SPL**
```spl
| tstats summariesonly=t count dc(All_Traffic.src) AS hosts min(_time) AS first max(_time) AS last
  FROM datamodel=Network_Traffic WHERE earliest=-30d (All_Traffic.dest IN ("<ip1>","<ip2>")) BY All_Traffic.dest
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
  AND (destination.ip IN ("<ip1>", "<ip2>") OR dns.question.name IN ("<domain1>"))
| STATS hits = COUNT(*), hosts = COUNT_DISTINCT(host.name), first = MIN(@timestamp), last = MAX(@timestamp)
  BY destination.ip, dns.question.name
```

Indicator sightings found here are **internal evidence**: route them to `alert-triage` or
`hypothesis-hunt` instead of only reporting them in the brief.
