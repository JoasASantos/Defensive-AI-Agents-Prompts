# Firewall rule audit query pack

Same logic in several dialects. Table and field names are **examples** from common default schemas
(Microsoft Sentinel `CommonSecurityLog`/`AzureNetworkAnalytics_CL`/`AWSVPCFlow`, Splunk CIM `Network_Traffic`,
Elastic ECS `logs-*`). **Validate every field name, index and rule-name field against your local schema
before running.** Many firewalls only log the rule name if session logging is enabled on that rule: rules
with `log=none` are invisible here (that is finding FW-11). Default window: 90 days.

Placeholders: `<rule>`, `<device>`, `<dst_ip>`, `<internal_cidrs>`.

## Q1. Hit count and last hit per rule from logs (unused rules, FW-09)

**KQL (Sentinel, CEF/Syslog firewalls)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(90d)
| where DeviceName =~ "<device>" or isempty("<device>")
| extend Rule = coalesce(DeviceCustomString1, Activity)   // PAN: DeviceCustomString1 = rule; FortiGate: check DeviceCustomNumber/AdditionalExtensions policyid
| summarize hits = count(), last_hit = max(TimeGenerated), first_hit = min(TimeGenerated),
            distinct_src = dcount(SourceIP), distinct_dst = dcount(DestinationIP) by DeviceName, Rule
| order by hits asc
```
Join with the exported rule list (upload as a watchlist `fw_rules` with column `Rule`) to find rules with **no** log entries:
```kql
_GetWatchlist('fw_rules')
| project Rule = tostring(Rule)
| join kind=leftanti (CommonSecurityLog | where TimeGenerated > ago(90d)
    | extend Rule = coalesce(DeviceCustomString1, Activity) | distinct Rule) on Rule
```

**SPL (CIM Network_Traffic)**
```spl
| tstats summariesonly=t count AS hits max(_time) AS last_hit dc(All_Traffic.src) AS distinct_src
    dc(All_Traffic.dest) AS distinct_dst FROM datamodel=Network_Traffic
    WHERE earliest=-90d All_Traffic.dvc="<device>" BY All_Traffic.rule
| rename All_Traffic.rule AS rule
| append [| inputlookup fw_rules.csv | eval hits=0 | fields rule hits]
| stats sum(hits) AS hits max(last_hit) AS last_hit max(distinct_src) AS distinct_src BY rule
| where hits=0 OR last_hit < relative_time(now(), "-90d")
| convert ctime(last_hit)
```

**ES|QL (Elastic, ECS)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days AND event.category == "network" AND observer.name == "<device>"
| STATS hits = COUNT(*), last_hit = MAX(@timestamp), distinct_src = COUNT_DISTINCT(source.ip),
        distinct_dst = COUNT_DISTINCT(destination.ip) BY rule.name
| SORT hits ASC
```
(Compare the `rule.name` list with the exported rule list offline to find rules with zero log entries.)

## Q2. Observed traffic through a broad rule ("tighten to observed", FW-01/03/04)

**KQL**
```kql
CommonSecurityLog
| where TimeGenerated > ago(90d) and DeviceName =~ "<device>"
| where coalesce(DeviceCustomString1, Activity) == "<rule>"
| summarize sessions = count(), bytes = sum(SentBytes + ReceivedBytes), last_seen = max(TimeGenerated)
    by SourceIP, DestinationIP, Protocol, DestinationPort
| order by sessions desc
```

**SPL**
```spl
| tstats summariesonly=t count AS sessions sum(All_Traffic.bytes) AS bytes max(_time) AS last_seen
    FROM datamodel=Network_Traffic WHERE earliest=-90d All_Traffic.rule="<rule>"
    BY All_Traffic.src All_Traffic.dest All_Traffic.transport All_Traffic.dest_port
| sort - sessions
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days AND rule.name == "<rule>"
| STATS sessions = COUNT(*), bytes = SUM(network.bytes), last_seen = MAX(@timestamp)
    BY source.ip, destination.ip, network.transport, destination.port
| SORT sessions DESC
| LIMIT 500
```
Summarize result as CIDR aggregates (e.g. /24 for clients) and a port list; that is the proposed replacement rule.

## Q3. Internet → risky service, allowed sessions (FW-02/FW-15 validation and compromise check)

Risky ports: `3389,445,139,135,5985,5986,23,22,5900,1433,3306,5432,1521,27017,6379,9200,2375,6443,10250,623,161,389,636,88`.

**KQL (Sentinel)**
```kql
let risky = dynamic([3389,445,139,135,5985,5986,23,22,5900,1433,3306,5432,1521,27017,6379,9200,2375,6443,10250,623,161,389,636,88]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationPort in (risky)
| where not(ipv4_is_private(SourceIP)) and ipv4_is_private(DestinationIP)
| where DeviceAction in~ ("allow", "accept", "permit", "allowed", "pass")
| summarize sessions = count(), distinct_src = dcount(SourceIP), first = min(TimeGenerated), last = max(TimeGenerated),
            rules = make_set(coalesce(DeviceCustomString1, Activity), 10)
    by DestinationIP, DestinationPort
| order by distinct_src desc
```
Cloud flow logs (AWS VPC Flow Logs in Sentinel):
```kql
AWSVPCFlow
| where TimeGenerated > ago(30d) and Action == "ACCEPT" and FlowDirection == "ingress"
| where DstPort in (3389,445,22,1433,3306,5432,6379,9200,27017,2375,6443)
| where not(ipv4_is_private(SrcAddr))
| summarize sessions = count(), distinct_src = dcount(SrcAddr) by DstAddr, DstPort, InterfaceId
```

**SPL**
```spl
| tstats summariesonly=t count AS sessions dc(All_Traffic.src) AS distinct_src min(_time) AS first max(_time) AS last
    values(All_Traffic.rule) AS rules FROM datamodel=Network_Traffic
    WHERE earliest=-30d All_Traffic.action=allowed
      All_Traffic.dest_port IN (3389,445,139,135,5985,5986,23,22,5900,1433,3306,5432,1521,27017,6379,9200,2375,6443,10250,623,161,389,636,88)
    BY All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| where NOT (cidrmatch("10.0.0.0/8", 'All_Traffic.src') OR cidrmatch("172.16.0.0/12", 'All_Traffic.src') OR cidrmatch("192.168.0.0/16", 'All_Traffic.src'))
| stats sum(sessions) AS sessions dc(All_Traffic.src) AS distinct_src min(first) AS first max(last) AS last values(rules) AS rules
    BY All_Traffic.dest All_Traffic.dest_port
| sort - distinct_src
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND event.category == "network"
  AND (event.outcome == "success" OR event.action IN ("allow", "accept", "allowed"))
| WHERE destination.port IN (3389,445,139,135,5985,5986,23,22,5900,1433,3306,5432,1521,27017,6379,9200,2375,6443,10250,623,161,389,636,88)
  AND NOT CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
| STATS sessions = COUNT(*), distinct_src = COUNT_DISTINCT(source.ip), first = MIN(@timestamp), last = MAX(@timestamp)
    BY destination.ip, destination.port
| SORT distinct_src DESC
```
(Normalize `event.action`/`event.outcome` values for your integration; they differ per firewall module.)

**Follow-up if sessions exist:** successful authentications on the destination from those external sources
(Windows 4624 LogonType 10 for RDP, LogonType 3 for SMB; Linux `sshd` "Accepted"). Any hit → escalate.

## Q4. Rule changes outside change management (FW escalation criterion)

**KQL (Azure: NSG and Azure Firewall policy changes)**
```kql
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue has_any ("MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE",
                                    "MICROSOFT.NETWORK/FIREWALLPOLICIES/RULECOLLECTIONGROUPS/WRITE")
| where ActivityStatusValue =~ "Success"
| project TimeGenerated, Caller, CallerIpAddress, ResourceGroup, _ResourceId, Properties
```

**SPL (AWS CloudTrail)**
```spl
index=aws sourcetype=aws:cloudtrail earliest=-7d
  eventName IN (AuthorizeSecurityGroupIngress, AuthorizeSecurityGroupEgress, ModifySecurityGroupRules,
                CreateNetworkAclEntry, ReplaceNetworkAclEntry, RevokeSecurityGroupIngress)
| spath path=requestParameters output=req
| search req="*0.0.0.0/0*" OR req="*::/0*"
| table _time userIdentity.arn sourceIPAddress eventName requestParameters.groupId req
```

**ES|QL (GCP audit / on-prem config change syslog)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
  AND event.action IN ("v1.compute.firewalls.insert", "v1.compute.firewalls.patch", "v1.compute.firewalls.update")
| KEEP @timestamp, user.email, source.ip, event.action, gcp.audit.resource_name
```
On-prem appliances: search the management audit log (PAN-OS config log, FortiGate event log `logdesc="Object attribute configured"`,
Check Point audit log) for policy commits and match committing user + time to approved change tickets.

## Q5. Egress from server zones to the internet on any port (FW-05 evidence)

**KQL**
```kql
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where ipv4_is_in_any_range(SourceIP, dynamic(["<server_cidr_1>", "<server_cidr_2>"])) and not(ipv4_is_private(DestinationIP))
| summarize sessions = count(), bytes_out = sum(SentBytes), dsts = dcount(DestinationIP) by SourceIP, DestinationPort
| order by bytes_out desc
```

**SPL**
```spl
| tstats summariesonly=t count AS sessions sum(All_Traffic.bytes_out) AS bytes_out dc(All_Traffic.dest) AS dsts
    FROM datamodel=Network_Traffic WHERE earliest=-30d All_Traffic.action=allowed
    (All_Traffic.src="<server_cidr_1>" OR All_Traffic.src="<server_cidr_2>")
    BY All_Traffic.src All_Traffic.dest_port
| sort - bytes_out
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND CIDR_MATCH(source.ip, "<server_cidr_1>", "<server_cidr_2>")
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS sessions = COUNT(*), bytes_out = SUM(source.bytes), dsts = COUNT_DISTINCT(destination.ip) BY source.ip, destination.port
| SORT bytes_out DESC
```
The observed port/destination list is the basis for an egress allowlist (proxy, update servers, NTP, SaaS APIs).
