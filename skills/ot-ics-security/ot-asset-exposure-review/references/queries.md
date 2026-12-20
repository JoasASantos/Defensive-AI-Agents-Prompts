# OT exposure review query pack

Queries run on existing logs only (no traffic is sent to OT). Table and field names are **examples**
(Sentinel, Splunk CIM, Elastic ECS). **Validate every field name and index against your local schema before
running.** Replace subnet placeholders: `10.50.0.0/16` = OT (Levels 0–3), `10.49.0.0/24` = DMZ.

## 1. Cross-level flows without a documented conduit (30 d)
Export the result and match each `src_zone → dst_zone:port` to the conduit list.

**KQL**
```kql
let ot = dynamic(["10.50.0.0/16"]); let dmz = dynamic(["10.49.0.0/24"]);
CommonSecurityLog
| where TimeGenerated > ago(30d) and DeviceAction in~ ("allow","accept","permit")
| extend src_zone = case(ipv4_is_in_any_range(SourceIP, ot), "OT", ipv4_is_in_any_range(SourceIP, dmz), "DMZ", "IT_or_ext"),
         dst_zone = case(ipv4_is_in_any_range(DestinationIP, ot), "OT", ipv4_is_in_any_range(DestinationIP, dmz), "DMZ", "IT_or_ext")
| where src_zone != dst_zone
| summarize sessions=count(), first=min(TimeGenerated), last=max(TimeGenerated) by src_zone, dst_zone, SourceIP, DestinationIP, DestinationPort
| order by src_zone, dst_zone, sessions desc
```

**SPL**
```spl
| tstats count AS sessions from datamodel=Network_Traffic where All_Traffic.action=allowed earliest=-30d
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| rename All_Traffic.* AS *
| eval src_zone=case(cidrmatch("10.50.0.0/16",src),"OT",cidrmatch("10.49.0.0/24",src),"DMZ",true(),"IT_or_ext"),
       dst_zone=case(cidrmatch("10.50.0.0/16",dest),"OT",cidrmatch("10.49.0.0/24",dest),"DMZ",true(),"IT_or_ext")
| where src_zone!=dst_zone | sort src_zone dst_zone - sessions
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND event.outcome == "success"
| EVAL src_zone = CASE(CIDR_MATCH(source.ip, "10.50.0.0/16"), "OT", CIDR_MATCH(source.ip, "10.49.0.0/24"), "DMZ", "IT_or_ext"),
       dst_zone = CASE(CIDR_MATCH(destination.ip, "10.50.0.0/16"), "OT", CIDR_MATCH(destination.ip, "10.49.0.0/24"), "DMZ", "IT_or_ext")
| WHERE src_zone != dst_zone
| STATS sessions = COUNT(*) BY src_zone, dst_zone, source.ip, destination.ip, destination.port
| SORT sessions DESC
```

## 2. OT hosts talking to the internet or resolving external names (30 d)

**KQL**
```kql
let ot = dynamic(["10.50.0.0/16"]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where ipv4_is_in_any_range(SourceIP, ot) and not(ipv4_is_private(DestinationIP))
| summarize sessions=count(), ports=make_set(DestinationPort, 20) by SourceIP, DestinationIP, DeviceAction
```

**SPL**
```spl
| tstats count from datamodel=Network_Traffic where earliest=-30d by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.action
| rename All_Traffic.* AS *
| where cidrmatch("10.50.0.0/16",src) AND NOT (cidrmatch("10.0.0.0/8",dest) OR cidrmatch("172.16.0.0/12",dest) OR cidrmatch("192.168.0.0/16",dest))
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND CIDR_MATCH(source.ip, "10.50.0.0/16")
| WHERE NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS sessions = COUNT(*) BY source.ip, destination.ip, destination.port, event.action
```

## 3. Remote access usage: accounts, MFA, vendors, last use (90 d)

**KQL**
```kql
SigninLogs
| where TimeGenerated > ago(90d)
| where AppDisplayName has_any ("<ot remote access app>", "<vpn app>")
| summarize last=max(TimeGenerated), sessions=count(), countries=make_set(Location, 10),
            mfa=countif(AuthenticationRequirement == "multiFactorAuthentication") by UserPrincipalName
| extend mfa_ratio = round(todouble(mfa)/sessions, 2)
```

**SPL**
```spl
index=remote_access earliest=-90d app IN ("<ot gateway>","<vpn>")
| stats max(_time) AS last count AS sessions dc(src_ip) AS ips values(mfa) AS mfa BY user
| eval last=strftime(last,"%Y-%m-%dT%H:%M:%SZ")
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days AND event.dataset LIKE "*vpn*"
| STATS last = MAX(@timestamp), sessions = COUNT(*), ips = COUNT_DISTINCT(source.ip) BY user.name
```

## 4. Unused conduit rules (no hits in 90 d)
Requires rule-ID fields in firewall logs.
```spl
| tstats count from datamodel=Network_Traffic where earliest=-90d by All_Traffic.rule
| rename All_Traffic.rule AS rule
| append [| inputlookup ot_fw_rules.csv | eval count=0]
| stats sum(count) AS hits BY rule | where hits=0
```
KQL/ES|QL: aggregate by the rule-name field (`DeviceCustomString1`/`rule.name` depending on vendor) and
left-anti join with the exported rulebase.

## 5. Unsanctioned remote tools on OT Windows hosts (EDR software inventory)
**KQL**
```kql
DeviceProcessEvents
| where Timestamp > ago(30d) and DeviceName in~ (<ot host list>)
| where ProcessVersionInfoFileDescription has_any ("remote", "support", "desktop", "VNC")
| summarize hosts=dcount(DeviceName), last=max(Timestamp) by FileName, ProcessVersionInfoCompanyName
```
Review the list with the plant; approved tools stay, others are findings.
