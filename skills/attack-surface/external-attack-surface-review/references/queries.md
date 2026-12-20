# External attack surface query pack

Table and field names are **examples** from common default schemas (Microsoft Sentinel/Defender, Splunk CIM,
Elastic ECS, cloud CLIs). **Validate every field name, index and table against your local schema before
running.** Replace `<…>` placeholders.

## 1. Public exposure from cloud inventory (manual-mode CLI)

```bash
# AWS: public IPs on ENIs (run per account/region or via an aggregator)
aws ec2 describe-network-interfaces --query "NetworkInterfaces[?Association.PublicIp].[NetworkInterfaceId,Association.PublicIp,Description,Groups[].GroupId]" --output table
# AWS: security groups open to the world
aws ec2 describe-security-groups --query "SecurityGroups[?IpPermissions[?IpRanges[?CidrIp=='0.0.0.0/0']]].[GroupId,GroupName]" --output table
# Azure Resource Graph
az graph query -q "Resources | where type =~ 'microsoft.network/publicipaddresses' | project name, resourceGroup, subscriptionId, ip=properties.ipAddress, attachedTo=properties.ipConfiguration.id"
# GCP
gcloud compute addresses list --filter="addressType=EXTERNAL" --format="table(name,address,status,users)"
gcloud compute firewall-rules list --filter="sourceRanges:0.0.0.0/0 AND direction=INGRESS" --format="table(name,network,allowed)"
```

## 2. Inbound rules allowing risky ports from anywhere

**KQL (Azure Resource Graph)**
```kql
Resources
| where type =~ "microsoft.network/networksecuritygroups"
| mv-expand rule = properties.securityRules
| where rule.properties.direction == "Inbound" and rule.properties.access == "Allow"
| where rule.properties.sourceAddressPrefix in ("*", "0.0.0.0/0", "Internet")
| extend port = tostring(rule.properties.destinationPortRange)
| where port in ("22","3389","445","5985","5986","1433","3306","5432","6379","9200","27017","2375","10250","*")
| project subscriptionId, resourceGroup, name, rule = rule.name, port
```

## 3. Is the exposed service being probed or attacked? (last 7 d)

**KQL (Sentinel, CommonSecurityLog / AzureDiagnostics)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationIP == "<public_ip>" and DestinationPort == <port>
| summarize sessions = count(), sources = dcount(SourceIP), allowed = countif(DeviceAction in~ ("allow","accept")),
            first = min(TimeGenerated), last = max(TimeGenerated) by DestinationIP, DestinationPort
```

**SPL (Splunk CIM Network_Traffic)**
```spl
| tstats count AS sessions dc(All_Traffic.src) AS sources
    values(All_Traffic.action) AS actions
    FROM datamodel=Network_Traffic
    WHERE All_Traffic.dest="<public_ip>" All_Traffic.dest_port=<port> earliest=-7d
    BY All_Traffic.dest All_Traffic.dest_port
```

**ES|QL (Elastic, ECS)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND destination.ip == "<public_ip>" AND destination.port == <port>
| STATS sessions = COUNT(*), sources = COUNT_DISTINCT(source.ip) BY destination.ip, destination.port, event.outcome
```

## 4. Authentication failures / exploit signatures against an exposed asset

**KQL (Defender XDR: RDP/SSH brute force on internet-facing device)**
```kql
DeviceLogonEvents
| where Timestamp > ago(7d)
| where DeviceName =~ "<host>" and RemoteIPType == "Public"
| summarize failures = countif(ActionType == "LogonFailed"), successes = countif(ActionType == "LogonSuccess"),
            sources = dcount(RemoteIP) by DeviceName, LogonType
```

**SPL (WAF / IDS signatures, CIM Intrusion_Detection)**
```spl
| tstats count values(IDS_Attacks.signature) AS signatures dc(IDS_Attacks.src) AS sources
    FROM datamodel=Intrusion_Detection
    WHERE IDS_Attacks.dest IN ("<public_ip>", "<hostname>") earliest=-7d
    BY IDS_Attacks.dest IDS_Attacks.severity
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND (destination.ip == "<public_ip>" OR url.domain == "<hostname>")
  AND event.category IN ("intrusion_detection", "authentication")
| STATS events = COUNT(*), sources = COUNT_DISTINCT(source.ip) BY event.category, event.outcome, rule.name
| SORT events DESC
```

## 5. Names your resolvers see under your domains but missing from the zone (shadow IT hint)

**KQL (Sentinel DNS events, ASIM)**
```kql
_Im_Dns(starttime = ago(30d))
| where DnsQuery endswith ".<example.com>"
| summarize queries = count(), first = min(TimeGenerated) by DnsQuery
| join kind=leftanti (externaldata(name:string)[@"<zone_export_url_or_watchlist>"]) on $left.DnsQuery == $right.name
```

**SPL**
```spl
| tstats count FROM datamodel=Network_Resolution WHERE DNS.query="*.<example.com>" earliest=-30d BY DNS.query
| lookup zone_export name AS DNS.query OUTPUT name AS in_zone | where isnull(in_zone)
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND dns.question.name LIKE "*.<example.com>"
| STATS queries = COUNT(*) BY dns.question.name
| SORT queries DESC
```
(Compare the result with the zone export outside the query engine if no lookup/enrich policy exists.)
