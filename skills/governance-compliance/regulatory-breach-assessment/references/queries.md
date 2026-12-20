# Data-scope and exfiltration-bounding queries

Purpose: bound *what data* and *how much* left or was read, to support the facts sheet. Table and field
names are examples from common schemas (Microsoft Sentinel/Defender, Splunk CIM, Elastic ECS, AWS CloudTrail).
**Validate field names, indexes and tables against your local schema before running.** Time window =
earliest attacker activity − 24 h to containment + 24 h.

## 1. Bulk object reads from a cloud data store (S3 example)

**KQL (Sentinel, AWSCloudTrail)**
```kql
AWSCloudTrail
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where EventName == "GetObject" and tostring(parse_json(RequestParameters).bucketName) == "<bucket>"
| summarize objects=count(), first=min(TimeGenerated), last=max(TimeGenerated) by UserIdentityArn, SourceIpAddress
| order by objects desc
```
(Requires S3 data events to be enabled; if absent, record a log gap.)

**SPL**
```spl
index=<aws> sourcetype=aws:cloudtrail eventName=GetObject requestParameters.bucketName="<bucket>" earliest=<start> latest=<end>
| stats count AS objects min(_time) AS first max(_time) AS last BY userIdentity.arn sourceIPAddress
| sort - objects
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND event.action == "GetObject"
  AND aws.cloudtrail.request_parameters LIKE "*<bucket>*"
| STATS objects = COUNT(*) BY user.id, source.ip
| SORT objects DESC
```

## 2. Egress volume from affected hosts to external destinations

**KQL (Defender XDR / firewall via CommonSecurityLog)**
```kql
CommonSecurityLog
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where SourceIP in (<affected host IPs>) and not(ipv4_is_private(DestinationIP))
| summarize bytes_out=sum(SentBytes), sessions=count() by DestinationIP, DestinationHostName
| order by bytes_out desc
```

**SPL (CIM Network_Traffic)**
```spl
| tstats sum(All_Traffic.bytes_out) AS bytes_out count FROM datamodel=Network_Traffic
    WHERE All_Traffic.src IN (<affected IPs>) earliest=<start> latest=<end>
    BY All_Traffic.dest All_Traffic.dest_port
| where NOT cidrmatch("10.0.0.0/8",'All_Traffic.dest') AND NOT cidrmatch("172.16.0.0/12",'All_Traffic.dest') AND NOT cidrmatch("192.168.0.0/16",'All_Traffic.dest')
| sort - bytes_out
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND source.ip IN (<affected IPs>)
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS bytes_out = SUM(source.bytes) BY destination.ip, destination.domain
| SORT bytes_out DESC
```

## 3. Database / file share access by the attacker identity
Sources: DB audit logs (e.g. SQL Server audit, PostgreSQL pgaudit, cloud DB audit), Windows 5145 file share
access. Count distinct tables/files and rows/bytes read by the compromised identity in the window.

**KQL (Windows file share access)**
```kql
SecurityEvent
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where EventID == 5145 and SubjectUserName =~ "<compromised account>"
| summarize files=dcount(RelativeTargetName) by ShareName, Computer
```
**SPL**
```spl
index=wineventlog EventCode=5145 Account_Name="<compromised account>" earliest=<start> latest=<end>
| stats dc(Relative_Target_Name) AS files BY Share_Name host
```
**ES|QL**
```esql
FROM logs-system.security*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>" AND event.code == "5145" AND user.name == "<compromised account>"
| STATS files = COUNT_DISTINCT(file.path) BY winlog.event_data.ShareName, host.name
```

## 4. Misdirected or exposed email
Use `email.search` by sender/recipient/time; count external recipients and attachments; get attachment
classification labels from DLP (`dlp.incidents`). Never paste message bodies into the facts sheet.

## 5. Turning results into counts
- Map objects/tables/files to data categories with the data owner.
- Deduplicate individuals across systems (same person in CRM and billing) before giving a count.
- Give ranges with the basis ("min = rows read in logged period; max = full table size").
