# Certificate and domain hygiene query pack

Table and field names are **examples** from default schemas (Microsoft Sentinel/Azure, Splunk CIM, Elastic ECS,
cloud CLIs). **Validate every field name, table and index against your local schema before running.**
Replace `<…>` placeholders.

## 1. DNS record changes in cloud DNS (who changed/deleted what, last 30 d)

**KQL (Sentinel: AzureActivity and AWS CloudTrail connector)**
```kql
union
 (AzureActivity
  | where TimeGenerated > ago(30d)
  | where OperationNameValue has_any ("MICROSOFT.NETWORK/DNSZONES/CNAME/WRITE", "MICROSOFT.NETWORK/DNSZONES/CNAME/DELETE",
                                     "MICROSOFT.NETWORK/DNSZONES/A/WRITE", "MICROSOFT.NETWORK/DNSZONES/A/DELETE")
  | project TimeGenerated, Caller, OperationNameValue, Resource = _ResourceId),
 (AWSCloudTrail
  | where TimeGenerated > ago(30d) and EventName == "ChangeResourceRecordSets"
  | project TimeGenerated, Caller = UserIdentityArn, OperationNameValue = EventName, Resource = RequestParameters)
```

**SPL (CloudTrail add-on)**
```spl
index=aws sourcetype="aws:cloudtrail" eventName="ChangeResourceRecordSets" earliest=-30d
| spath path=requestParameters.changeBatch.changes{} output=changes
| mvexpand changes
| spath input=changes
| table _time userIdentity.arn action resourceRecordSet.name resourceRecordSet.type
```

**ES|QL (Elastic AWS integration)**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 30 days AND event.action == "ChangeResourceRecordSets"
| KEEP @timestamp, aws.cloudtrail.user_identity.arn, aws.cloudtrail.request_parameters
```

## 2. Cloud resources deleted while DNS may still point at them (decommission without DNS cleanup)

**KQL**
```kql
AzureActivity
| where TimeGenerated > ago(90d)
| where OperationNameValue in~ ("MICROSOFT.WEB/SITES/DELETE", "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE",
                                "MICROSOFT.NETWORK/TRAFFICMANAGERPROFILES/DELETE", "MICROSOFT.CDN/PROFILES/ENDPOINTS/DELETE",
                                "MICROSOFT.NETWORK/PUBLICIPADDRESSES/DELETE")
| where ActivityStatusValue =~ "Success"
| project TimeGenerated, Caller, OperationNameValue, _ResourceId
```

**SPL**
```spl
index=aws sourcetype="aws:cloudtrail" eventName IN ("DeleteBucket","ReleaseAddress","DeleteDistribution","TerminateEnvironment") earliest=-90d
| table _time userIdentity.arn eventName requestParameters.bucketName requestParameters.publicIp requestParameters.environmentName
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 90 days
  AND event.action IN ("DeleteBucket", "ReleaseAddress", "DeleteDistribution", "TerminateEnvironment")
  AND event.outcome == "success"
| KEEP @timestamp, aws.cloudtrail.user_identity.arn, event.action, aws.cloudtrail.request_parameters
```
Then match deleted resource names against CNAME targets in the zone export.

## 3. Is a suspect hostname still used? (resolver logs, last 30 d)

**KQL (ASIM DNS)**
```kql
_Im_Dns(starttime = ago(30d), domain_has_any = dynamic(["<name.example.com>"]))
| summarize queries = count(), clients = dcount(SrcIpAddr), responses = make_set(DnsResponseName, 10) by DnsQuery, DnsResponseCodeName
```

**SPL**
```spl
| tstats count dc(DNS.src) AS clients values(DNS.reply_code) AS rcodes FROM datamodel=Network_Resolution
  WHERE DNS.query="<name.example.com>" earliest=-30d BY DNS.query
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND dns.question.name == "<name.example.com>"
| STATS queries = COUNT(*), clients = COUNT_DISTINCT(source.ip) BY dns.response_code
```

## 4. TLS handshake / certificate errors seen by proxies or load balancers (expired or mismatched certs)

**KQL (Sentinel CommonSecurityLog / proxy)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(7d)
| where Activity has_any ("certificate expired", "certificate verify failed", "unknown ca", "hostname mismatch")
| summarize events = count() by DestinationHostName, Activity
```

**SPL**
```spl
index=proxy OR index=lb earliest=-7d ("certificate expired" OR "certificate verify failed" OR "unknown ca" OR "hostname mismatch")
| stats count BY dest_host, error
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND (tls.server.not_after < NOW() OR error.message LIKE "*certificate*")
| STATS events = COUNT(*) BY destination.domain, tls.server.issuer
```

## 5. Certificates expiring soon from cloud certificate services (manual-mode CLI)
```bash
aws acm list-certificates --query "CertificateSummaryList[].CertificateArn" --output text \
 | xargs -n1 aws acm describe-certificate --query "Certificate.[DomainName,NotAfter,RenewalEligibility,InUseBy]" --certificate-arn
az keyvault certificate list --vault-name <vault> --query "[].{name:name, expires:attributes.expires}" -o table
gcloud certificate-manager certificates list --format="table(name,expireTime,sanDnsnames)"
```
