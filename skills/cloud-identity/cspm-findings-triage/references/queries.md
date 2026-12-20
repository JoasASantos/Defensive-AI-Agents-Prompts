# CSPM findings triage: query pack

Same logic in several dialects. Table, index and field names are **examples** from common default schemas
(Microsoft Defender for Cloud / Azure Resource Graph / Sentinel, Splunk Add-on for AWS, Elastic Cloud Security
Posture and AWS integrations, AWS Athena / CloudTrail Lake, GCP BigQuery log sinks). **Validate every field
name, table and index against your local schema before running.** Replace `<…>` placeholders.
All queries are read-only.

## 1. Pull open findings (step 1)

**Azure Resource Graph (KQL), Defender for Cloud assessments**
```kql
securityresources
| where type == "microsoft.security/assessments"
| extend status = tostring(properties.status.code),
         severity = tostring(properties.metadata.severity),
         title = tostring(properties.displayName),
         resourceId = tolower(tostring(properties.resourceDetails.Id)),
         firstEvaluated = todatetime(properties.status.firstEvaluationDate),
         statusChanged = todatetime(properties.status.statusChangeDate)
| where status == "Unhealthy"
| project subscriptionId, resourceId, title, severity, firstEvaluated, statusChanged, assessmentKey = name
```

**KQL (Sentinel / Log Analytics, continuous export table)**
```kql
SecurityRecommendation
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, *) by AssessedResourceId, RecommendationName
| where RecommendationState == "Unhealthy"
| project AssessedResourceId, RecommendationName, RecommendationSeverity, TimeGenerated
```

**SPL (Splunk, AWS Security Hub findings)**
```spl
index=<aws_index> sourcetype="aws:securityhub:finding" earliest=-7d
| spath
| eval rule_id=coalesce('Compliance.SecurityControlId', 'GeneratorId'),
       resource_id='Resources{}.Id', sev='Severity.Label', wf='Workflow.Status', rec='RecordState'
| where rec="ACTIVE" AND wf!="SUPPRESSED" AND wf!="RESOLVED"
| stats latest(sev) AS severity latest(Title) AS title min(FirstObservedAt) AS first_seen
        BY AwsAccountId, Region, rule_id, resource_id
```

**ES|QL (Elastic Cloud Security Posture, latest findings)**
```esql
FROM logs-cloud_security_posture.findings_latest-*
| WHERE result.evaluation == "failed"
| STATS n = COUNT(*) BY cloud.provider, cloud.account.id, rule.benchmark.name, rule.name, resource.type
| SORT n DESC
```

**Athena (Security Hub findings exported to S3 via EventBridge/Firehose, table `securityhub_findings`)**
```sql
SELECT f.awsaccountid, f.region, f.compliance.securitycontrolid AS control,
       r.id AS resource_id, f.severity.label AS severity, f.title, f.firstobservedat
FROM securityhub_findings AS f
CROSS JOIN UNNEST(f.resources) AS t(r)
WHERE f.recordstate = 'ACTIVE' AND f.workflow.status IN ('NEW','NOTIFIED')
  AND from_iso8601_timestamp(f.updatedat) > current_timestamp - interval '7' day
```
(Adapt the column paths to your Glue table definition; many teams flatten `detail.findings[]` into `f`.)

## 2. De-duplication helper (step 2)

**KQL (generic over an ingested findings table `Findings_CL`)**
```kql
Findings_CL
| extend rid = tolower(resource_id_s)
| summarize tools = make_set(tool_s), first_seen = min(first_seen_t), last_seen = max(last_seen_t),
            sev = max(severity_rank_d) by rid, control_s
| summarize resources = dcount(rid), examples = make_set(rid, 5) by control_s, sev
| order by sev desc, resources desc
```

**SPL**
```spl
index=<findings_index> earliest=-7d
| eval rid=lower(resource_id)
| stats values(tool) AS tools min(first_seen) AS first_seen BY rid, control
| stats dc(rid) AS resources values(rid) AS examples BY control
| eval examples=mvindex(examples,0,4) | sort - resources
```

## 3. Exposure and owner lookups (steps 4–5)

**Azure Resource Graph: VMs with public IP and NSG rules from Internet**
```kql
resources
| where type == "microsoft.network/networksecuritygroups"
| mv-expand rule = properties.securityRules
| where rule.properties.direction == "Inbound" and rule.properties.access == "Allow"
| where rule.properties.sourceAddressPrefix in ("*", "Internet", "0.0.0.0/0", "::/0")
| project nsg = name, resourceGroup, subscriptionId, port = tostring(rule.properties.destinationPortRange),
          ruleName = tostring(rule.name), owner = tostring(tags.owner)
```

**Azure Resource Graph: owner tag fallback to resource group / subscription**
```kql
resources
| where id =~ "<resource id>"
| join kind=leftouter (resourcecontainers | where type == "microsoft.resources/subscriptions/resourcegroups"
    | project rgId = tolower(id), rgOwner = tostring(tags.owner)) on $left.resourceGroup == $right.rgId
| project id, owner = coalesce(tostring(tags.owner), rgOwner)
```
(Join key above is illustrative; build `rgId` from subscriptionId + resourceGroup in your tenant.)

**Steampipe (multi-cloud SQL, read-only)**
```sql
-- AWS: public bucket policies
select name, account_id, region, tags ->> 'owner' as owner
from aws_s3_bucket where bucket_policy_is_public;
-- AWS: SG rules open to the world on management ports
select group_id, from_port, to_port, cidr_ipv4
from aws_vpc_security_group_rule
where type = 'ingress' and (cidr_ipv4 = '0.0.0.0/0' or cidr_ipv6 = '::/0')
  and from_port <= 22 and to_port >= 22;
-- AWS: instances allowing IMDSv1
select instance_id, account_id, metadata_options ->> 'HttpTokens' as http_tokens
from aws_ec2_instance where metadata_options ->> 'HttpTokens' = 'optional';
```

**GCP (gcloud, read-only): public IAM bindings on buckets**
```bash
gcloud asset search-all-iam-policies --scope=organizations/<ORG_ID> \
  --query="policy:(allUsers OR allAuthenticatedUsers)" --format=json
```

## 4. Exploitation checks on P1 items (step 8)

**Athena (CloudTrail in S3, data events): anonymous or unexpected reads on a bucket**
```sql
SELECT eventtime, eventname, sourceipaddress, useridentity.type, useridentity.arn,
       useridentity.accountid, json_extract_scalar(requestparameters, '$.key') AS object_key
FROM cloudtrail_logs
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('GetObject','ListObjects','ListObjectsV2','HeadObject')
  AND json_extract_scalar(requestparameters, '$.bucketName') = '<bucket>'
  AND (useridentity.accountid = 'ANONYMOUS_PRINCIPAL' OR useridentity.accountid NOT IN ('<your account ids>'))
  AND eventtime > to_iso8601(current_timestamp - interval '30' day)
ORDER BY eventtime DESC
LIMIT 500
```
(Requires S3 data-event logging on that bucket. If absent, check S3 server access logs: requester `-`.)

**CloudTrail Lake SQL: activity of the identity attached to an exposed workload**
```sql
SELECT eventTime, eventName, eventSource, sourceIPAddress, userAgent, errorCode
FROM <event_data_store_id>
WHERE userIdentity.arn LIKE '%assumed-role/<role-name>/%'
  AND eventTime > '<YYYY-MM-DD 00:00:00>'
  AND sourceIPAddress NOT LIKE '%.amazonaws.com'
ORDER BY eventTime DESC
```
Role credentials used from an IP that is not the workload's own egress IP suggest stolen instance
credentials (T1552.005): route to `cloud-incident-investigation`.

**KQL (Sentinel): anonymous blob reads on a flagged storage account**
```kql
StorageBlobLogs
| where TimeGenerated > ago(30d)
| where AccountName == "<storage account>"
| where AuthenticationType == "Anonymous" and OperationName in ("GetBlob", "ListBlobs")
| summarize reads = count(), bytes = sum(ResponseBodySize), ips = make_set(CallerIpAddress, 20) by Uri
| order by reads desc
```

**SPL: anonymous S3 reads (CloudTrail data events)**
```spl
index=<aws_index> sourcetype="aws:cloudtrail" eventSource="s3.amazonaws.com"
  eventName IN ("GetObject","ListObjects","ListObjectsV2") "requestParameters.bucketName"="<bucket>"
  "userIdentity.accountId"="ANONYMOUS_PRINCIPAL" earliest=-30d
| stats count dc(requestParameters.key) AS objects values(sourceIPAddress) AS ips BY eventName
```

**ES|QL: anonymous S3 reads**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 30 days AND event.provider == "s3.amazonaws.com"
  AND event.action IN ("GetObject", "ListObjects", "ListObjectsV2")
  AND aws.cloudtrail.user_identity.type == "AWSAccount"
  AND aws.cloudtrail.request_parameters LIKE "*<bucket>*"
| STATS n = COUNT(*) BY source.ip, event.action
```

**BigQuery (GCP Data Access audit log sink): unauthenticated object reads**
```sql
SELECT timestamp, protopayload_auditlog.methodName AS method,
       protopayload_auditlog.requestMetadata.callerIp AS ip, resource.labels.bucket_name AS bucket
FROM `<project>.<dataset>.cloudaudit_googleapis_com_data_access`
WHERE resource.type = 'gcs_bucket' AND resource.labels.bucket_name = '<bucket>'
  AND (protopayload_auditlog.authenticationInfo.principalEmail IS NULL
       OR protopayload_auditlog.authenticationInfo.principalEmail = '')
  AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY)
ORDER BY timestamp DESC
```
(Data Access logs for Cloud Storage must be enabled; they are off by default.)

## 5. Scanner commands for degraded mode (read-only credentials)

```bash
# Prowler (list frameworks first: prowler aws --list-compliance)
prowler aws --compliance <cis_x.y_aws> --output-formats json-ocsf csv
prowler azure --az-cli-auth --compliance <cis_x.y_azure>
prowler gcp --project-ids <project> --compliance <cis_x.y_gcp>
# ScoutSuite
scout aws --report-dir ./scout-report
```
Run with a read-only audit role (e.g. AWS `SecurityAudit` + `ViewOnlyAccess`, Azure `Reader` + `Security Reader`,
GCP `roles/iam.securityReviewer` + `roles/viewer`). Paste the JSON output back to the agent.
