# Cloud incident query pack

Same logic in several dialects. Table, index and field names are **examples** from common default schemas:
Microsoft Sentinel (`AWSCloudTrail`, `AzureActivity`, `AuditLogs`, `GCPAuditLogs`), Splunk (Splunk Add-on for
AWS `aws:cloudtrail`, Microsoft Cloud Services `mscs:azure:*`, Google `google:gcp:pubsub:message`), Elastic
(`logs-aws.cloudtrail-*`, `logs-azure.activitylogs-*`, `logs-gcp.audit-*`), AWS CloudTrail Lake / Athena, and
GCP Logs Explorer / BigQuery log sinks. **Validate every table, index and field name against your local schema
before running.** Replace `<…>` placeholders.

## 1. Everything a credential did (AWS)

**KQL (Sentinel)**
```kql
AWSCloudTrail
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| where UserIdentityAccessKeyId == "<AKIA/ASIA key id>" or UserIdentityArn has "<principal>"
| project TimeGenerated, RecipientAccountId, AWSRegion, EventSource, EventName, ErrorCode,
          SourceIpAddress, UserAgent, UserIdentityType, UserIdentityArn, SessionIssuerArn = SessionIssuerUserName,
          RequestParameters, ResponseElements
| order by TimeGenerated asc
```

**SPL**
```spl
index=<cloudtrail_index> sourcetype=aws:cloudtrail earliest=<start> latest=<end>
  ("userIdentity.accessKeyId"="<key id>" OR "userIdentity.arn"="*<principal>*")
| table _time recipientAccountId awsRegion eventSource eventName errorCode sourceIPAddress userAgent
        userIdentity.type userIdentity.arn requestParameters.* responseElements.*
| sort _time
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp >= "<start>" AND @timestamp <= "<end>"
  AND (aws.cloudtrail.user_identity.access_key_id == "<key id>" OR aws.cloudtrail.user_identity.arn LIKE "*<principal>*")
| KEEP @timestamp, cloud.account.id, cloud.region, event.provider, event.action, event.outcome,
       aws.cloudtrail.error_code, source.ip, user_agent.original, aws.cloudtrail.user_identity.arn
| SORT @timestamp ASC
```

**CloudTrail Lake SQL**
```sql
SELECT eventTime, recipientAccountId, awsRegion, eventSource, eventName, errorCode,
       sourceIPAddress, userAgent, userIdentity.arn, userIdentity.type, requestParameters
FROM <event_data_store_id>
WHERE eventTime BETWEEN '<start>' AND '<end>'
  AND (userIdentity.accessKeyId = '<key id>' OR userIdentity.arn LIKE '%<principal>%')
ORDER BY eventTime ASC
```

**Athena (CloudTrail table created from the S3 trail; partition on region/date if available)**
```sql
SELECT eventtime, recipientaccountid, awsregion, eventsource, eventname, errorcode,
       sourceipaddress, useragent, useridentity.arn, useridentity.type, requestparameters
FROM cloudtrail_logs
WHERE from_iso8601_timestamp(eventtime) BETWEEN from_iso8601_timestamp('<start>') AND from_iso8601_timestamp('<end>')
  AND (useridentity.accesskeyid = '<key id>' OR useridentity.arn LIKE '%<principal>%')
ORDER BY eventtime;
```

## 2. New source IP / user agent for a principal (baseline vs window)

**KQL**
```kql
let principal = "<principal arn fragment>";
let baseline = AWSCloudTrail | where TimeGenerated between (ago(90d) .. ago(1d)) | where UserIdentityArn has principal
  | summarize by SourceIpAddress;
AWSCloudTrail
| where TimeGenerated > ago(1d) and UserIdentityArn has principal
| where SourceIpAddress !in (baseline)
| summarize first=min(TimeGenerated), last=max(TimeGenerated), events=count(),
            actions=make_set(EventName, 50), uas=make_set(UserAgent, 10), denied=countif(isnotempty(ErrorCode))
            by SourceIpAddress
```

**SPL**
```spl
index=<cloudtrail_index> sourcetype=aws:cloudtrail "userIdentity.arn"="*<principal>*" earliest=-90d
| eval period=if(_time>=relative_time(now(),"-1d"),"recent","baseline")
| stats values(period) AS periods min(_time) AS first count AS events values(eventName) AS actions BY sourceIPAddress
| where mvcount(periods)=1 AND periods="recent"
```

**CloudTrail Lake SQL**
```sql
SELECT sourceIPAddress, MIN(eventTime) AS first_seen, COUNT(*) AS events,
       COUNT(errorCode) AS denied
FROM <event_data_store_id>
WHERE userIdentity.arn LIKE '%<principal>%' AND eventTime > '<window start>'
  AND sourceIPAddress NOT IN (
    SELECT DISTINCT sourceIPAddress FROM <event_data_store_id>
    WHERE userIdentity.arn LIKE '%<principal>%'
      AND eventTime BETWEEN '<baseline start>' AND '<window start>')
GROUP BY sourceIPAddress
```

## 3. Follow an AssumeRole chain (AWS)

Find the session that minted an `ASIA…` key, then everything done with it.

**CloudTrail Lake SQL**
```sql
SELECT eventTime, userIdentity.arn AS caller, element_at(requestParameters, 'roleArn') AS role_arn,
       element_at(requestParameters, 'roleSessionName') AS session_name, sourceIPAddress, recipientAccountId
FROM <event_data_store_id>
WHERE eventSource = 'sts.amazonaws.com' AND eventName LIKE 'AssumeRole%'
  AND eventTime BETWEEN '<start>' AND '<end>'
  AND (json_extract_scalar(responseElements, '$.credentials.accessKeyId') = '<ASIA key>' OR userIdentity.arn LIKE '%<principal>%')
```
(`requestParameters`/`responseElements` are maps/JSON depending on the store; adjust extraction functions.)

**KQL**
```kql
AWSCloudTrail
| where EventSource == "sts.amazonaws.com" and EventName startswith "AssumeRole"
| where TimeGenerated between (datetime(<start>) .. datetime(<end>))
| extend minted = tostring(parse_json(ResponseElements).credentials.accessKeyId),
         roleArn = tostring(parse_json(RequestParameters).roleArn),
         session = tostring(parse_json(RequestParameters).roleSessionName)
| where minted == "<ASIA key>" or UserIdentityArn has "<principal>"
| project TimeGenerated, UserIdentityArn, roleArn, session, minted, SourceIpAddress, RecipientAccountId
```

## 4. High-signal AWS events in a window (persistence, priv-esc, evasion, exfil)

**KQL**
```kql
let hot = dynamic(["CreateAccessKey","CreateUser","CreateLoginProfile","UpdateLoginProfile","AttachUserPolicy",
  "AttachRolePolicy","PutUserPolicy","PutRolePolicy","CreatePolicyVersion","SetDefaultPolicyVersion",
  "UpdateAssumeRolePolicy","AddUserToGroup","CreateOpenIDConnectProvider","CreateSAMLProvider",
  "StopLogging","DeleteTrail","UpdateTrail","PutEventSelectors","DeleteDetector","UpdateDetector","DeleteFlowLogs",
  "StopConfigurationRecorder","LeaveOrganization","PutBucketPolicy","PutBucketAcl","DeletePublicAccessBlock",
  "PutBucketReplication","ModifySnapshotAttribute","ModifyDBSnapshotAttribute","ModifyImageAttribute",
  "GetSecretValue","BatchGetSecretValue","SendCommand","StartSession","AuthorizeSecurityGroupIngress",
  "GetFederationToken","RequestServiceQuotaIncrease"]);
AWSCloudTrail
| where TimeGenerated > ago(7d) and EventName in (hot)
| summarize n=count(), first=min(TimeGenerated), last=max(TimeGenerated), ips=make_set(SourceIpAddress, 10)
    by RecipientAccountId, UserIdentityArn, EventName, ErrorCode
| order by first asc
```

**SPL**
```spl
index=<cloudtrail_index> sourcetype=aws:cloudtrail earliest=-7d
  eventName IN ("CreateAccessKey","CreateUser","CreateLoginProfile","AttachUserPolicy","AttachRolePolicy",
  "PutUserPolicy","PutRolePolicy","CreatePolicyVersion","UpdateAssumeRolePolicy","StopLogging","DeleteTrail",
  "UpdateTrail","PutEventSelectors","DeleteDetector","DeleteFlowLogs","PutBucketPolicy","PutBucketAcl",
  "DeletePublicAccessBlock","ModifySnapshotAttribute","GetSecretValue","SendCommand","LeaveOrganization")
| stats count min(_time) AS first max(_time) AS last values(sourceIPAddress) AS ips
        BY recipientAccountId userIdentity.arn eventName errorCode
| convert ctime(first) ctime(last) | sort first
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 7 days
  AND event.action IN ("CreateAccessKey","AttachUserPolicy","PutUserPolicy","CreatePolicyVersion",
    "UpdateAssumeRolePolicy","StopLogging","DeleteTrail","PutEventSelectors","DeleteDetector",
    "PutBucketPolicy","DeletePublicAccessBlock","ModifySnapshotAttribute","GetSecretValue","SendCommand")
| STATS n = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp)
    BY cloud.account.id, aws.cloudtrail.user_identity.arn, event.action, event.outcome
| SORT first ASC
```

**Athena**
```sql
SELECT eventtime, recipientaccountid, useridentity.arn, eventname, errorcode, sourceipaddress, requestparameters
FROM cloudtrail_logs
WHERE eventname IN ('CreateAccessKey','AttachUserPolicy','PutUserPolicy','CreatePolicyVersion',
  'UpdateAssumeRolePolicy','StopLogging','DeleteTrail','PutEventSelectors','PutBucketPolicy',
  'DeletePublicAccessBlock','ModifySnapshotAttribute','GetSecretValue')
  AND from_iso8601_timestamp(eventtime) > current_timestamp - interval '7' day
ORDER BY eventtime;
```

## 5. Key created for another user (AWS persistence)

**CloudTrail Lake SQL**
```sql
SELECT eventTime, userIdentity.arn AS caller, element_at(requestParameters,'userName') AS target_user, sourceIPAddress
FROM <event_data_store_id>
WHERE eventName = 'CreateAccessKey' AND errorCode IS NULL
  AND element_at(requestParameters,'userName') IS NOT NULL
  AND userIdentity.arn NOT LIKE concat('%/', element_at(requestParameters,'userName'))
  AND eventTime > '<start>'
```

## 6. S3 data access volume per principal (requires S3 data events)

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > ago(7d) and EventSource == "s3.amazonaws.com" and EventName in ("GetObject","CopyObject")
| extend bucket = tostring(parse_json(RequestParameters).bucketName),
         bytes = tolong(parse_json(AdditionalEventData).bytesTransferredOut)
| summarize objects=count(), gb=round(sum(bytes)/1073741824.0, 2), ips=make_set(SourceIpAddress, 10)
    by UserIdentityArn, bucket, bin(TimeGenerated, 1h)
| where objects > 1000 or gb > 1     // tune to baseline
```

**Athena**
```sql
SELECT useridentity.arn, json_extract_scalar(requestparameters, '$.bucketName') AS bucket,
       date_trunc('hour', from_iso8601_timestamp(eventtime)) AS hr, count(*) AS objects,
       sum(CAST(json_extract_scalar(additionaleventdata, '$.bytesTransferredOut') AS bigint)) / 1e9 AS gb
FROM cloudtrail_logs
WHERE eventsource = 's3.amazonaws.com' AND eventname IN ('GetObject','CopyObject')
GROUP BY 1, 2, 3 HAVING count(*) > 1000 ORDER BY gb DESC;
```

## 7. Mining: compute creation in unusual regions / GPU families (AWS)

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > ago(7d) and EventName in ("RunInstances","RequestSpotFleet","RequestSpotInstances","CreateFleet") and isempty(ErrorCode)
| extend itype = tostring(parse_json(RequestParameters).instanceType)
| summarize n=count(), types=make_set(itype), regions=make_set(AWSRegion) by UserIdentityArn, SourceIpAddress
| where array_length(regions) > 1 or types has_any ("p3","p4","p5","g4","g5","g6","x1","x2")
```

## 8. Azure: role assignments, Run Command, Key Vault, diagnostics

**KQL (Sentinel `AzureActivity`)**
```kql
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue in~ ("Microsoft.Authorization/roleAssignments/write","Microsoft.Authorization/elevateAccess/action",
    "Microsoft.Authorization/roleDefinitions/write","Microsoft.Compute/virtualMachines/runCommand/action",
    "Microsoft.Compute/virtualMachines/extensions/write","Microsoft.Insights/diagnosticSettings/delete",
    "Microsoft.Storage/storageAccounts/listKeys/action","Microsoft.Compute/disks/beginGetAccess/action",
    "Microsoft.Compute/snapshots/beginGetAccess/action","Microsoft.KeyVault/vaults/accessPolicies/write",
    "Microsoft.Security/pricings/write")
| where ActivityStatusValue in~ ("Success","Succeeded","Start","Started")
| project TimeGenerated, SubscriptionId, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue,
          _ResourceId, Properties_d
| order by TimeGenerated asc
```

**KQL (Key Vault secret access by caller, diagnostic logs)**
```kql
AZKVAuditLogs   // or AzureDiagnostics | where ResourceProvider == "MICROSOFT.KEYVAULT"
| where TimeGenerated > ago(7d) and OperationName in ("SecretGet","SecretList","KeyDecrypt","CertificateGet")
| summarize ops=count(), secrets=dcount(RequestUri), ips=make_set(CallerIpAddress, 10)
    by Identity = tostring(Identity), _ResourceId, OperationName
| order by secrets desc
```

**KQL (Entra: credentials added to apps / service principals)**
```kql
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName in ("Add service principal credentials","Update application – Certificates and secrets management",
    "Add owner to application","Add owner to service principal","Consent to application","Add app role assignment to service principal")
| extend actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
         target = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, actor, target, Result
```

**SPL**
```spl
index=<azure_index> sourcetype="mscs:azure:eventhub" category=Administrative earliest=-7d
  operationName IN ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE","MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
  "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE","MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION")
| table _time identity.claims.ipaddr caller operationName resultType resourceId
```

**ES|QL**
```esql
FROM logs-azure.activitylogs-*
| WHERE @timestamp > NOW() - 7 days
  AND azure.activitylogs.operation_name IN ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
    "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION","MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE",
    "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION")
| KEEP @timestamp, azure.subscription_id, azure.activitylogs.identity.claims_initiated_by_user.name,
       source.ip, azure.activitylogs.operation_name, azure.activitylogs.result_type, azure.resource.id
| SORT @timestamp ASC
```

## 9. GCP: IAM grants, SA keys, metadata, logging changes

**Logs Explorer**
```
logName:"cloudaudit.googleapis.com%2Factivity"
(protoPayload.methodName:"SetIamPolicy" OR
 protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey" OR
 protoPayload.methodName:"setMetadata" OR protoPayload.methodName:"setCommonInstanceMetadata" OR
 protoPayload.methodName:"DeleteSink" OR protoPayload.methodName:"UpdateSink" OR
 protoPayload.methodName:"CreateExclusion")
timestamp>="<start>"
```

**BigQuery (audit logs routed to a dataset via a sink)**
```sql
SELECT timestamp, resource.labels.project_id, protopayload_auditlog.methodName,
       protopayload_auditlog.authenticationInfo.principalEmail AS principal,
       protopayload_auditlog.requestMetadata.callerIp AS ip,
       bd.action, bd.role, bd.member
FROM `<project>.<dataset>.cloudaudit_googleapis_com_activity_*`,
     UNNEST(protopayload_auditlog.servicedata_v1_iam.policyDelta.bindingDeltas) AS bd
WHERE _TABLE_SUFFIX >= '<YYYYMMDD>'
  AND bd.action = 'ADD'
  AND (bd.role IN ('roles/owner','roles/editor','roles/iam.serviceAccountTokenCreator','roles/iam.securityAdmin',
                   'roles/iam.serviceAccountKeyAdmin','roles/resourcemanager.organizationAdmin')
       OR bd.member IN ('allUsers','allAuthenticatedUsers'))
ORDER BY timestamp;
```
(The `servicedata_v1_iam` path varies by export schema; some exports carry `policyDelta` under
`protopayload_auditlog.metadataJson`. Check your table schema.)

**KQL (Sentinel `GCPAuditLogs`)**
```kql
GCPAuditLogs
| where TimeGenerated > ago(7d)
| where MethodName has "SetIamPolicy" or MethodName == "google.iam.admin.v1.CreateServiceAccountKey"
     or MethodName has_any ("setMetadata","setCommonInstanceMetadata","DeleteSink","UpdateSink","CreateExclusion")
| project TimeGenerated, ProjectId, PrincipalEmail, CallerIp = tostring(parse_json(RequestMetadata).callerIp),
          MethodName, ServiceName, Request
```

**ES|QL**
```esql
FROM logs-gcp.audit-*
| WHERE @timestamp > NOW() - 7 days
  AND (event.action LIKE "*SetIamPolicy" OR event.action == "google.iam.admin.v1.CreateServiceAccountKey"
       OR event.action LIKE "*setMetadata" OR event.action LIKE "*Sink")
| KEEP @timestamp, cloud.project.id, client.user.email, source.ip, event.action, event.outcome
```

## 10. Sigma detections

```yaml
title: AWS CloudTrail Logging Stopped or Deleted
id: 7ca0dc51-3c09-409f-97b6-62a1bddca16a
status: stable
description: Detects StopLogging, DeleteTrail or event selector changes that reduce CloudTrail coverage.
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
      - UpdateTrail
      - PutEventSelectors
  condition: selection
falsepositives:
  - Planned trail migration by the logging/platform team (verify change ticket and IaC pipeline principal)
level: high
tags:
  - attack.defense-evasion
  - attack.t1562.008
```

```yaml
title: AWS IAM Access Key Created For A Different User
id: 3b59a381-51db-4a52-af08-5ec9628cb1e2
status: experimental
description: CreateAccessKey where the target userName differs from the caller (persistence via new key).
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  filter_self:
    requestParameters.userName: null
  condition: selection and not filter_self
  # Post-filter in the backend: drop events where userIdentity.arn ends with "/<requestParameters.userName>"
falsepositives:
  - Identity team provisioning keys for service users (should be rare and ticketed)
level: medium
tags:
  - attack.persistence
  - attack.t1098.001
```

```yaml
title: GCP Service Account Key Created
id: ed9cc3eb-8727-438a-a2c9-5d04df4cd2e1
status: experimental
logsource:
  product: gcp
  service: gcp.audit
detection:
  selection:
    data.protoPayload.methodName: google.iam.admin.v1.CreateServiceAccountKey
  condition: selection
falsepositives:
  - Legacy integrations that still require JSON keys (inventory and migrate to workload identity federation)
level: medium
tags:
  - attack.persistence
  - attack.t1098.001
```
(Field prefixes for GCP vary between Sigma backends: some expect `protoPayload.methodName` without `data.`.)
