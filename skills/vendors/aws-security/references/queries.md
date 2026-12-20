# AWS query cookbook

Dialects: **CloudTrail Lake SQL** (Trino-compatible; `FROM <event-data-store-id>`), **Athena** over CloudTrail S3
logs (same idea, table name from your setup), **LookupEvents** attributes (one attribute per call), GuardDuty
**finding criteria**, Security Hub **filters**. Replace `$EDS` with your event data store ID
(`list_event_data_stores`) and always bound `eventTime`: Lake is billed per GB scanned.

## CloudTrail Lake SQL

### 1. Everything one access key did
```sql
SELECT eventTime, eventSource, eventName, awsRegion, sourceIPAddress, userAgent, errorCode,
       element_at(requestParameters, 'bucketName') AS bucket
FROM $EDS
WHERE userIdentity.accessKeyId = 'AKIAEXAMPLE'
  AND eventTime > '2026-12-18 00:00:00'
ORDER BY eventTime
```

### 2. Activity summary for a principal (top APIs and errors)
```sql
SELECT eventSource, eventName, errorCode, count(*) AS n, min(eventTime) AS first, max(eventTime) AS last
FROM $EDS
WHERE userIdentity.arn LIKE '%:user/alice' AND eventTime > '2026-12-13 00:00:00'
GROUP BY 1,2,3 ORDER BY n DESC
```

### 3. AccessDenied bursts (enumeration, T1580/T1526)
```sql
SELECT userIdentity.arn, sourceIPAddress, count(*) AS denied, count(DISTINCT eventName) AS apis
FROM $EDS
WHERE errorCode IN ('AccessDenied','Client.UnauthorizedOperation','UnauthorizedOperation')
  AND eventTime > '2026-12-19 00:00:00'
GROUP BY 1,2 HAVING count(*) > 20 ORDER BY denied DESC
```

### 4. Logging and detection tampering (T1562.008)
```sql
SELECT eventTime, userIdentity.arn, eventSource, eventName, sourceIPAddress
FROM $EDS
WHERE eventName IN ('StopLogging','DeleteTrail','UpdateTrail','PutEventSelectors','DeleteDetector',
  'UpdateDetector','DisassociateFromMasterAccount','DisableSecurityHub','DeleteFlowLogs','DeleteConfigRule',
  'StopConfigurationRecorder','DeleteEventDataStore')
  AND eventTime > '2026-12-13 00:00:00'
ORDER BY eventTime
```

### 5. IAM persistence (T1098.001, T1136.003)
```sql
SELECT eventTime, userIdentity.arn, eventName, sourceIPAddress,
       element_at(requestParameters, 'userName') AS target_user,
       element_at(requestParameters, 'roleName') AS target_role,
       element_at(requestParameters, 'policyArn') AS policy
FROM $EDS
WHERE eventSource = 'iam.amazonaws.com'
  AND eventName IN ('CreateUser','CreateAccessKey','CreateLoginProfile','UpdateLoginProfile','AttachUserPolicy',
    'AttachRolePolicy','PutUserPolicy','PutRolePolicy','UpdateAssumeRolePolicy','CreateRole','AddUserToGroup',
    'CreatePolicyVersion','SetDefaultPolicyVersion')
  AND eventTime > '2026-12-13 00:00:00'
ORDER BY eventTime
```

### 6. Console logins without MFA or from new countries
```sql
SELECT eventTime, userIdentity.arn, sourceIPAddress, userAgent,
       element_at(additionalEventData, 'MFAUsed') AS mfa,
       element_at(responseElements, 'ConsoleLogin') AS result
FROM $EDS
WHERE eventName = 'ConsoleLogin' AND eventTime > '2026-12-13 00:00:00'
ORDER BY eventTime
```

### 7. Root account use
```sql
SELECT eventTime, eventName, sourceIPAddress, userAgent
FROM $EDS
WHERE userIdentity.type = 'Root' AND eventType <> 'AwsServiceEvent' AND eventTime > '2026-11-20 00:00:00'
```

### 8. Snapshot / AMI sharing to other accounts (T1537)
```sql
SELECT eventTime, userIdentity.arn, eventName, requestParameters
FROM $EDS
WHERE eventName IN ('ModifySnapshotAttribute','ModifyImageAttribute','ModifyDBSnapshotAttribute',
  'ModifyDBClusterSnapshotAttribute','PutBucketPolicy','PutBucketAcl')
  AND eventTime > '2026-12-13 00:00:00'
```

### 9. Who assumed this role, and from where
```sql
SELECT eventTime, userIdentity.arn AS caller, sourceIPAddress,
       element_at(requestParameters, 'roleArn') AS role, element_at(requestParameters, 'roleSessionName') AS session
FROM $EDS
WHERE eventName IN ('AssumeRole','AssumeRoleWithWebIdentity','AssumeRoleWithSAML')
  AND element_at(requestParameters, 'roleArn') LIKE '%:role/ProdAdmin'
  AND eventTime > '2026-12-18 00:00:00'
```

### 10. Crypto-mining style launches (T1496)
```sql
SELECT eventTime, userIdentity.arn, awsRegion, element_at(requestParameters, 'instanceType') AS type, sourceIPAddress
FROM $EDS
WHERE eventName = 'RunInstances' AND eventTime > '2026-12-13 00:00:00'
  AND (element_at(requestParameters, 'instanceType') LIKE 'p%' OR element_at(requestParameters, 'instanceType') LIKE 'g%')
```

### 11. Security group opened to the internet
```sql
SELECT eventTime, userIdentity.arn, element_at(requestParameters, 'groupId') AS sg, requestParameters
FROM $EDS
WHERE eventName IN ('AuthorizeSecurityGroupIngress','ModifySecurityGroupRules')
  AND json_format(CAST(requestParameters AS JSON)) LIKE '%0.0.0.0/0%'
  AND eventTime > '2026-12-13 00:00:00'
```
Note: `requestParameters` types vary by event data store version; check the schema (`DESCRIBE`) before use.

## LookupEvents (event history, MCP `lookup_events` / script `cloudtrail`)
One attribute per call: `Username`, `AccessKeyId`, `EventName`, `EventSource`, `ResourceName`, `ResourceType`,
`EventId`, `ReadOnly`. Example: `aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAEXAMPLE --start-time 2026-12-18T00:00:00Z`.
Filter further client-side.

## GuardDuty finding criteria
```bash
aws guardduty list-findings --detector-id $DET --finding-criteria '{"Criterion":{"severity":{"Gte":7},"service.archived":{"Eq":["false"]},"updatedAt":{"Gte":1766102400000}}}'
aws guardduty list-findings --detector-id $DET --finding-criteria '{"Criterion":{"resource.accessKeyDetails.accessKeyId":{"Eq":["AKIAEXAMPLE"]}}}'
aws guardduty list-findings --detector-id $DET --finding-criteria '{"Criterion":{"type":{"Eq":["CryptoCurrency:EC2/BitcoinTool.B!DNS"]}}}'
```

## Security Hub filters (ASFF, v1)
```bash
aws securityhub get-findings --filters '{"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"}],"WorkflowStatus":[{"Value":"NEW","Comparison":"EQUALS"}],"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}'
aws securityhub get-findings --filters '{"ResourceId":[{"Value":"arn:aws:s3:::example-bucket","Comparison":"EQUALS"}]}'
```

## Athena (CloudTrail in S3)
Same SQL as above against your Athena table (e.g. `cloudtrail_logs`), with `useridentity.accesskeyid`,
`eventtime` as ISO string and partition filters (`region`, `timestamp`) to control cost.
