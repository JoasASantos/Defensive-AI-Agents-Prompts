# Cloud key revocation: usage, persistence and verification queries

> **Validate field names** against your schema before running: connectors (AWS CloudTrail in Sentinel,
> Splunk Add-on for AWS, Elastic AWS integration) name fields differently by version. Replace `<KEY_ID>`,
> `<PRINCIPAL_ARN>`, `<T0>` (disable time, UTC), `<SA_EMAIL>`, `<APP_ID>`.

## 1. Who uses the key (dependency map, last 30 days)

**KQL (Sentinel, AWSCloudTrail)**
```kql
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where UserIdentityAccessKeyId == "<KEY_ID>"
| summarize Calls=count(), First=min(TimeGenerated), Last=max(TimeGenerated),
            Services=make_set(EventSource, 20), Errors=countif(isnotempty(ErrorCode))
  by SourceIpAddress, UserAgent
| order by Calls desc
```

**SPL (Splunk Add-on for AWS)**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.accessKeyId="<KEY_ID>" earliest=-30d
| stats count min(_time) as first max(_time) as last values(eventSource) as services
  dc(eventName) as distinct_api by sourceIPAddress, userAgent
| convert ctime(first) ctime(last) | sort - count
```

**ES|QL (Elastic AWS integration)**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 30 days
| WHERE aws.cloudtrail.user_identity.access_key_id == "<KEY_ID>"
| STATS calls = COUNT(*), last = MAX(@timestamp), apis = COUNT_DISTINCT(event.action)
  BY source.ip, user_agent.original
| SORT calls DESC
```

## 2. Persistence created by the principal

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > ago(30d)
| where UserIdentityArn == "<PRINCIPAL_ARN>" or UserIdentityAccessKeyId == "<KEY_ID>"
| where EventName in ("CreateAccessKey","CreateUser","CreateLoginProfile","UpdateLoginProfile","AttachUserPolicy",
    "PutUserPolicy","AttachRolePolicy","PutRolePolicy","CreateRole","UpdateAssumeRolePolicy","CreatePolicyVersion")
| project TimeGenerated, EventName, RequestParameters, ResponseElements, SourceIpAddress, ErrorCode
```
Azure (Entra audit):
```kql
AuditLogs
| where TimeGenerated > ago(30d)
| where InitiatedBy.app.appId == "<APP_ID>" or tostring(InitiatedBy.app.servicePrincipalId) == "<SP_ID>"
| where OperationName has_any ("credentials", "Add app role assignment", "Add owner", "Add service principal")
| project TimeGenerated, OperationName, TargetResources, Result
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail (userIdentity.arn="<PRINCIPAL_ARN>" OR userIdentity.accessKeyId="<KEY_ID>") earliest=-30d
  eventName IN (CreateAccessKey, CreateUser, CreateLoginProfile, UpdateLoginProfile, AttachUserPolicy, PutUserPolicy, AttachRolePolicy, PutRolePolicy, CreateRole, UpdateAssumeRolePolicy, CreatePolicyVersion)
| table _time eventName requestParameters.* responseElements.* sourceIPAddress errorCode
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > NOW() - 30 days
| WHERE aws.cloudtrail.user_identity.arn == "<PRINCIPAL_ARN>"
| WHERE event.action IN ("CreateAccessKey","CreateUser","CreateLoginProfile","AttachUserPolicy","PutUserPolicy","CreateRole","UpdateAssumeRolePolicy","CreatePolicyVersion")
| KEEP @timestamp, event.action, aws.cloudtrail.request_parameters, source.ip, event.outcome
```
GCP (any SIEM): filter `protoPayload.authenticationInfo.principalEmail="<SA_EMAIL>"` and
`protoPayload.methodName` in `CreateServiceAccountKey`, `SetIamPolicy`, `CreateServiceAccount`.

## 3. Verification after T0 (expect only failures)

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > datetime(<T0>)
| where UserIdentityAccessKeyId == "<KEY_ID>" or UserIdentityArn == "<PRINCIPAL_ARN>"
| summarize Calls=count() by Outcome=iff(isempty(ErrorCode), "SUCCESS", ErrorCode), SourceIpAddress
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail earliest="<T0>" (userIdentity.accessKeyId="<KEY_ID>" OR userIdentity.arn="<PRINCIPAL_ARN>")
| eval outcome=coalesce(errorCode,"SUCCESS") | stats count by outcome, sourceIPAddress
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE aws.cloudtrail.user_identity.access_key_id == "<KEY_ID>" OR aws.cloudtrail.user_identity.arn == "<PRINCIPAL_ARN>"
| STATS calls = COUNT(*) BY aws.cloudtrail.error_code, source.ip
```
Pass: no rows with `SUCCESS` (null error code) after T0 + token lifetime, other than approved rotated workloads
using a different credential. Note: CloudTrail delivery lags ~5–15 min; re-check before closing.
