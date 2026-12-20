# Secret leak response query pack

Table and field names are **examples** from common default schemas (Microsoft Sentinel, Splunk CIM/AWS add-on,
Elastic ECS/integrations). **Validate every field name and index against your local schema before running.**
Replace `<…>` placeholders. Window: exposure start − 1 h → now.

## 1. All API calls made with a leaked AWS key

**KQL (Sentinel, AWSCloudTrail)**
```kql
AWSCloudTrail
| where TimeGenerated between (datetime(<exposure_start>) .. now())
| where UserIdentityAccessKeyId == "<AKIA…>"
| summarize calls=count(), first=min(TimeGenerated), last=max(TimeGenerated),
            actions=make_set(EventName, 100), regions=make_set(AWSRegion)
          by SourceIpAddress, UserAgent, ErrorCode
| order by first asc
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.accessKeyId="<AKIA…>" earliest="<exposure_start>"
| stats count min(_time) as first max(_time) as last values(eventName) as actions values(awsRegion) as regions
        by sourceIPAddress userAgent errorCode
| convert ctime(first) ctime(last) | sort first
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp >= "<exposure_start>" AND aws.cloudtrail.user_identity.access_key_id == "<AKIA…>"
| STATS calls = COUNT(*), first = MIN(@timestamp), last = MAX(@timestamp), actions = VALUES(event.action)
    BY source.ip, user_agent.original, aws.cloudtrail.error_code
| SORT first ASC
```

## 2. High-risk actions by the key (persistence, escalation, mining, data)

**KQL**
```kql
AWSCloudTrail
| where TimeGenerated > datetime(<exposure_start>) and UserIdentityAccessKeyId == "<AKIA…>"
| where EventName in ("CreateUser","CreateAccessKey","CreateLoginProfile","AttachUserPolicy","PutUserPolicy",
   "AttachRolePolicy","UpdateAssumeRolePolicy","RunInstances","GetSecretValue","GetParameter","GetObject",
   "PutBucketPolicy","StopLogging","DeleteTrail","CreateFunction")
| project TimeGenerated, EventName, SourceIpAddress, AWSRegion, RequestParameters, ErrorCode
```

**SPL**
```spl
index=aws sourcetype=aws:cloudtrail userIdentity.accessKeyId="<AKIA…>" earliest="<exposure_start>"
  eventName IN (CreateUser,CreateAccessKey,CreateLoginProfile,AttachUserPolicy,PutUserPolicy,AttachRolePolicy,
  UpdateAssumeRolePolicy,RunInstances,GetSecretValue,GetParameter,GetObject,PutBucketPolicy,StopLogging,DeleteTrail)
| table _time eventName sourceIPAddress awsRegion errorCode requestParameters.*
```

**ES|QL**
```esql
FROM logs-aws.cloudtrail-*
| WHERE @timestamp >= "<exposure_start>" AND aws.cloudtrail.user_identity.access_key_id == "<AKIA…>"
  AND event.action IN ("CreateUser","CreateAccessKey","AttachUserPolicy","PutUserPolicy","RunInstances",
  "GetSecretValue","GetObject","PutBucketPolicy","StopLogging","DeleteTrail")
| KEEP @timestamp, event.action, source.ip, cloud.region, aws.cloudtrail.error_code
```

## 3. Service principal / app secret usage (Entra)

**KQL**
```kql
AADServicePrincipalSignInLogs
| where TimeGenerated > datetime(<exposure_start>) and AppId == "<client_id>"
| summarize n=count(), ips=make_set(IPAddress), resources=make_set(ResourceDisplayName)
          by ServicePrincipalCredentialKeyId, ResultType, bin(TimeGenerated, 1h)
```

**SPL**
```spl
index=azure sourcetype="azure:monitor:aad" category=ServicePrincipalSignInLogs properties.appId="<client_id>"
| stats count values(properties.ipAddress) as ips values(properties.resourceDisplayName) as resources
        by properties.servicePrincipalCredentialKeyId properties.status.errorCode
```

**ES|QL**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp >= "<exposure_start>" AND azure.signinlogs.properties.app_id == "<client_id>"
| STATS n = COUNT(*), ips = VALUES(source.ip) BY azure.signinlogs.category, azure.signinlogs.properties.status.error_code
```

## 4. GitHub token usage (org audit log streamed to SIEM)

**KQL**
```kql
GitHubAuditLogPolling_CL   // name depends on connector
| where TimeGenerated > datetime(<exposure_start>) and hashed_token_s == "<base64 sha256 of token>"
| summarize n=count(), actions=make_set(action_s) by actor_s, actor_ip_s
```

**SPL**
```spl
index=github sourcetype="github:enterprise:audit" hashed_token="<base64 sha256 of token>"
| stats count values(action) as actions by actor actor_ip
```

**ES|QL**
```esql
FROM logs-github.audit-*
| WHERE @timestamp >= "<exposure_start>" AND github.hashed_token == "<base64 sha256 of token>"
| STATS n = COUNT(*), actions = VALUES(event.action) BY user.name, source.ip
```

## 5. Where else does the secret appear? (use partial value or fingerprint, never full secret)

**KQL**
```kql
search in (Syslog, AppTraces, ContainerLogV2) "<first8chars>"
| where TimeGenerated > ago(90d)
| summarize n=count(), first=min(TimeGenerated) by $table, Computer
```

**SPL**
```spl
index=* TERM("<first8chars>") earliest=-90d | stats count min(_time) as first by index sourcetype host source
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 90 days AND message LIKE "*<first8chars>*"
| STATS n = COUNT(*), first = MIN(@timestamp) BY data_stream.dataset, host.name
```
Searching for a secret in the SIEM can itself expose it (search history, saved jobs). Use a prefix of
≤ 8 characters, delete the search job afterward, and ask the SIEM admin whether search terms are logged.
