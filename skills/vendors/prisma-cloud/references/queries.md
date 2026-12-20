# Prisma Cloud RQL cookbook

RQL (Resource Query Language) has four main query types:

| Type | Starts with | API |
|---|---|---|
| Config (assets) | `config from cloud.resource where ...` | `POST /search/config` |
| Audit events | `event from cloud.audit_logs where ...` | `POST /search/event` |
| Network flows | `network from vpc.flow_record where ...` | `POST /search` |
| IAM (CIEM) | `config from iam where ...` | IAM query API (`TODO-verify` path) |

Essentials:
- Config: filter on `cloud.type` (`aws`, `azure`, `gcp`, `oci`, `alibaba_cloud`), `cloud.account`, `cloud.region`,
  `api.name` (the collector API, for example `aws-ec2-describe-instances`), then `json.rule = <JSON path condition>`
  over the resource JSON. Operators: `=`, `!=`, `contains`, `does not contain`, `exists`, `does not exist`,
  `is empty`, `is not empty`, `any start with`, `IN (...)`, `and`, `or`, `not`. Arrays: `[*]`, `[?any(...)]`.
- Joins: `config from cloud.resource where api.name = 'X' as X; config from cloud.resource where api.name = 'Y' as Y; filter '$.X.id == $.Y.instanceId'; show X;`
- Events: fields `operation`, `user`, `ip`, `crud` (`create`, `read`, `update`, `delete`), `json.rule` over the raw
  event (for example `$.userIdentity.type`), `cloud.account`, `cloud.service`, `alert.id`. `anomaly.type` for UEBA.
- Network: `dest.publicnetwork IN ( 'Internet IPs', 'Suspicious IPs' )`, `src.resource IN ( resource where role = 'Database' )`,
  `bytes > N`, `dest.port IN (22, 3389)`, `protocol = 'TCP'`.
- **The time range is a separate API parameter** (`timeRange`), not part of the RQL string.
- `api.name` values and JSON paths below are the commonly documented ones; confirm with RQL autocomplete in the
  Investigate page (or the docs MCP `search_prisma_docs`) before relying on a zero-result query.

## Config (assets / posture)

| # | Question | RQL |
|---|---|---|
| C1 | Public S3 buckets | `config from cloud.resource where cloud.type = 'aws' AND api.name = 'aws-s3api-get-bucket-acl' AND json.rule = "acl.grants[?any(grantee equals AllUsers)] exists"` |
| C2 | EC2 instances with a public IP | `config from cloud.resource where api.name = 'aws-ec2-describe-instances' AND json.rule = publicIpAddress exists` |
| C3 | Security groups open to the internet on SSH/RDP | `config from cloud.resource where api.name = 'aws-ec2-describe-security-groups' AND json.rule = "ipPermissions[?any(ipRanges[*] contains 0.0.0.0/0 and (toPort == 22 or toPort == 3389))] exists"` |
| C4 | One resource by ID or name (incident pivot) | `config from cloud.resource where cloud.type = 'aws' AND json.rule = instanceId equals "i-0abc123def4567890"` |
| C5 | IAM users with console access and no MFA | `config from cloud.resource where api.name = 'aws-iam-get-credential-report' AND json.rule = "password_enabled equals true and mfa_active is false"` |
| C6 | Azure storage accounts allowing public blob access | `config from cloud.resource where cloud.type = 'azure' AND api.name = 'azure-storage-account-list' AND json.rule = properties.allowBlobPublicAccess is true` |
| C7 | GCP firewall rules allowing 0.0.0.0/0 | `config from cloud.resource where cloud.type = 'gcp' AND api.name = 'gcloud-compute-firewall-rules-list' AND json.rule = "sourceRanges[*] contains 0.0.0.0/0 and disabled is false"` |

## Audit events (investigation)

| # | Question | RQL |
|---|---|---|
| E1 | Everything one principal did (scope a compromise) | `event from cloud.audit_logs where user = 'arn:aws:iam::123456789012:user/alice'` |
| E2 | New access keys or login profiles | `event from cloud.audit_logs where operation IN ( 'CreateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile' )` |
| E3 | Logging tampering | `event from cloud.audit_logs where operation IN ( 'StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors', 'DeleteFlowLogs' )` |
| E4 | Root account activity | `event from cloud.audit_logs where cloud.type = 'aws' AND json.rule = $.userIdentity.type = 'Root'` |
| E5 | Activity from one IP | `event from cloud.audit_logs where ip = '203.0.113.10'` |
| E6 | Policy / role privilege changes | `event from cloud.audit_logs where operation IN ( 'AttachUserPolicy', 'AttachRolePolicy', 'PutUserPolicy', 'PutRolePolicy', 'CreatePolicyVersion', 'UpdateAssumeRolePolicy' )` |
| E7 | Failed console logins | `event from cloud.audit_logs where operation = 'ConsoleLogin' AND json.rule = $.responseElements.ConsoleLogin = 'Failure'` |
| E8 | Azure role assignment writes | `event from cloud.audit_logs where cloud.type = 'azure' AND operation = 'Microsoft.Authorization/roleAssignments/write'` (`TODO-verify` operation naming in your tenant) |

## Network (flow logs)

| # | Question | RQL |
|---|---|---|
| N1 | Instances talking to suspicious IPs | `network from vpc.flow_record where dest.publicnetwork IN ( 'Suspicious IPs' ) and bytes > 0` |
| N2 | Internet traffic reaching SSH/RDP | `network from vpc.flow_record where source.publicnetwork IN ( 'Internet IPs' ) and dest.port IN ( 22, 3389 ) and bytes > 0` |
| N3 | Large outbound transfers from databases (exfil hunt) | `network from vpc.flow_record where src.resource IN ( resource where role = 'Database' ) and dest.publicnetwork IN ( 'Internet IPs' ) and bytes > 100000000` |

## IAM (CIEM)

| # | Question | RQL |
|---|---|---|
| I1 | Who can read a given bucket | `config from iam where dest.cloud.type = 'AWS' AND dest.cloud.resource.name = 'my-bucket' AND action.name = 's3:GetObject'` |
| I2 | Which identities can create access keys | `config from iam where action.name = 'iam:CreateAccessKey'` |
| I3 | Effective permissions of one role | `config from iam where source.cloud.resource.id = 'arn:aws:iam::123456789012:role/app'` (`TODO-verify` field) |

## Alerts API filters (not RQL)

| Question | `prisma_cloud_api.py` |
|---|---|
| Open critical/high alerts, last 24 h | `alerts --since 24h --severity critical high` |
| Alerts on one resource | `alerts --since 30d --status open resolved --resource-id <id>` |
| Anomaly / audit_event alerts this week | `alerts --since 7d --policy-type audit_event` |
