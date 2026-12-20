# AWS security services API reference

Checked: 2026-12. All endpoints below were confirmed in the official AWS API references (linked).
In practice prefer the **AWS CLI** or an AWS MCP server; this page exists so an agent can call the APIs from a host
with only Python (`scripts/aws_security_api.py`) and so reviewers know what each call does.

## Auth
- **Signature Version 4** on every request (`Authorization: AWS4-HMAC-SHA256 ...`, `X-Amz-Date`,
  `X-Amz-Security-Token` for temporary credentials). Docs: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html
- Credentials: environment variables `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`; get them from
  SSO/profile with `aws configure export-credentials --profile soc-read --format env`. Prefer short-lived role
  credentials. Never long-lived user keys for the agent.
- Regional endpoints: `https://<service>.<region>.amazonaws.com` (GovCloud `*.us-gov-west-1.amazonaws.com`, China
  `*.amazonaws.com.cn`). IAM is global: `https://iam.amazonaws.com` (signing region `us-east-1`).

## Read endpoints
| Use case | Call | HTTP | Limits | Doc |
|---|---|---|---|---|
| Security Hub findings (ASFF) | `GetFindings` | `POST /findings` JSON `{Filters, MaxResults, NextToken, SortCriteria}` | MaxResults ≤ 100 | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html |
| Security Hub findings (OCSF, v2) | `GetFindingsV2` | `POST /findingsv2` JSON `{Filters: {CompositeFilters, CompositeOperator}, MaxResults, NextToken, Scopes, SortCriteria}` | MaxResults ≤ 100; IAM action `securityhub:GetFindings` | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindingsV2.html |
| GuardDuty detectors | `ListDetectors` | `GET /detector` | | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListDetectors.html |
| GuardDuty finding IDs | `ListFindings` | `POST /detector/{DetectorId}/findings` JSON `{findingCriteria: {criterion}, maxResults, nextToken, sortCriteria}` | maxResults ≤ 50; `updatedAt` epoch ms | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ListFindings.html |
| GuardDuty finding details | `GetFindings` | `POST /detector/{DetectorId}/findings/get` JSON `{findingIds}` | ≤ 50 IDs | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetFindings.html |
| CloudTrail event history | `LookupEvents` | `POST /` JSON 1.1, `X-Amz-Target: com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents` `{LookupAttributes, StartTime, EndTime, MaxResults, NextToken}` | 1 attribute, MaxResults ≤ 50, ~2 TPS per account/region, 90 days, management events | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html |
| CloudTrail Lake | `StartQuery` / `DescribeQuery` / `GetQueryResults` | JSON 1.1 targets on the same endpoint | billed per GB scanned | https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StartQuery.html |
| Access Analyzer findings | `ListFindingsV2` | `POST /findingv2` JSON `{analyzerArn, filter, maxResults, nextToken, sort}` | IAM action `access-analyzer:ListFindings` | https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ListFindingsV2.html |
| Detective | `SearchGraph` / `GetInvestigation` etc. | REST | `TODO-verify` operation set for your use; use console or CLI | https://docs.aws.amazon.com/detective/latest/APIReference/Welcome.html |

### curl (SigV4 built into curl ≥ 7.75)
```bash
curl -s --aws-sigv4 "aws:amz:${AWS_REGION}:guardduty" --user "${AWS_ACCESS_KEY_ID}:${AWS_SECRET_ACCESS_KEY}" \
  -H "x-amz-security-token: ${AWS_SESSION_TOKEN}" \
  "https://guardduty.${AWS_REGION}.amazonaws.com/detector"

curl -s --aws-sigv4 "aws:amz:${AWS_REGION}:securityhub" --user "${AWS_ACCESS_KEY_ID}:${AWS_SECRET_ACCESS_KEY}" \
  -H "x-amz-security-token: ${AWS_SESSION_TOKEN}" -H 'Content-Type: application/json' \
  -d '{"Filters":{"SeverityLabel":[{"Value":"CRITICAL","Comparison":"EQUALS"}]},"MaxResults":50}' \
  "https://securityhub.${AWS_REGION}.amazonaws.com/findings"

curl -s --aws-sigv4 "aws:amz:${AWS_REGION}:cloudtrail" --user "${AWS_ACCESS_KEY_ID}:${AWS_SECRET_ACCESS_KEY}" \
  -H "x-amz-security-token: ${AWS_SESSION_TOKEN}" -H 'Content-Type: application/x-amz-json-1.1' \
  -H 'X-Amz-Target: com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents' \
  -d '{"LookupAttributes":[{"AttributeKey":"AccessKeyId","AttributeValue":"AKIAEXAMPLE"}],"MaxResults":50}' \
  "https://cloudtrail.${AWS_REGION}.amazonaws.com/"
```

## Response endpoints (separate response role)
| Action | Tier | Call | Doc |
|---|---|---|---|
| Deactivate access key | C | IAM `UpdateAccessKey` (`Status=Inactive`), query API `POST https://iam.amazonaws.com/` `Action=UpdateAccessKey&Version=2010-05-08` | https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccessKey.html |
| Deny-all a user | C | IAM `AttachUserPolicy` with `arn:aws:iam::aws:policy/AWSDenyAll` | https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachUserPolicy.html |
| Revoke role sessions | C | IAM `PutRolePolicy` with deny on `aws:TokenIssueTime` | https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html |
| Isolate EC2 | C | EC2 `ModifyInstanceAttribute` (`GroupId.N`) | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceAttribute.html |
| Forensic snapshot | R* | EC2 `CreateSnapshot` | https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSnapshot.html |
| Block public S3 | C | S3 `PutPublicAccessBlock` | https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutPublicAccessBlock.html |
| Update Security Hub finding | R* | `BatchUpdateFindings` (`PATCH /findings/batchupdate`) | https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_BatchUpdateFindings.html |
| Archive GuardDuty finding | R* | `ArchiveFindings` (`POST /detector/{id}/findings/archive`) | https://docs.aws.amazon.com/guardduty/latest/APIReference/API_ArchiveFindings.html |
| Delete user / key / resource | D | `DeleteUser`, `DeleteAccessKey`, `TerminateInstances`... | never automated |
The script implements only `disable-key` (UpdateAccessKey), gated by `--execute --confirm <key id>`.

## Pagination and throttling
- `NextToken` / `nextToken` on every list call above; loop until absent.
- Throttling: HTTP 400 `ThrottlingException` (JSON 1.1 services) or 429; back off exponentially (the script retries
  429/5xx and 400 with "Throttl" in the body). LookupEvents is the tightest (~2 TPS).

## Permissions
Read: `securityhub:GetFindings`, `guardduty:ListDetectors`, `guardduty:ListFindings`, `guardduty:GetFindings`,
`cloudtrail:LookupEvents`, `cloudtrail:StartQuery`, `cloudtrail:DescribeQuery`, `cloudtrail:GetQueryResults`,
`access-analyzer:ListFindings`, `access-analyzer:ListAnalyzers`. Response: see the table, in a separate role.
