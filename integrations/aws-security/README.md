# AWS security services integration pack

Status: `mcp-official` (AWS-published servers in `awslabs/mcp`, the managed AWS MCP Server, and the Security Hub MCP App)

## Products covered
- **AWS Security Hub** (CSPM v1 ASFF findings and Security Hub v2 OCSF findings / exposure findings)
- **Amazon GuardDuty** (threat detection findings, Extended Threat Detection attack sequences)
- **AWS CloudTrail** (event history `LookupEvents`, CloudTrail Lake SQL)
- **IAM Access Analyzer** (external, unused and internal access findings)
- **Amazon Detective** (behaviour graph; console and API, no MCP tools confirmed)
- IAM and general AWS APIs used for containment (access keys, deny policies, security groups, snapshots)

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| AWS MCP Server (managed, successor of AWS API MCP) via `mcp-proxy-for-aws` | official | https://docs.aws.amazon.com/agent-toolkit/latest/userguide/getting-started-aws-mcp-server.html ; endpoint `https://aws-mcp.us-east-1.api.aws/mcp` | stdio proxy → remote HTTP | Local AWS credential chain (SigV4) or OAuth | 2026-12 |
| CloudTrail MCP Server `awslabs.cloudtrail-mcp-server` | official | https://github.com/awslabs/mcp/tree/main/src/cloudtrail-mcp-server | stdio (uvx / Docker) | AWS credential chain (`AWS_PROFILE`) | 2026-12 |
| Well-Architected Security MCP Server `awslabs.well-architected-security-mcp-server` | official | https://github.com/awslabs/mcp/tree/main/src/well-architected-security-mcp-server | stdio (uvx) | AWS credential chain | 2026-12 |
| IAM MCP Server `awslabs.iam-mcp-server` | official | https://github.com/awslabs/mcp/tree/main/src/iam-mcp-server | stdio (uvx), `--readonly` flag | AWS credential chain | 2026-12 |
| AWS API MCP Server `awslabs.aws-api-mcp-server` | official, **superseded** by the AWS MCP Server | https://github.com/awslabs/mcp/tree/main/src/aws-api-mcp-server | stdio / streamable-http | AWS credential chain | 2026-12 |
| Security Hub MCP App (preview) | official | https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-v2-mcp-app.html (`.mcpb` bundle for Claude Desktop) | local stdio | AWS credential chain | 2026-12 |

`awslabs/mcp` repository: ~10k stars, active (last push 2026-12). AWS notes that servers are moving to the
**Agent Toolkit for AWS**; pin versions (`mcp-proxy-for-aws@<version>`, `awslabs.cloudtrail-mcp-server@<version>`)
instead of `@latest`.

### Tool names (copied from each server's README / source)
- **CloudTrail:** `lookup_events`, `lake_query`, `list_event_data_stores`, `get_query_status`, `get_query_results`.
- **Well-Architected Security:** `CheckSecurityServices`, `GetSecurityFindings` (Security Hub, GuardDuty, Inspector),
  `GetStoredSecurityContext`, `CheckStorageEncryption`, `CheckNetworkSecurity`, `ListServicesInRegion`
  (README also mentions `GetResourceComplianceStatus`, `ExploreAwsResources`, `AnalyzeSecurityPosture`; these
  were not found as registered tools in `server.py`: `TODO-verify` with `tools/list`).
- **IAM:** read: `list_users`, `get_user`, `list_roles`, `list_groups`, `get_group`, `list_policies`,
  `simulate_principal_policy`, `get_user_policy`, `list_user_policies`, `get_role_policy`, `list_role_policies`;
  write: `create_user`, `delete_user`, `create_role`, `create_group`, `delete_group`, `add_user_to_group`,
  `remove_user_from_group`, `attach_group_policy`, `detach_group_policy`, `attach_user_policy`,
  `detach_user_policy`, `create_access_key`, `delete_access_key`, `put_user_policy`, `delete_user_policy`,
  `put_role_policy`, `delete_role_policy`.
- **AWS MCP Server (managed):** `aws___call_aws`, `aws___run_script`, `aws___search_documentation`,
  `aws___read_documentation`, `aws___retrieve_skill`, `aws___list_regions`, `aws___get_regional_availability`,
  `aws___get_presigned_url`, `aws___get_tasks` (from the migration guide in `awslabs/mcp`).
- **AWS API MCP Server (legacy):** `call_aws`, `suggest_aws_commands`, `get_execution_plan` (experimental).
- **Security Hub MCP App:** `top_exposures`, `finding_detail`, `finding_overview`, `correlated_finding_detail`,
  `attack_path`, `network_path`, `recommendation`, `resource_detail`, `diagnose_connector`,
  `assess_connector_readiness`, `get_connector_setup_instructions` (all read-only).

GuardDuty and Detective have no dedicated MCP server; reach them through `aws___call_aws` / `call_aws`
(`aws guardduty list-findings`, `aws detective ...`) or `scripts/aws_security_api.py`.

## Setup

### Claude Code
```bash
# Read-only CloudTrail
claude mcp add cloudtrail --env AWS_PROFILE=${AWS_SOC_READ_PROFILE} --env AWS_REGION=${AWS_REGION} \
  -- uvx awslabs.cloudtrail-mcp-server@latest
# Security posture (Security Hub, GuardDuty, Inspector, Access Analyzer status)
claude mcp add aws-wa-security --env AWS_PROFILE=${AWS_SOC_READ_PROFILE} --env AWS_REGION=${AWS_REGION} \
  -- uvx awslabs.well-architected-security-mcp-server@latest
# IAM in read-only mode
claude mcp add aws-iam --env AWS_PROFILE=${AWS_SOC_READ_PROFILE} -- uvx awslabs.iam-mcp-server@latest --readonly
# Managed AWS MCP Server, read-only proxy flag
claude mcp add aws-mcp -- uvx mcp-proxy-for-aws@1.6.3 https://aws-mcp.us-east-1.api.aws/mcp \
  --metadata AWS_REGION=${AWS_REGION} --read-only
```
Replace `@latest` with a pinned version in production. Project `.mcp.json`: see `mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "cloudtrail": { "type": "local", "command": ["uvx", "awslabs.cloudtrail-mcp-server@latest"],
                    "environment": { "AWS_PROFILE": "{env:AWS_SOC_READ_PROFILE}", "AWS_REGION": "{env:AWS_REGION}" } },
    "aws-iam":    { "type": "local", "command": ["uvx", "awslabs.iam-mcp-server@latest", "--readonly"],
                    "environment": { "AWS_PROFILE": "{env:AWS_SOC_READ_PROFILE}" } },
    "aws-mcp":    { "type": "local", "command": ["uvx", "mcp-proxy-for-aws@1.6.3", "https://aws-mcp.us-east-1.api.aws/mcp",
                    "--metadata", "AWS_REGION=us-east-1", "--read-only"] }
  }
}
```

### Codex (`~/.codex/config.toml`)
```toml
[mcp_servers.cloudtrail]
command = "uvx"
args = ["awslabs.cloudtrail-mcp-server@latest"]
env = { AWS_PROFILE = "soc-read", AWS_REGION = "us-east-1" }

[mcp_servers.aws-iam]
command = "uvx"
args = ["awslabs.iam-mcp-server@latest", "--readonly"]
env = { AWS_PROFILE = "soc-read" }

[mcp_servers.aws-mcp]
command = "uvx"
args = ["mcp-proxy-for-aws@1.6.3", "https://aws-mcp.us-east-1.api.aws/mcp", "--metadata", "AWS_REGION=us-east-1", "--read-only"]
```

## Least privilege
- **Read profile (`soc-read`, tiers R/E):** AWS managed `SecurityAudit` + `AWSSecurityHubReadOnlyAccess` +
  `AmazonGuardDutyReadOnlyAccess` + `AmazonDetectiveInvestigatorAccess` (Detective read; check it fits) + the
  CloudTrail actions listed by the CloudTrail server (`cloudtrail:LookupEvents`, `ListEventDataStores`,
  `GetEventDataStore`, `StartQuery`, `DescribeQuery`, `GetQueryResults`) + `access-analyzer:List*/Get*`.
  Use the delegated-administrator account for organization-wide Security Hub / GuardDuty views.
  Note: `cloudtrail:StartQuery` runs CloudTrail Lake queries that are **billed per GB scanned**.
- **Response role (`soc-respond`, tier C), assumed on demand with MFA:** `iam:UpdateAccessKey`,
  `iam:PutUserPolicy`/`iam:AttachUserPolicy` (to attach `AWSDenyAll` / a revoke-sessions policy),
  `iam:PutRolePolicy` (revoke older sessions), `ec2:ModifyInstanceAttribute` / `ec2:ModifyNetworkInterfaceAttribute`
  (isolation security group), `ec2:CreateSnapshot` (R*), `s3:PutPublicAccessBlock`,
  `securityhub:BatchUpdateFindings` and `guardduty:ArchiveFindings` (R* status updates).
- **Never** give the agent `iam:Delete*`, `ec2:TerminateInstances` or `s3:DeleteBucket` (tier D) by default.
- With the managed AWS MCP Server, restrict with IAM condition keys (see AWS "IAM policies for AWS MCP") and the
  proxy `--read-only` flag; with the legacy API server use `READ_OPERATIONS_ONLY=true`.

## Capability map

| Capability | Tier | MCP tool / API / manual | Notes |
|---|---|---|---|
| `cloud.audit_logs` | R | `lookup_events`; `lake_query` + `get_query_results`; API `LookupEvents` | Event history = 90 days of management events, one lookup attribute per call |
| `siem.search` | R | `lake_query` (CloudTrail Lake, Trino SQL) | `siem_dialect: sql` |
| `cspm.findings` | R | `GetSecurityFindings`; Security Hub App `top_exposures`; API `GetFindings` / `GetFindingsV2` | |
| `siem.get_alert` | R | `GetSecurityFindings`; API GuardDuty `GetFindings` | GuardDuty finding = alert |
| `siem.update_alert` | R* | `aws___call_aws` (`securityhub batch-update-findings`, `guardduty archive-findings`) | Workflow status / note only |
| `cloud.inventory` | R | `aws___call_aws` / `call_aws`; Security Hub App `resource_detail`; AWS Config | |
| `cloud.iam_policies` | R | `get_role_policy`, `list_role_policies`, `simulate_principal_policy`; Access Analyzer `ListFindingsV2` | |
| `idp.get_user` (IAM users) | R | `get_user`, `list_user_policies` | For IAM Identity Center use the IdP pack |
| `vuln.findings` | R | `GetSecurityFindings` (Inspector) | |
| `cloud.disable_key` | C | `aws___call_aws` (`iam update-access-key --status Inactive`); script `disable-key` | IAM server has only `delete_access_key` (tier D): do not use it to contain |
| `cloud.quarantine_resource` | C | `aws___call_aws` (deny policy, isolation SG, public access block); IAM `put_user_policy` / `put_role_policy` | |
| `idp.revoke_sessions` (IAM roles) | C | `put_role_policy` with `aws:TokenIssueTime` deny (console "Revoke active sessions") | |
| `cloud.snapshot` | R* | `aws___call_aws` (`ec2 create-snapshot`) | Tag with case ID |
| `cloud.delete_resource` | D | not mapped | Always human, named approver |

## Tier C/D actions exposed by these servers (gate or deny)
- **IAM server (without `--readonly`):** all write tools listed above. `delete_user`, `delete_access_key`,
  `delete_group`, `delete_user_policy`, `delete_role_policy` are tier **D**; the rest are tier C. Run with
  `--readonly` for the SOC read profile.
- **AWS MCP Server / AWS API MCP Server:** `aws___call_aws`, `aws___run_script`, `call_aws` can execute **any**
  API the credentials allow. Use a read-only role, the `--read-only` proxy flag (or `READ_OPERATIONS_ONLY=true`),
  and keep response credentials in a separate server entry that requires approval.
- **CloudTrail, Well-Architected Security, Security Hub MCP App:** read-only (Lake queries cost money).
- Claude Code example: `"permissions": {"deny": ["mcp__aws-iam__delete_user", "mcp__aws-iam__delete_access_key"]}`.

## Gotchas
- **Regional:** GuardDuty detectors, Security Hub (unless cross-region aggregation is on) and CloudTrail event
  history are per region. Loop over regions or use the aggregation region; say which regions were checked.
- **CloudTrail `LookupEvents`:** 2 requests/second per account per region, max 50 events per page, management events
  only, 90 days. Data events (S3 object, Lambda invoke) need CloudTrail Lake, Athena or your SIEM.
- **CloudTrail delivery delay:** about 5 minutes (can be longer); absence of an event in the last minutes is not
  evidence.
- **GuardDuty:** `ListFindings` returns IDs only (max 50) → call `GetFindings`. Severity is numeric (1–10).
- **Security Hub:** v1 ASFF (`GetFindings`, max 100/page) vs v2 OCSF (`GetFindingsV2`). Check which your account uses.
- **Organizations:** run from the delegated administrator to see member accounts; otherwise results are partial.
- **Cost:** CloudTrail Lake and Detective are billed per data scanned/ingested.
