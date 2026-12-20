# Remediation snippets (IaC-friendly)

Each entry gives: the **property to change**, an **IaC fragment** (Terraform shown; translate to Bicep,
CloudFormation, Pulumi or Config Connector as needed), an **emergency CLI** (tier C: needs approval and a change
record when run against production), a **preventive guardrail**, and the **blast radius**.
Fix the module/template, not only the deployed resource, or the finding drifts back on next apply.
Attribute names follow common provider versions; confirm against the provider version you pin.

## AWS

### S3 bucket publicly readable
- IaC:
  ```hcl
  resource "aws_s3_bucket_public_access_block" "this" {
    bucket                  = aws_s3_bucket.this.id
    block_public_acls       = true
    block_public_policy     = true
    ignore_public_acls      = true
    restrict_public_buckets = true
  }
  ```
- Emergency CLI: `aws s3api put-public-access-block --bucket <b> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`
- Guardrail: account-level `aws_s3_account_public_access_block`; SCP denying `s3:PutAccountPublicAccessBlock` changes outside the platform role.
- Blast radius: breaks anonymous consumers (static sites, public datasets). Serve public content through a CDN with origin access control instead.

### Security group allows 0.0.0.0/0 on management ports
- IaC: replace `cidr_blocks = ["0.0.0.0/0"]` with a bastion SG reference or a corporate prefix list; prefer SSM Session Manager and remove port 22/3389 rules entirely.
- Emergency CLI: `aws ec2 revoke-security-group-ingress --group-id <sg> --protocol tcp --port 22 --cidr 0.0.0.0/0`
- Guardrail: AWS Config managed rule for restricted SSH/common ports with auto-notification; Firewall Manager SG policy.
- Blast radius: admins who SSH directly lose access; confirm SSM agent/bastion path first.

### IMDSv1 allowed
- IaC: `metadata_options { http_tokens = "required"  http_put_response_hop_limit = 1 }` (hop limit 2 for containers on the host that need IMDS).
- Emergency CLI: `aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required`
- Guardrail: SCP condition `ec2:MetadataHttpTokens` = `required` on `ec2:RunInstances`; account default `aws ec2 modify-instance-metadata-defaults --http-tokens required`.
- Blast radius: old SDKs/agents that only speak IMDSv1 fail to get credentials; test on one instance.

### IAM user with active access key > 90 days / root access keys
- IaC: remove `aws_iam_access_key` resources; move workloads to roles (instance profile, IRSA, OIDC federation for CI).
- Emergency CLI (tier C): `aws iam update-access-key --user-name <u> --access-key-id <AKIA…> --status Inactive` (deactivate first, delete only after 7–14 days of no breakage: delete is tier D).
- Guardrail: SCP denying `iam:CreateAccessKey` except for a break-glass path; alert on `CreateAccessKey`.
- Blast radius: any script using the key stops. Check last-used service/region first (credential report).

### Role trust policy allows any principal / external account without ExternalId
- IaC: restrict `Principal` to specific account/role ARNs; add `Condition { StringEquals = { "sts:ExternalId" = "<id>" } }` for third parties; `aws:PrincipalOrgID` for intra-org.
- Guardrail: IAM Access Analyzer external-access findings routed to this triage.

### CloudTrail not multi-region / no log file validation / not centralized
- IaC: `is_multi_region_trail = true`, `enable_log_file_validation = true`, `is_organization_trail = true`, S3 destination in a log-archive account with Object Lock.
- Guardrail: SCP denying `cloudtrail:StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors` outside the security role.

## Azure

### Storage account allows public blob access
- IaC (azurerm): `allow_nested_items_to_be_public = false` (older providers: `allow_blob_public_access`), `public_network_access_enabled = false` where private endpoints exist, `min_tls_version = "TLS1_2"`, `shared_access_key_enabled = false` when apps use Entra auth.
- Emergency CLI: `az storage account update -n <acct> -g <rg> --allow-blob-public-access false`
- Guardrail: Azure Policy built-in "Storage account public access should be disallowed" with `Deny` effect at management group.
- Blast radius: anonymous blob consumers and SAS-key-dependent apps.

### NSG inbound from Internet on 22/3389
- IaC: remove the rule; use Azure Bastion or JIT VM access; restrict `source_address_prefix` to corporate ranges.
- Emergency CLI: `az network nsg rule delete -g <rg> --nsg-name <nsg> -n <rule>` (tier C; export the rule first: `az network nsg rule show … > rule-backup.json`).
- Guardrail: Azure Policy "Management ports should be closed on your virtual machines" (Deny or DeployIfNotExists).

### Key Vault without purge protection / public network access
- IaC: `purge_protection_enabled = true`, `public_network_access_enabled = false`, RBAC authorization model, private endpoint.
- Blast radius: purge protection is irreversible once enabled; plan naming of vaults accordingly.

### Standing Owner/Contributor at subscription scope
- Fix in identity governance: convert to eligible PIM assignments with approval and MFA; see `iam-access-review`.

### Activity Log / diagnostic settings not exported
- IaC: `azurerm_monitor_diagnostic_setting` on subscription (Administrative, Security, Policy categories) to central Log Analytics workspace; Entra sign-in/audit logs to the same workspace.
- Guardrail: Azure Policy DeployIfNotExists for diagnostic settings.

## GCP

### Bucket readable by allUsers / allAuthenticatedUsers
- IaC: remove member `allUsers`/`allAuthenticatedUsers` from `google_storage_bucket_iam_*`; set `public_access_prevention = "enforced"` and `uniform_bucket_level_access = true` on `google_storage_bucket`.
- Emergency CLI: `gcloud storage buckets update gs://<b> --public-access-prevention`
- Guardrail: org policy constraints `storage.publicAccessPrevention` and `iam.allowedPolicyMemberDomains` (domain-restricted sharing).

### Service account user-managed keys
- IaC: remove `google_service_account_key`; use Workload Identity Federation (CI) or attached SAs.
- Emergency CLI (tier C): `gcloud iam service-accounts keys disable <key-id> --iam-account <sa>` (delete later: tier D).
- Guardrail: org policy `iam.disableServiceAccountKeyCreation` (and `iam.disableServiceAccountKeyUpload`).

### Default compute SA with Editor / `cloud-platform` scope
- IaC: dedicated SA per workload with least-privilege roles; `service_account { email = google_service_account.app.email  scopes = ["cloud-platform"] }` is fine **only** when the SA itself is least-privilege.
- Guardrail: org policy `iam.automaticIamGrantsForDefaultServiceAccounts` enforced.

### Firewall rule 0.0.0.0/0 to 22/3389
- IaC: restrict `source_ranges` to IAP range `35.235.240.0/20` and use IAP TCP forwarding.
- Emergency CLI: `gcloud compute firewall-rules update <rule> --disabled` (tier C; reversible).

### Audit logs: Data Access not enabled on sensitive services
- IaC: `google_project_iam_audit_config` / `google_organization_iam_audit_config` with `DATA_READ`, `DATA_WRITE` for `storage.googleapis.com`, `secretmanager.googleapis.com`, BigQuery.
- Blast radius: log volume and cost increase; scope to sensitive projects first.
