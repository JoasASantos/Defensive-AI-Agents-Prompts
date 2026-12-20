# Toxic combinations, dimension tests and attack paths

Use with SKILL.md steps 5–7. Every test below is a **check to run against inventory/IAM data**, not a
conclusion to assume. Record `true | false | unknown` and the evidence for each.

## 1. Dimension tests per cloud

### E: Exposure (reachable from the internet or anonymous principals)
| Cloud | Test |
|---|---|
| AWS | Instance/ENI has public IP **and** an attached security group allows `0.0.0.0/0` or `::/0` on a listening port; NACL does not deny; subnet route table has `0.0.0.0/0 → igw-*` |
| AWS | S3 bucket policy `Principal: "*"` without restrictive `Condition` (`aws:SourceVpce`, `aws:PrincipalOrgID`, `aws:SourceIp`), or ACL grants `AllUsers`/`AuthenticatedUsers`, **and** Block Public Access off at bucket and account level |
| AWS | Public EBS/RDS snapshot, public AMI, Lambda function URL `AuthType: NONE`, API Gateway without authorizer, public ECR repo policy, OpenSearch domain with open access policy |
| Azure | NIC/VM public IP + NSG inbound rule from `Internet`/`*`/`0.0.0.0/0`; no Azure Firewall/NVA in path |
| Azure | Storage account `allowBlobPublicAccess=true` and container access level `Blob`/`Container`; SAS tokens with long expiry found in code/config; `publicNetworkAccess=Enabled` with no firewall rules on PaaS (SQL, Key Vault, Cosmos DB) |
| GCP | VM external IP + VPC firewall ingress from `0.0.0.0/0` on target tags/SAs matching the VM |
| GCP | IAM binding with `allUsers` or `allAuthenticatedUsers` on bucket/function/Cloud Run service; `publicAccessPrevention` not enforced |
| Any | Kubernetes API server endpoint public without authorized networks; managed DB with public endpoint |

### V: Vulnerability (usable for initial access or escalation)
- CVE on the internet-facing service with CISA KEV listing, EPSS ≥ 0.1, or public exploit; CNAPP reachability
  says package is loaded.
- AWS IMDSv1 allowed (`HttpTokens: optional`) on an instance running a web app (SSRF → role credentials, T1552.005).
- Unauthenticated management interfaces (Kubernetes dashboard, Jupyter, Elasticsearch, Redis, Docker API 2375).
- Default or embedded credentials; secrets in instance user-data, Lambda env vars, App Settings, container env.
- End-of-life runtime / OS image.

### P: Privilege (identity on the resource can escalate or reach crown jewels)
| Cloud | Examples of privileged permissions (effective, after SCP/permission boundary/deny) |
|---|---|
| AWS | `*:*`; `iam:*`; `iam:PassRole` + `ec2:RunInstances`/`lambda:CreateFunction`/`glue:CreateDevEndpoint`; `iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`, `iam:CreateAccessKey` on other users; `sts:AssumeRole` into admin roles; `secretsmanager:GetSecretValue` on `*`; `kms:Decrypt` on `*`; `ssm:SendCommand` on `*` |
| Azure | `Owner`, `Contributor`, `User Access Administrator`, `Role Based Access Control Administrator` at management group / subscription; `Microsoft.Authorization/roleAssignments/write`; `Microsoft.Compute/virtualMachines/runCommand/action`; Key Vault data-plane `get`/`list` on secrets; managed identity with Entra directory roles or Graph app permissions (`RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`) |
| GCP | `roles/owner`, `roles/editor`, `roles/iam.securityAdmin`, `roles/resourcemanager.organizationAdmin`; `iam.serviceAccounts.actAs`, `iam.serviceAccounts.getAccessToken`, `iam.serviceAccountKeys.create` on privileged SAs; `setIamPolicy` on project/folder; default compute SA with Editor + `cloud-platform` scope |

### D: Data
- Classification tag/label ∈ {confidential, restricted, pci, phi, pii, secret} or DSPM classifier hits.
- Data stores: object storage, managed DBs, data warehouses, snapshots/backups, secrets stores, key stores,
  log archives that contain PII, CI/CD artifact stores holding credentials.
- A resource **with read access** to such a store counts as D on the chain, not on itself.

## 2. Toxic-combination catalog (most common, highest first)

| ID | Combination | Typical path | Priority |
|---|---|---|---|
| TC-01 | E + V + P | Public web VM with KEV CVE → instance role with `iam:PassRole`/admin | P1 |
| TC-02 | E + V + D | Public app with SSRF + IMDSv1 → role reads customer bucket | P1 |
| TC-03 | E + D | Public bucket/blob/object with sensitive data, or public DB snapshot | P1 (P0 if anonymous reads in logs) |
| TC-04 | E + P | Public function/VM with admin-equivalent identity, even without known CVE | P1 |
| TC-05 | Secret exposed + P | Access key in user-data/env var/public repo for privileged identity | P1 (check use) |
| TC-06 | P + no MFA | Human IAM user/admin with console access and no MFA, or root with access keys | P1 |
| TC-07 | E on management port | SSH/RDP/WinRM/K8s API/etcd/DB ports open to internet | P2 (P1 if V) |
| TC-08 | Logging gap + crown jewel | No audit/data-event logging on sensitive store | P2 |
| TC-09 | Cross-account trust to unknown account | Role trust policy allows external account without `sts:ExternalId`, or `Principal: "*"` | P1 if role is privileged |
| TC-10 | Lateral P | Non-prod identity can assume prod role / shared SA key across envs | P2 |

## 3. Attack-path reasoning rules
1. Write each hop as `<node> --(<relation>, evidence)--> <node>`. Relations: `reachable_from_internet`,
   `runs_as`, `can_assume`, `can_pass`, `can_read`, `can_write_policy`, `has_secret_for`.
2. Use **effective** permissions: apply SCPs/Organization policies, permission boundaries, explicit denies,
   resource policies and conditions (`aws:SourceVpc`, `aws:PrincipalOrgID`, Azure conditions, IAM Conditions).
3. Stop at 4 hops or when the target is a crown jewel/admin. Paths > 4 hops are P2 unless every hop is
   high-confidence.
4. Prefer the **cheapest cut**: the single control change that breaks the most paths (often IMDSv2, removing a
   wildcard `PassRole`, or enabling account-level public-access prevention).
5. Attackers chain posture findings with identity compromise: if the path starts with a human identity,
   note it for `identity-compromise-investigation` / `iam-access-review`.

## 4. Conceptual CIS Benchmark mapping

CIS control numbers change between benchmark versions. Map by **control intent** and cite the benchmark
version your tool reports; do not invent numbers.

| Control intent | AWS Foundations area | Azure Foundations area | GCP Foundations area |
|---|---|---|---|
| Root/global admin protected (MFA, no keys) | Identity and Access Management | Identity (Entra ID) | Identity and Access Management |
| No long-lived / unused credentials | IAM (key rotation, unused credentials) | Identity | IAM (SA keys) |
| Audit logging enabled, centralized, protected | Logging (CloudTrail, multi-region, log file validation) | Logging and Monitoring (Activity Log export, diagnostic settings) | Logging and Monitoring (audit logs, sinks) |
| Monitoring/alerting on risky changes | Monitoring (metric filters/alarms) | Logging and Monitoring (activity log alerts) | Logging and Monitoring (log metrics) |
| No management ports open to world | Networking (SG/NACL) | Networking (NSG) | Networking (firewall rules) |
| Storage private and encrypted | Storage (S3 Block Public Access, encryption) | Storage Accounts | Cloud Storage |
| Databases private and encrypted | Storage (RDS) | Database Services | Cloud SQL |
| Default network/SA hygiene | Networking (default SG) | — | Networking (default network), IAM (default SA) |
| Key management | KMS rotation | Key Vault | Cloud KMS |
