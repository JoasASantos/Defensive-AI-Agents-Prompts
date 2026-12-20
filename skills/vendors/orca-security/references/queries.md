# Orca Security query cookbook

Orca has two ways to ask questions:

1. **Discovery (natural language)** through MCP `discovery_search(search_phrase)`. Returns up to 10 results and an
   `app_url` to open the full result in Orca. Each call consumes Orca AI credits. This is the agent's main path.
2. **Orca query language ("Sonar" / Discovery query builder)** in the console. Structure:
   `<Model> with <Condition>`, where conditions can traverse related objects
   (for example `AwsEc2Instance with Ec2EbsVolumes with Encrypted = false`, from Orca's automation datasheet).
   The UI query builder generates it; model and field names below are `TODO-verify` in your tenant's builder.

Prefer `get_*` tools whenever you already have an alert ID, asset ID, asset name or SHA-256: they are exact and
free of AI credits.

## Exact tools (no credits)

| # | Question | Tool call |
|---|---|---|
| T1 | Full alert with context | `get_alert(alert_id="orca-1234567")` |
| T2 | Attack path behind an alert | `get_alert_attack_path_data(alert_id=...)` |
| T3 | The asset an alert is about | `get_asset_by_alert_id(alert_id=...)` |
| T4 | Find an asset by name | `get_asset_by_name(asset_name="prod-db-01", model_type=..., name_match_limit=5)` (`model_type` values `TODO-verify`) |
| T5 | Where else is this malware | `get_assets_with_similar_malware(sha256=...)`, `get_alerts_with_similar_malware(alert_id=..., asset_unique_id=...)` |
| T6 | Same leaked secret elsewhere | `get_other_secret_occurrences(alert_id=..., secret_hash=...)` |
| T7 | Effective AWS permissions on a resource | `get_aws_effective_permissions_policy_on_asset(asset_arn="arn:aws:...")` |
| T8 | Which repo / Terraform created it (owner) | `get_code_origin(asset_id=...)`, `get_terraform_chain(asset_id=...)` |
| T9 | Similar alerts of the same type | `get_alerts_with_similar_alert_type(alert_id=..., alert_type=...)` |

## Discovery phrases (`discovery_search`)

| # | Question | Phrase |
|---|---|---|
| D1 | Internet-facing VMs with critical exploitable CVEs | `internet facing virtual machines with critical vulnerabilities that have a known exploit` |
| D2 | Who is exposed to one CVE | `assets vulnerable to CVE-2024-3400` |
| D3 | Public storage with sensitive data | `publicly accessible storage buckets containing sensitive data` |
| D4 | IAM users without MFA that have admin | `IAM users with administrator permissions and no MFA` |
| D5 | Old access keys | `access keys older than 90 days that were used in the last 30 days` |
| D6 | Malware on workloads | `assets with malware detected` |
| D7 | Lateral movement risk | `assets with lateral movement risk to crown jewels` |
| D8 | Exposed Kubernetes | `Kubernetes clusters with a publicly accessible API server` |
| D9 | Privileged containers | `pods running privileged containers` |
| D10 | Open critical alerts this week | `open critical alerts created in the last 7 days` |
| D11 | Secrets on hosts | `virtual machines with exposed secrets or private keys` |

Record the exact phrase and the returned `app_url` in `evidence` so others can reproduce the result.

## Query language examples (console; `TODO-verify` names)

| # | Question | Query |
|---|---|---|
| Q1 | EC2 instances with unencrypted EBS volumes | `AwsEc2Instance with Ec2EbsVolumes with Encrypted = false` |
| Q2 | Running EC2 instances (asset sweep) | `AwsEc2Instance with State = "running"` |
| Q3 | Lambda whose role has an admin managed policy | `AwsLambdaFunction with FunctionRole.ManagedPolicy with PolicyStatements with ...` (complete the condition in the builder) |
