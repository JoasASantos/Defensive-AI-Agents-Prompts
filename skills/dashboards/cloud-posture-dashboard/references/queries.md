# Cloud posture dashboard: query pack

> **Validate field names against your schema before use.** Examples assume findings ingested as
> `CspmFindings_CL` (Sentinel; or `SecurityRecommendation`/`SecurityAlert` for Defender for Cloud),
> `index=cspm` (Splunk; Security Hub ASFF via the AWS add-on uses `sourcetype=aws:securityhub:finding`),
> and `logs-cspm*` / `security_solution-*` (Elastic). Inventory: `CloudInventory_CL`, `index=cloud_inventory`,
> `logs-cloud_inventory*`. Run §0 and adapt names. Dashboard variables replace literal filters.

## 0. Schema, scope and tag coverage
**KQL**
```kusto
CspmFindings_CL | where TimeGenerated > ago(2d) | getschema
CloudInventory_CL | where TimeGenerated > ago(2d)
| summarize resources=dcount(resource_id_s), with_owner=dcountif(resource_id_s, isnotempty(tag_owner_s)),
            accounts=dcount(account_id_s) by provider_s
| extend owner_tag_pct = round(100.0*with_owner/resources,1)
```
**SPL**
```spl
index=cloud_inventory earliest=-2d | stats dc(resource_id) AS resources dc(eval(if(isnotnull(tag_owner),resource_id,null()))) AS with_owner dc(account_id) AS accounts by provider
| eval owner_tag_pct=round(100*with_owner/resources,1)
```
**ES|QL**
```esql
FROM logs-cloud_inventory* | WHERE @timestamp > NOW() - 2 days
| STATS resources = COUNT_DISTINCT(resource.id), accounts = COUNT_DISTINCT(cloud.account.id) BY cloud.provider
```

## 1. Posture score per account (CP-04, CP-05)
Score = passed / evaluated for one benchmark.
**KQL**
```kusto
CspmFindings_CL | where TimeGenerated > ago(1d) and benchmark_s == "{benchmark}"
| summarize arg_max(TimeGenerated, status_s) by resource_id_s, rule_id_s, account_id_s, provider_s
| summarize n=count(), passed=countif(status_s == "PASSED") by account_id_s, provider_s
| extend score = round(100.0*passed/n,1)
```
**SPL**
```spl
index=cspm earliest=-1d benchmark="$benchmark$" | stats latest(status) AS status by resource_id rule_id account_id provider
| stats count AS n count(eval(status="PASSED")) AS passed by account_id provider | eval score=round(100*passed/n,1)
```
**ES|QL**
```esql
FROM logs-cspm* | WHERE @timestamp > NOW() - 1 day AND rule.benchmark.name == "CIS AWS Foundations"
| STATS n = COUNT(*), passed = SUM(CASE(result.evaluation == "passed", 1, 0)) BY cloud.account.id, cloud.provider
| EVAL score = ROUND(100.0 * passed / n, 1)
```
(Elastic CSPM: `logs-cloud_security_posture.findings_latest-*` already holds latest state.)

## 2. Admin ports open to the internet (CP-03)
**KQL**
```kusto
CloudInventory_CL | where resource_type_s in ("aws_security_group_rule","azure_nsg_rule","gcp_firewall_rule")
| where direction_s == "ingress" and action_s == "allow" and source_cidr_s in ("0.0.0.0/0","::/0","*","Internet")
| where port_from_d <= 22 and port_to_d >= 22 or port_from_d <= 3389 and port_to_d >= 3389
   or port_from_d in (1433,3306,5432,27017,6379,9200)
| summarize rules=count() by account_id_s, env=tostring(tag_env_s)
```
**SPL**
```spl
index=cloud_inventory resource_type IN ("aws_security_group_rule","azure_nsg_rule","gcp_firewall_rule") direction=ingress action=allow source_cidr IN ("0.0.0.0/0","::/0","*","Internet")
| where (port_from<=22 AND port_to>=22) OR (port_from<=3389 AND port_to>=3389) OR port_from IN (1433,3306,5432,27017,6379,9200)
| stats count AS rules by account_id tag_env
```
**ES|QL**
```esql
FROM logs-cloud_inventory* | WHERE network.direction == "ingress" AND rule.action == "allow"
  AND source.cidr IN ("0.0.0.0/0", "::/0")
  AND ((port_from <= 22 AND port_to >= 22) OR (port_from <= 3389 AND port_to >= 3389))
| STATS rules = COUNT(*) BY cloud.account.id, labels.env
```
Port ranges like `0-65535` match; that is intended.

## 3. Public storage with sensitive data (CP-02)
**KQL** `CloudInventory_CL | where resource_type_s in ("s3_bucket","storage_container","gcs_bucket") and is_public_b == true and tag_data_class_s in ("confidential","restricted","pii") | summarize count() by account_id_s`
**SPL** `index=cloud_inventory resource_type IN ("s3_bucket","storage_container","gcs_bucket") is_public=true tag_data_class IN ("confidential","restricted","pii") | stats count by account_id`
**ES|QL** `FROM logs-cloud_inventory* | WHERE resource.type IN ("s3_bucket", "storage_container", "gcs_bucket") AND resource.public == true AND labels.data_class IN ("confidential", "restricted", "pii") | STATS c = COUNT(*) BY cloud.account.id`
If DSPM/Macie/Purview classification exists, use it instead of tags.

## 4. Toxic combinations (computed join; prefer native issues) (CP-01, CP-12)
**KQL**
```kusto
let exposed = CloudInventory_CL | where is_public_b == true | distinct resource_id_s;
let exploitable = VulnFindings_CL | where state_s != "fixed" and (kev_b == true or epss_d >= 0.1) | distinct resource_id_s;
let privileged = CloudInventory_CL | where attached_role_admin_b == true | distinct resource_id_s;
let sensitive = CloudInventory_CL | where tag_data_class_s in ("confidential","restricted","pii") | distinct resource_id_s;
union (exposed | extend f="exposed"), (exploitable | extend f="exploitable"),
      (privileged | extend f="privileged"), (sensitive | extend f="sensitive")
| summarize factors=make_set(f) by resource_id_s
| where array_length(factors) >= 2 and set_has_element(factors,"exposed")
```
**SPL**
```spl
(index=cloud_inventory is_public=true) OR (index=vuln state!="fixed" (kev=true OR epss>=0.1)) OR (index=cloud_inventory attached_role_admin=true) OR (index=cloud_inventory tag_data_class IN ("confidential","restricted","pii"))
| eval f=case(is_public="true","exposed", index="vuln","exploitable", attached_role_admin="true","privileged", true(),"sensitive")
| stats values(f) AS factors dc(f) AS nf by resource_id | where nf>=2 AND mvfind(factors,"exposed")>=0
```
**ES|QL**: build a per-resource latest index (transform) with boolean flags, then
`FROM cloud-resource-flags | EVAL nf = exposed::integer + exploitable::integer + privileged::integer + sensitive::integer | WHERE exposed AND nf >= 2`.

## 5. SLA and time-to-resolve (CP-06, CP-07)
Same pattern as the vulnerability pack: `sla_d = case(critical 7, high 30, medium 90)`, `ttr_d = resolved_at - first_seen`,
`within = ttr_d <= sla_d`; aggregate `n`, `within`, median, P90 by owner.
**KQL** `... | summarize n=count(), within=countif(ttr_d<=sla_d), p50=percentile(ttr_d,50), p90=percentile(ttr_d,90) by tag_owner_s`
**SPL** `... | stats count AS n count(eval(ttr_d<=sla_d)) AS within median(ttr_d) AS p50 perc90(ttr_d) AS p90 by tag_owner`
**ES|QL** `... | STATS n = COUNT(*), within = SUM(CASE(ttr_d <= sla_d, 1, 0)), p50 = MEDIAN(ttr_d), p90 = PERCENTILE(ttr_d, 90) BY labels.owner`

## 6. IaC drift (CP-11, CP-14)
Write calls on resources tagged as IaC-managed by a principal other than the pipeline role(s).
**KQL (AWS CloudTrail in Sentinel)**
```kusto
let pipeline = dynamic(["arn:aws:iam::<acct>:role/terraform-ci"]);
AWSCloudTrail | where TimeGenerated > ago(7d) and ReadOnly == false
| where EventName !startswith "Get" and EventName !startswith "List" and EventName !startswith "Describe"
| where not(SessionIssuerArn in (pipeline))
| join kind=inner (CloudInventory_CL | where tag_managed_by_s in ("terraform","pulumi","cloudformation","bicep") | project resource_id_s) on $left.RequestParameters has $right.resource_id_s
| summarize events=count() by RecipientAccountId, UserIdentityArn, EventName
```
**SPL**
```spl
index=aws sourcetype=aws:cloudtrail readOnly=false NOT userIdentity.sessionContext.sessionIssuer.arn IN ("arn:aws:iam::*:role/terraform-ci")
| lookup iac_managed_resources resource_id AS requestParameters.bucketName OUTPUT managed_by | where isnotnull(managed_by)
| stats count by recipientAccountId userIdentity.arn eventName
```
**ES|QL**
```esql
FROM logs-aws.cloudtrail* | WHERE @timestamp > NOW() - 7 days AND aws.cloudtrail.read_only == false
  AND NOT aws.cloudtrail.user_identity.session_context.session_issuer.arn LIKE "*terraform-ci*"
| STATS events = COUNT(*) BY cloud.account.id, aws.cloudtrail.user_identity.arn, event.action
```
Azure: `AzureActivity` with `OperationNameValue endswith "/write"` and `Caller` not the pipeline SPN.
GCP: `cloudaudit.googleapis.com/activity` with `protoPayload.authenticationInfo.principalEmail` not the CI SA.
Join-by-substring is approximate; prefer the CNAPP's drift feature or Terraform plan diffs when available.

## Performance
Use the CSPM "latest" table/index; snapshot daily scores into a summary table for 90-day trends.
