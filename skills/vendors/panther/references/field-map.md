# Panther fields → OCSF / ECS (main fields)

Panther keeps each log type's native schema and adds standard `p_*` fields. Native fields map per source
(CloudTrail, Okta, …); the table lists the standard fields plus common native ones.

| Concept | Panther | OCSF | ECS |
|---|---|---|---|
| Event time | `p_event_time` | `time` | `@timestamp` |
| Ingest/parse time | `p_parse_time` | `metadata.processed_time` | `event.ingested` |
| Log type | `p_log_type` | `metadata.product.name` / `metadata.log_name` | `event.dataset` |
| Source label | `p_source_label` | `metadata.log_provider` | `event.module` / `observer.name` |
| Row ID | `p_row_id` | `metadata.uid` | `event.id` |
| All IPs in event | `p_any_ip_addresses` | `observables[type=IP]` | `related.ip` |
| All usernames | `p_any_usernames` | `observables[type=User Name]` | `related.user` |
| All emails | `p_any_emails` | `observables[type=Email]` | `related.user` (approx.) |
| All domains | `p_any_domain_names` | `observables[type=Hostname]` | `related.hosts` |
| All hashes | `p_any_sha256_hashes`, `p_any_md5_hashes`, `p_any_sha1_hashes` | `observables[type=Hash]` | `related.hash` |
| AWS ARNs / accounts | `p_any_aws_arns`, `p_any_aws_account_ids` | `cloud.account.uid`, `resources[].uid` | `cloud.account.id` |
| Alert ID | `p_alert_id` | `finding_info.uid` | `kibana.alert.uuid` (approx.) |
| Rule ID | `p_rule_id` | `finding_info.analytic.uid` | `rule.id` |
| Severity | `p_rule_severity` / alert `severity` | `severity` | `event.severity` |
| CloudTrail actor | `useridentity:arn` | `actor.user.uid` | `user.id` |
| CloudTrail action | `eventname` | `api.operation` | `event.action` |
| CloudTrail source IP | `sourceipaddress` | `src_endpoint.ip` | `source.ip` |
| Okta actor | `actor:alternateId` | `actor.user.email_addr` | `user.email` |
| Okta event | `eventtype` | `activity_name` | `event.action` |
| Okta client IP | `client:ipAddress` | `src_endpoint.ip` | `source.ip` |
| Okta outcome | `outcome:result` | `status` | `event.outcome` |
