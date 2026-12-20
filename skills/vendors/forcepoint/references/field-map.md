# Forcepoint → OCSF / ECS (main fields)

OCSF class: DLP incidents → **Data Security Finding (2006)** (`TODO-verify` class availability in your OCSF version;
otherwise Detection Finding 2004). SSE web logs → HTTP Activity (4002); CASB / admin → API Activity (6003).

## DLP REST incident (`/dlp/rest/v1/incidents`)

| Forcepoint field | OCSF | ECS | Notes |
|---|---|---|---|
| `id` | `finding_info.uid` | `event.id` | unique with `partition_index` |
| `partition_index` | `unmapped.partition_index` | `forcepoint.partition_index` | needed for updates |
| `event_id` | `metadata.correlation_uid` | `event.reference` / `forcepoint.event_id` | links to the original transaction |
| `incident_time` / `event_time` | `time` / `finding_info.created_time` | `@timestamp` / `event.created` | Manager time zone: convert to UTC |
| `severity` | `severity` | `event.severity` (label in `event.severity_name`) | HIGH, MEDIUM, LOW |
| `action` | `disposition` / `action` | `event.action` | e.g. BLOCKED, PERMITTED, QUARANTINED |
| `status` | `status` | `event.outcome` context / `forcepoint.status` | NEW, IN_PROCESS, CLOSE, ESCALATED, FALSE_POSITIVE |
| `channel` | `src_endpoint.type` context / `unmapped.channel` | `network.protocol` / `forcepoint.channel` | e.g. ENDPOINT_REMOVABLE_MEDIA, email, web |
| `policies` | `finding_info.analytic.name` / `policy.name` | `rule.ruleset` | |
| `violation_triggers[].rule` / classifiers | `finding_info.analytic.uid` / `data_security.*` | `rule.name` | matched classifiers: summarize, never paste content |
| `source` (login, host, email) | `actor.user.name` / `actor.user.email_addr` / `device.hostname` | `user.name` / `user.email` / `host.name` | |
| `destination` | `dst_endpoint` / `email.to` / `url` | `destination.*` / `email.to.address` / `url.full` | channel-dependent |
| `endpoint_type` | `device.type` | `host.type` | e.g. LAPTOP |
| `file_name` | `file.name` | `file.name` | untrusted text |
| `transaction_size` | `file.size` | `file.size` | bytes |
| `maximum_matches` | `data_security.pattern_match` count (`unmapped.maximum_matches`) | `forcepoint.matches` | |
| `detected_by` / `analyzed_by` | `metadata.product.feature.name` | `observer.name` | Endpoint Agent, Protector, Policy Engine |
| `assigned_to` / `tag` | `unmapped.assignee` / `unmapped.tag` | `forcepoint.assigned_to` / `tags` | |

## SSE legacy / Insights records
| Forcepoint field | OCSF | ECS |
|---|---|---|
| `time` / `eventTime` | `time` | `@timestamp` |
| `email` / `user` | `actor.user.email_addr` | `user.email` |
| `application` | `api.service.name` / `http_request.url.hostname` | `cloud.service.name` / `url.domain` |
| `activity` / `action` | `activity_name` / `disposition` | `event.action` |
| `ipaddress` / `sourceip` | `src_endpoint.ip` | `source.ip` |
| `url` | `http_request.url.url_string` | `url.full` |
| `dlppattern` / `policy` | `policy.name` | `rule.name` |
| `useragent` | `http_request.user_agent` | `user_agent.original` |
SSE field names are `TODO-verify` per log type (sanitized display names in Insights, e.g. `nxd` → `requestid`).
