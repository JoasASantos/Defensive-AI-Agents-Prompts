# Splunk CIM field map (main fields → OCSF / ECS)

Splunk normalizes through the **Common Information Model (CIM)**. Fields below are CIM names (inside
`tstats` they carry the dataset prefix, e.g. `Authentication.user`, `Processes.process`, `All_Traffic.src`).
Raw sourcetypes may differ until the add-on (TA) maps them.

## Common / notable

| Splunk (CIM / ES) | OCSF | ECS |
|---|---|---|
| `_time` | `time` | `@timestamp` |
| `event_id` (notable) | `finding_info.uid` | `event.id` |
| `rule_name`, `search_name` | `finding_info.title` | `rule.name` |
| `urgency` / `severity` | `severity` | `event.severity` |
| `status_label`, `owner` | `status`, `assignee` | — |
| `annotations.mitre_attack.mitre_technique_id` | `attacks[].technique.uid` | `threat.technique.id` |
| `risk_object`, `risk_score` | `risk_score`, `resources[]` | `risk.calculated_score` |
| `dest`, `dest_ip`, `dest_port` | `dst_endpoint.hostname/ip/port` | `destination.address/ip/port` |
| `src`, `src_ip`, `src_port` | `src_endpoint.hostname/ip/port` | `source.address/ip/port` |
| `user`, `src_user` | `user.name`, `actor.user.name` | `user.name`, `source.user.name` |
| `action` | `activity_name` / `disposition` | `event.action` / `event.outcome` |

## Authentication data model

| CIM | OCSF | ECS |
|---|---|---|
| `user` | `user.name` | `user.name` |
| `src` | `src_endpoint.ip` | `source.ip` |
| `dest` | `dst_endpoint.hostname` | `destination.address` |
| `app` | `service.name` | `service.name` |
| `action` (success/failure) | `status` | `event.outcome` |
| `authentication_method` | `auth_protocol` / `auth_factors[]` | — |
| `signature` / `signature_id` | `status_detail` / `status_code` | `event.reason` / `event.code` |

## Endpoint.Processes

| CIM | OCSF | ECS |
|---|---|---|
| `dest` | `device.hostname` | `host.name` |
| `process_name`, `process_path` | `process.file.name`, `process.file.path` | `process.name`, `process.executable` |
| `process` | `process.cmd_line` | `process.command_line` |
| `process_id`, `parent_process_id` | `process.pid`, `process.parent_process.pid` | `process.pid`, `process.parent.pid` |
| `parent_process_name`, `parent_process` | `process.parent_process.name`, `.cmd_line` | `process.parent.name`, `process.parent.command_line` |
| `process_hash` | `process.file.hashes[]` | `process.hash.*` |
| `user` | `actor.user.name` | `user.name` |

## Network_Traffic / Web / Network_Resolution

| CIM | OCSF | ECS |
|---|---|---|
| `All_Traffic.src/dest/dest_port/transport` | `src_endpoint.ip`, `dst_endpoint.ip/port`, `connection_info.protocol_name` | `source.ip`, `destination.ip/port`, `network.transport` |
| `bytes_in`, `bytes_out` | `traffic.bytes_in/out` | `source.bytes`/`destination.bytes` |
| `Web.url`, `http_method`, `status`, `http_user_agent` | `http_request.url.url_string`, `.http_method`, `http_response.code`, `http_request.user_agent` | `url.full`, `http.request.method`, `http.response.status_code`, `user_agent.original` |
| `DNS.query`, `answer`, `reply_code` | `query.hostname`, `answers[].rdata`, `rcode` | `dns.question.name`, `dns.answers.data`, `dns.response_code` |

## Change (cloud / account changes)

| CIM | OCSF | ECS |
|---|---|---|
| `object`, `object_category` | `resources[].name/type` | — |
| `command` / `action` | `api.operation` | `event.action` |
| `user` / `src_user` | `actor.user.name` | `user.name` |
| `vendor_account`, `vendor_region` | `cloud.account.uid`, `cloud.region` | `cloud.account.id`, `cloud.region` |
