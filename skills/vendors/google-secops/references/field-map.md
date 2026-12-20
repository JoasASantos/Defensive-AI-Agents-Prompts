# Google SecOps UDM to OCSF / ECS (main fields)

| Concept | UDM field | OCSF | ECS |
|---|---|---|---|
| Event time | `metadata.event_timestamp` | `time` | `@timestamp` |
| Event type | `metadata.event_type` | `class_uid` / `activity_id` | `event.category` / `event.type` |
| Vendor event ID | `metadata.product_event_type` | `metadata.event_code` | `event.code` |
| Log type / source | `metadata.log_type`, `metadata.product_name`, `metadata.vendor_name` | `metadata.product.name` / `vendor_name` | `event.dataset`, `observer.product` |
| Source host | `principal.hostname` | `src_endpoint.hostname` / `device.hostname` | `host.name` / `source.domain` |
| Source IP | `principal.ip` | `src_endpoint.ip` | `source.ip` |
| Destination IP | `target.ip` | `dst_endpoint.ip` | `destination.ip` |
| Destination port | `target.port` | `dst_endpoint.port` | `destination.port` |
| Actor user | `principal.user.userid` | `actor.user.name` | `user.name` |
| Target user | `target.user.userid` | `user.name` (auth events) | `user.target.name` |
| User email | `principal.user.email_addresses` | `actor.user.email_addr` | `user.email` |
| Process command line | `target.process.command_line` (launched) / `principal.process.command_line` (actor) | `process.cmd_line` | `process.command_line` |
| Process path | `target.process.file.full_path` | `process.file.path` | `process.executable` |
| Process PID | `target.process.pid` | `process.pid` | `process.pid` |
| Parent process | `principal.process.*` (in PROCESS_LAUNCH) | `process.parent_process.*` | `process.parent.*` |
| File hash | `target.file.sha256` / `target.process.file.sha256` | `file.hashes[].value` | `file.hash.sha256` / `process.hash.sha256` |
| DNS query | `network.dns.questions.name` | `query.hostname` | `dns.question.name` |
| URL | `target.url` | `url.url_string` | `url.full` |
| HTTP user agent | `network.http.user_agent` | `http_request.user_agent` | `user_agent.original` |
| Bytes out/in | `network.sent_bytes` / `network.received_bytes` | `traffic.bytes_out` / `bytes_in` | `source.bytes` / `destination.bytes` |
| Outcome | `security_result.action` (ALLOW/BLOCK) | `status` / `disposition` | `event.outcome` |
| Detection name | `security_result.rule_name` | `finding_info.title` | `rule.name` |
| Severity | `security_result.severity` | `severity` | `event.severity` |
| Geo | `principal.ip_geo_artifact.location.country_or_region` | `src_endpoint.location.country` | `source.geo.country_iso_code` |
