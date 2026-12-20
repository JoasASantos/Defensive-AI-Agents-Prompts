# Graylog Information Model (GIM) → OCSF / ECS (main fields)

GIM fields come from Illuminate parsing and GIM-aligned pipelines. Custom inputs can differ: verify with
`list_fields`.

| Concept | Graylog (GIM) | OCSF | ECS |
|---|---|---|---|
| Event time | `timestamp` | `time` | `@timestamp` |
| Sending host | `source` | `device.hostname` | `host.name` / `observer.hostname` |
| Raw message | `message` | `raw_data` | `message` / `event.original` |
| Stream(s) | `streams` | `metadata.log_name` (approx.) | `data_stream.dataset` (approx.) |
| Event code | `event_code` | `metadata.event_code` | `event.code` |
| Event category | `gl2_event_category` / `event_action` | `category_name` / `activity_name` | `event.category` / `event.action` |
| Outcome | `event_outcome` | `status` | `event.outcome` |
| User | `user_name` | `user.name` / `actor.user.name` | `user.name` |
| Target user | `target_user_name` | `user.name` (target) | `user.target.name` |
| User domain | `user_domain` | `user.domain` | `user.domain` |
| Source IP / port | `source_ip` / `source_port` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` |
| Destination IP / port | `destination_ip` / `destination_port` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` |
| Host (subject) | `host_hostname` | `device.hostname` | `host.hostname` |
| Process name / path | `process_name` / `process_path` | `process.name` / `process.file.path` | `process.name` / `process.executable` |
| Command line | `process_command_line` | `process.cmd_line` | `process.command_line` |
| Parent process | `process_parent_name` | `process.parent_process.name` | `process.parent.name` |
| File hash | `hash_sha256` | `file.hashes[].value` | `file.hash.sha256` |
| HTTP status | `http_response_code` | `http_response.code` | `http.response.status_code` |
| URL | `http_url` | `http_request.url.url_string` | `url.full` |
| User agent | `user_agent` | `http_request.user_agent` | `user_agent.original` |
| DNS query | `query_request` | `query.hostname` | `dns.question.name` |
| Logon type | `vendor_logon_type` (Windows) | `logon_type_id` | `winlog.logon.type` |
