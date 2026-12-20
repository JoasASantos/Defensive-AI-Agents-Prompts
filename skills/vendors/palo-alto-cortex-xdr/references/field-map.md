# Cortex XDR (`xdr_data`) → OCSF / ECS field map (main fields)

Check names against your tenant schema. Fields marked `*` are commonly seen but unconfirmed for every version.

| Cortex XQL field | OCSF | ECS | Notes |
|---|---|---|---|
| `_time` | `time` | `@timestamp` | Event time (epoch ms in API results) |
| `agent_hostname` | `device.hostname` | `host.name` | |
| `agent_id` | `device.uid` | `agent.id` | Same as `endpoint_id` in the API |
| `agent_os_type`* | `device.os.name` | `host.os.type` | |
| `event_type` / `event_sub_type` | `class_uid` / `activity_id` | `event.category` / `event.action` | `ENUM.PROCESS` + `ENUM.PROCESS_START` → Process Activity / Launch |
| `actor_effective_username` | `actor.user.name` | `user.name` | |
| `causality_actor_process_image_name` | `actor.process.parent_process...` (chain root) | `process.group_leader.name`* | Causality group owner (CGO) |
| `actor_process_image_name` | `actor.process.name` | `process.parent.name` (for launches) | Process performing the action |
| `actor_process_command_line` | `actor.process.cmd_line` | `process.parent.command_line` | |
| `actor_process_image_sha256` | `actor.process.file.hashes[sha256]` | `process.parent.hash.sha256` | |
| `actor_process_instance_id`* | `actor.process.uid` | `process.parent.entity_id` | Unique process ID (PIDs are reused) |
| `action_process_image_name` | `process.name` | `process.name` | Launched child process |
| `action_process_image_path` | `process.file.path` | `process.executable` | |
| `action_process_image_command_line` | `process.cmd_line` | `process.command_line` | |
| `action_process_image_sha256` | `process.file.hashes[sha256]` | `process.hash.sha256` | |
| `action_file_path` / `action_file_name` | `file.path` / `file.name` | `file.path` / `file.name` | |
| `action_file_sha256` | `file.hashes[sha256]` | `file.hash.sha256` | |
| `action_registry_key_name` | `reg_key.path` | `registry.key` / `registry.path` | |
| `action_registry_value_name` / `action_registry_data` | `reg_value.name` / `reg_value.data` | `registry.value` / `registry.data.strings` | |
| `action_local_ip` / `action_local_port` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` | Outbound connections |
| `action_remote_ip` / `action_remote_port` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` | |
| `dst_action_external_hostname` / `action_external_hostname` | `dst_endpoint.hostname` | `destination.domain` | SNI or HTTP host when available |
| `action_upload` / `action_download`* | `traffic.bytes_out` / `bytes_in` | `source.bytes` / `destination.bytes` | |
| `dns_query_name` | `query.hostname` | `dns.question.name` | |
| `action_evtlog_event_id` | `metadata.event_code` | `event.code` | Windows event log |

## API objects

| API field (`get_alerts` / `get_incidents` / `get_endpoint`) | OCSF | ECS |
|---|---|---|
| `alert_id`, `incident_id` | `finding_info.uid` | `event.id` / `kibana.alert.uuid`-like |
| `severity` | `severity` | `event.severity` |
| `detection_timestamp` | `time` | `@timestamp` |
| `host_name`, `host_ip` | `device.hostname`, `device.ip` | `host.name`, `host.ip` |
| `mitre_tactic_id_and_name`, `mitre_technique_id_and_name` | `attacks[].tactic/technique` | `threat.tactic`, `threat.technique` |
| `endpoint_id`, `endpoint_name`, `endpoint_status`, `is_isolated` | `device.uid`, `device.name`, ... | `agent.id`, `host.name`, ... |
