# Carbon Black Cloud → OCSF / ECS field map (main fields)

Check names against your tenant before use; alert v7 and process-search fields differ in places.

| Carbon Black Cloud | OCSF | ECS |
|---|---|---|
| `device_name` | `device.hostname` | `host.name` |
| `device_id` | `device.uid` | `host.id` |
| `device_os` / `os_version` | `device.os.name` / `device.os.version` | `host.os.type` / `host.os.version` |
| `device_external_ip` / `device_internal_ip` | `device.ip` | `host.ip` |
| `process_name` | `process.file.name` | `process.name` |
| `process_cmdline` | `process.cmd_line` | `process.command_line` |
| `process_pid` | `process.pid` | `process.pid` |
| `process_guid` | `process.uid` | `process.entity_id` |
| `process_hash` (sha256 / md5) | `process.file.hashes[]` | `process.hash.sha256` / `process.hash.md5` |
| `process_username` | `actor.user.name` | `user.name` |
| `process_start_time` | `process.created_time` | `process.start` |
| `parent_name` / `parent_guid` / `parent_pid` | `process.parent_process.file.name` / `.uid` / `.pid` | `process.parent.name` / `process.parent.entity_id` / `process.parent.pid` |
| `netconn_ipv4` / `netconn_port` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` |
| `netconn_domain` | `dst_endpoint.domain` | `destination.domain` |
| `filemod_name` | `file.path` | `file.path` |
| `regmod_name` | `reg_key.path` | `registry.path` |
| `modload_name` | `module.file.path` | `dll.path` |
| `crossproc_name` | `process.file.name` (target, Process Activity) | `Target.process.name` (Sysmon-style) |
| alert `id` | `finding_info.uid` | `event.id` |
| alert `severity` (1–10) | `severity_id` (map 1–3 low, 4–6 medium, 7–8 high, 9–10 critical) | `event.severity` |
| alert `type` / `reason` | `finding_info.types` / `finding_info.title` | `rule.category` / `rule.name` |
| alert `backend_timestamp` | `time` | `@timestamp` |
| alert `threat_id` | `finding_info.related_events_uid` | `threat.group.id` (approx.) |
| alert `attack_technique` / `attack_tactic` | `attacks[].technique.uid` / `attacks[].tactic.uid` | `threat.technique.id` / `threat.tactic.id` |
| device `quarantined` | `device.is_compliant` (approx.; no exact OCSF field) | `host.isolated` (custom) |
