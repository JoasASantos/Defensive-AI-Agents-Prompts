# Fleet / osquery field map (main fields)

| Fleet API / osquery column | OCSF | ECS |
|---|---|---|
| host `id` | `device.uid` (Fleet ID) | `host.id` (custom source) |
| host `uuid` | `device.uid_alt` | `host.id` |
| host `hostname` (FQDN) | `device.hostname` | `host.hostname` |
| host `display_name` | `device.name` | `host.name` |
| host `hardware_serial` | `device.hw_info.serial_number` | `host.serial_number` (custom) |
| host `platform` / `os_version` | `device.os.type` / `device.os.version` | `host.os.platform` / `host.os.version` |
| host `primary_ip` | `device.ip` | `host.ip` |
| host `primary_mac` | `device.mac` | `host.mac` |
| host `seen_time` | `device.last_seen_time` | `event.ingested` (agent check-in) |
| host `osquery_version` | `device.agent_list[].version` (TODO-verify) | `agent.version` |
| host `fleet_id` / `team_id` | `device.groups` | `host.labels` / `tags` |
| end user email (`end_users`, device mapping) | `device.owner.email_addr` | `user.email` |
| `processes.pid` | `process.pid` | `process.pid` |
| `processes.parent` | `process.parent_process.pid` | `process.parent.pid` |
| `processes.name` | `process.name` | `process.name` |
| `processes.path` | `process.file.path` | `process.executable` |
| `processes.cmdline` | `process.cmd_line` | `process.command_line` |
| `processes.uid` | `process.user.uid` | `user.id` |
| `processes.start_time` (epoch s) | `process.created_time` | `process.start` |
| `hash.sha256` | `file.hashes[sha256]` | `file.hash.sha256` |
| `file.path` / `file.size` / `file.mtime` | `file.path` / `file.size` / `file.modified_time` | `file.path` / `file.size` / `file.mtime` |
| `process_open_sockets.remote_address` / `remote_port` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` |
| `process_open_sockets.local_address` / `local_port` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` |
| `registry.key` / `name` / `data` | `reg_value.path` / `reg_value.name` / `reg_value.data` | `registry.key` / `registry.value` / `registry.data.strings` |
| `users.username` | `user.name` | `user.name` |
| software `name` / `version` | `package.name` / `package.version` | `package.name` / `package.version` |
| vulnerability `cve` | `vulnerabilities[].cve.uid` | `vulnerability.id` |
| vulnerability `cvss_score` | `vulnerabilities[].cve.cvss[].base_score` | `vulnerability.score.base` |
| vulnerability `epss_probability` | `vulnerabilities[].cve.epss.score` | `vulnerability.epss` (custom) |
| vulnerability `cisa_known_exploit` | `vulnerabilities[].kev[]` present | `vulnerability.kev` (custom) |
| policy `name` / `response` (pass/fail) | `compliance.control` / `compliance.status` | `rule.name` / `event.outcome` |
| activity `type`, `actor_email`, `created_at` | `activity_name`, `actor.user.email_addr`, `time` | `event.action`, `user.email`, `@timestamp` |
