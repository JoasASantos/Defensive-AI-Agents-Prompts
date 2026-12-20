# Cisco Secure Endpoint → OCSF / ECS field map (main fields)

Field names from API v1 event and computer objects; check against a live response (`TODO-verify` nested paths).

| Secure Endpoint | OCSF | ECS |
|---|---|---|
| `computer.hostname` / computer `hostname` | `device.hostname` | `host.name` |
| `connector_guid` | `device.uid` | `host.id` / `agent.id` |
| computer `operating_system` | `device.os.name` | `host.os.full` |
| computer `internal_ips[]` / `external_ip` | `device.ip` | `host.ip` |
| computer `connector_version` | `device.agent_list[].version` | `agent.version` |
| computer `isolation.status` (`TODO-verify`) | n/a (custom) | `host.isolated` (custom) |
| event `id` | `metadata.uid` | `event.id` |
| event `date` / `timestamp` | `time` | `@timestamp` |
| event `event_type` / `event_type_id` | `finding_info.title` / `type_uid` (approx.) | `event.action` / `event.code` |
| event `severity` | `severity` | `event.severity` |
| event `detection` | `malware[].name` | `threat.indicator.name` / `rule.name` |
| `file.file_name` | `file.name` | `file.name` |
| `file.file_path` | `file.path` | `file.path` |
| `file.identity.sha256` | `file.hashes[sha256]` | `file.hash.sha256` |
| `file.parent.file_name` / `file.parent.identity.sha256` | `process.parent_process.file.name` / hashes | `process.parent.name` / `process.parent.hash.sha256` |
| `file.disposition` (Clean / Malicious / Unknown) | `file.reputation` | no exact field; `threat.indicator.confidence` (approx.) |
| `network_info.remote_ip` / `remote_port` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` |
| `network_info.local_ip` / `local_port` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` |
| `network_info.dirty_url` | `url.url_string` | `url.full` |
| `computer.user` / `scan.user` (`TODO-verify`) | `actor.user.name` | `user.name` |
| `group_guids[]` | `device.groups[].uid` | `host.group` (custom) |
| XDR incident `id` / `status` / `severity` | `finding_info.uid` / `status` / `severity` | `event.id` / `event.outcome` (approx.) / `event.severity` |
