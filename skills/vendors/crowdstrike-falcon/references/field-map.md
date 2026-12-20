# Falcon fields to OCSF / ECS (main fields)

Falcon sensor event fields (NG-SIEM / Event Search) and Alerts API fields, mapped to the neutral names the core
skills use. Check names against your tenant; third-party data in NG-SIEM is parsed to its own schema.

## Endpoint telemetry (sensor events)

| Falcon field | OCSF | ECS | Notes |
|---|---|---|---|
| `@timestamp` / `timestamp` | `time` | `@timestamp` | LogScale stores epoch ms |
| `#event_simpleName` | `activity_name` / `class_name` | `event.action` | e.g. `ProcessRollup2` = process start |
| `aid` | `device.uid` | `host.id` | Falcon agent ID |
| `cid` | `metadata.tenant_uid` | `organization.id` | Customer ID |
| `ComputerName` | `device.hostname` | `host.name` | |
| `event_platform` | `device.os.name` | `host.os.family` | `Win`, `Mac`, `Lin` |
| `UserName` / `UserSid` | `actor.user.name` / `actor.user.uid` | `user.name` / `user.id` | |
| `TargetProcessId` | `process.uid` | `process.entity_id` | Falcon process ID, unique per host boot; not the OS PID |
| `RawProcessId` | `process.pid` | `process.pid` | OS PID |
| `ParentProcessId` | `process.parent_process.uid` | `process.parent.entity_id` | |
| `ImageFileName` | `process.file.path` | `process.executable` | |
| `FileName` | `process.file.name` | `process.name` | On ProcessRollup2 |
| `CommandLine` | `process.cmd_line` | `process.command_line` | |
| `ParentBaseFileName` | `process.parent_process.file.name` | `process.parent.name` | |
| `SHA256HashData` / `MD5HashData` | `process.file.hashes[sha256/md5]` | `process.hash.sha256` / `.md5` | |
| `ContextProcessId` | `actor.process.uid` | `process.entity_id` (actor) | Process that caused a network/file/registry event |
| `RemoteAddressIP4` / `RemotePort` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` | NetworkConnectIP4 |
| `LocalAddressIP4` / `LocalPort` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` | |
| `DomainName` | `query.hostname` | `dns.question.name` | DnsRequest |
| `TargetFileName` | `file.path` | `file.path` | File write events |
| `RegObjectName` / `RegValueName` | `reg_key.path` / `reg_value.name` | `registry.path` / `registry.value` | |
| `LogonType` | `logon_type_id` | `winlog.logon.type` | UserLogon |

## Alerts (Alerts API v2)

| Falcon field | OCSF (Detection Finding) | ECS | Notes |
|---|---|---|---|
| `composite_id` | `finding_info.uid` | `event.id` | Pass unchanged to update calls |
| `severity` (1–100) / `severity_name` | `severity_id` / `severity` | `event.severity` | ≥ 70 high, ≥ 90 critical (`TODO-verify` banding) |
| `status` | `status` | `kibana.alert.workflow_status` | `new`, `in_progress`, `closed`, `reopened` |
| `tactic_id` / `technique_id` | `finding_info.attacks[].tactic.uid` / `.technique.uid` | `threat.tactic.id` / `threat.technique.id` | |
| `device.device_id` / `device.hostname` | `device.uid` / `device.hostname` | `host.id` / `host.name` | |
| `cmdline`, `filename`, `sha256` | `process.cmd_line`, `process.file.name`, `process.file.hashes` | `process.command_line`, `process.name`, `process.hash.sha256` | Triggering process |
| `parent_details.cmdline` | `process.parent_process.cmd_line` | `process.parent.command_line` | |
| `created_timestamp` | `time` | `@timestamp` | ISO 8601 UTC |

## Hosts (Hosts API)

| Falcon field | OCSF | ECS |
|---|---|---|
| `device_id` | `device.uid` | `host.id` |
| `hostname` | `device.hostname` | `host.name` |
| `local_ip` / `external_ip` | `device.ip` | `host.ip` |
| `os_version` / `platform_name` | `device.os.version` / `device.os.name` | `host.os.version` / `host.os.platform` |
| `last_seen` / `first_seen` | `device.last_seen_time` / `device.first_seen_time` | — |
| `status` (`normal`, `contained`, `containment_pending`, `lift_containment_pending`) | `device.is_compliant` (n/a) / custom | — |
| `agent_version` | `device.agent_list[].version` | `agent.version` |
