# QRadar fields to OCSF / ECS (main fields)

Normalized Ariel fields first; custom event properties (CEPs) depend on DSMs and content packs.

| Concept | QRadar field | OCSF | ECS |
|---|---|---|---|
| Event start time | `starttime` (epoch ms) | `time` | `@timestamp` |
| Device time | `devicetime` | `metadata.original_time` | `event.created` |
| Event name | `QIDNAME(qid)` | `metadata.event_code` / `message` | `event.action` |
| Category | `CATEGORYNAME(category)` (low level), `CATEGORYNAME(highlevelcategory)` | `category_name` / `class_name` | `event.category` |
| Log source | `LOGSOURCENAME(logsourceid)`, `LOGSOURCETYPENAME(devicetype)` | `metadata.product.name` | `observer.name`, `event.dataset` |
| Source IP / port | `sourceip`, `sourceport` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` |
| Destination IP / port | `destinationip`, `destinationport` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` |
| Protocol | `PROTOCOLNAME(protocolid)` | `connection_info.protocol_name` | `network.transport` |
| User | `username` | `actor.user.name` / `user.name` | `user.name` |
| Host (Windows CEP) | `"Machine Identifier"` | `device.hostname` | `host.name` |
| Command line (CEP) | `"Process CommandLine"` | `process.cmd_line` | `process.command_line` |
| Process path (CEP) | `"Process Path"` | `process.file.path` | `process.executable` |
| Parent process (CEP) | `"Parent Process Path"` | `process.parent_process.file.path` | `process.parent.executable` |
| File hash (CEP) | `"File Hash"` / `"SHA256 Hash"` | `file.hashes[].value` | `file.hash.sha256` |
| Raw payload | `UTF8(payload)` | `raw_data` | `event.original` |
| Severity / credibility / relevance | `severity`, `credibility`, `relevance` (events); `magnitude` (offense) | `severity_id` | `event.severity` |
| Flow bytes | `sourcebytes`, `destinationbytes` | `traffic.bytes_out` / `bytes_in` | `source.bytes` / `destination.bytes` |
| Application (flows) | `APPLICATIONNAME(applicationid)` | `app_name` | `network.application` |

## Offense object (REST `/api/siem/offenses`)
| Offense field | OCSF (Detection Finding) | ECS |
|---|---|---|
| `id` | `finding_info.uid` | `event.id` |
| `description` | `finding_info.title` | `rule.name` / `message` |
| `start_time`, `last_updated_time` | `finding_info.first_seen_time`, `last_seen_time` | `event.start`, `event.end` |
| `magnitude`, `severity` | `severity_id`, `risk_score` | `event.severity`, `event.risk_score` |
| `offense_source` | `resources[].name` / `src_endpoint` | `source.*` |
| `rules[].id` | `finding_info.analytic.uid` | `rule.id` |
| `status`, `assigned_to` | `status`, `assignee` | `event.kind=alert` + custom |
