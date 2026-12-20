# SentinelOne → OCSF / ECS field map (main fields)

SentinelOne's Data Lake schema is close to OCSF. Check names against your tenant's Event Search field picker.

| SentinelOne (SDL / S1QL) | OCSF | ECS | Notes |
|---|---|---|---|
| `event.time` | `time` | `@timestamp` | |
| `event.type` | `class_uid` + `activity_id` | `event.category` / `event.action` | `Process Creation` → Process Activity / Launch |
| `endpoint.name` | `device.hostname` | `host.name` | |
| `agent.uuid` | `device.uid` | `agent.id` | |
| `endpoint.os` | `device.os.name` | `host.os.type` | |
| `site.name` / `account.name`* | `metadata.tenant_uid`-like | `organization.name` | Scope |
| `src.process.user` | `actor.user.name` | `user.name` | |
| `src.process.name` | `actor.process.name` | `process.parent.name` (for launches) | |
| `src.process.cmdline` | `actor.process.cmd_line` | `process.parent.command_line` | |
| `src.process.uid`* | `actor.process.uid` | `process.parent.entity_id` | |
| `src.process.storyline.id` | `actor.process.uid` group (correlation) | `process.group_leader.entity_id`-like | Storyline = process tree |
| `src.process.parent.name` | `actor.process.parent_process.name` | `process.parent.parent.name`* | |
| `tgt.process.name` | `process.name` | `process.name` | Launched process |
| `tgt.process.cmdline` | `process.cmd_line` | `process.command_line` | |
| `tgt.process.image.path`* | `process.file.path` | `process.executable` | |
| `tgt.process.image.sha256` / `src.process.image.sha256`* | `process.file.hashes[sha256]` | `process.hash.sha256` | Some agents only populate SHA-1 |
| `tgt.file.path` | `file.path` | `file.path` | |
| `tgt.file.sha256` / `tgt.file.sha1` | `file.hashes[]` | `file.hash.sha256` / `.sha1` | |
| `registry.keyPath` / `registry.value` | `reg_key.path` / `reg_value.data` | `registry.path` / `registry.data.strings` | |
| `src.ip.address` / `src.port.number` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` | |
| `dst.ip.address` / `dst.port.number` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` | |
| `event.network.direction` | `connection_info.direction` | `network.direction` | |
| `event.dns.request` | `query.hostname` | `dns.question.name` | |
| `url.address` | `url.url_string` | `url.full` | |
| `event.login.userName` / `event.login.type` | `user.name` / `logon_type` | `user.name` / `winlog.logon.type` | |
| `indicator.name` / `indicator.category` | `finding_info.title` / `.types` | `rule.name` / `threat.tactic.name` | Behavioral indicators |

## Unified Alerts (GraphQL) fields

| UAM field | OCSF | ECS |
|---|---|---|
| `id`, `externalId` | `finding_info.uid` | `event.id` |
| `name`, `description` | `finding_info.title`, `.desc` | `rule.name`, `message` |
| `severity` (LOW…CRITICAL) | `severity` | `event.severity` |
| `status`, `analystVerdict`, `classification` | `status`, `disposition` | `event.outcome`-like / labels |
| `detectedAt`, `firstSeenAt`, `lastSeenAt` | `time`, `first_seen_time`, `last_seen_time` | `@timestamp`, `event.start`, `event.end` |
| `asset { id name type }` | `device.uid`, `device.hostname` | `host.id`, `host.name` |
| `storylineId` | correlation UID | `process.group_leader.entity_id`-like |
| `detectionSource { product vendor }` | `metadata.product` | `observer.product` / `.vendor` |

`*` = commonly seen field, not confirmed for every agent version.
