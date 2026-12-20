# Sophos Central → OCSF / ECS field map (main fields)

Sophos field names come from the Common, Endpoint, SIEM, Detections APIs and the XDR Data Lake. Data Lake columns
vary per `query_name`: confirm in the schema browser. Items marked TODO-verify were not confirmed in docs.

## Alerts (`/common/v1/alerts`)
| Sophos | OCSF | ECS |
|---|---|---|
| `id` | `finding_info.uid` | `event.id` |
| `raisedAt` | `time` | `@timestamp` |
| `severity` (low/medium/high) | `severity` | `event.severity` |
| `category`, `type` | `finding_info.types` | `event.category`, `rule.category` |
| `description` | `finding_info.title` | `message` |
| `managedAgent.id` | `device.uid` | `host.id` |
| `managedAgent.name` (TODO-verify) | `device.hostname` | `host.name` |
| `person.name` | `actor.user.name` | `user.name` |
| `allowedActions` | n/a | n/a |

## Detections (`/detections/v1` results)
| Sophos | OCSF | ECS |
|---|---|---|
| `id` | `finding_info.uid` | `event.id` |
| `time` | `time` | `@timestamp` |
| `detectionRule`, `ruleDescription` | `finding_info.title`, `finding_info.desc` | `rule.name`, `rule.description` |
| `severity` (0–10) | `severity_id` (map 0-3 low, 4-6 medium, 7-8 high, 9-10 critical) | `event.severity` |
| `mitreAttacks[]` | `attacks[]` | `threat.technique.id` |
| `device.id`, `device.entity` | `device.uid`, `device.hostname` | `host.id`, `host.name` |
| `entities[]` | `resources[]` / `observables[]` | related.* |
| `rawData` | `unmapped` / `raw_data` | `event.original` |

## Endpoints (`/endpoint/v1/endpoints`)
| Sophos | OCSF | ECS |
|---|---|---|
| `id` | `device.uid` | `host.id` |
| `hostname` | `device.hostname` | `host.hostname` |
| `os.name`, `os.platform` | `device.os.name`, `device.os.type` | `host.os.name`, `host.os.platform` |
| `ipv4Addresses[]` | `device.ip` | `host.ip` |
| `health.overall` | `device.risk_level` (approx.) | n/a |
| `tamperProtectionEnabled` | n/a | n/a |
| `lastSeenAt` | `device.last_seen_time` | n/a |
| `associatedPerson.viaLogin` | `device.owner.name` | `user.name` |

## XDR Data Lake (`xdr_data`, common columns, TODO-verify per query_name)
| Sophos | OCSF | ECS |
|---|---|---|
| `meta_hostname` | `device.hostname` | `host.name` |
| `calendar_time` / `time` | `time` | `@timestamp` |
| `name` | `process.name` | `process.name` |
| `path` | `process.file.path` | `process.executable` |
| `cmd_line` | `process.cmd_line` | `process.command_line` |
| `sha256` | `process.file.hashes[sha256]` | `process.hash.sha256` |
| `sophos_pid` / `parent_sophos_pid` | `process.uid` / `process.parent_process.uid` | `process.entity_id` / `process.parent.entity_id` |
| `parent_name` | `process.parent_process.name` | `process.parent.name` |
| `username` | `actor.user.name` | `user.name` |
| `remote_address`, `remote_port` | `dst_endpoint.ip`, `dst_endpoint.port` | `destination.ip`, `destination.port` |

`sophos_pid` combines PID and start time, so it is unique where a bare PID is not: use it as the process entity ID.
