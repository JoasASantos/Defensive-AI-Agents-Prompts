# ESET Connect → OCSF / ECS field map (main fields)

Source: ESET Connect OpenAPI schemas `incident_managementv2Detection`, `v2Incident`, `v1Device`, `v1Executable`.

## Detection (`GET /v2/detections`)
| ESET field | OCSF | ECS | Notes |
|---|---|---|---|
| `uuid` | `finding_info.uid` | `event.id` | |
| `displayName` / `typeName` | `finding_info.title` / `finding_info.types[]` | `rule.name` / `threat.indicator.type` | |
| `category` | `category_name` | `event.category` | ESET detection category enum |
| `severityLevel` / `severityScore` | `severity` / `risk_score` | `event.severity` / `event.risk_score` | `SEVERITY_LEVEL_*` |
| `occurTime` | `time` | `@timestamp` | UTC RFC 3339 |
| `device.uuid` / `device.displayName` | `device.uid` / `device.hostname` | `host.id` / `host.name` | |
| `userName` | `actor.user.name` | `user.name` | |
| `process.path` | `process.file.path` | `process.executable` | |
| `process.commandLine` | `process.cmd_line` | `process.command_line` | untrusted |
| `process.uuid` | `process.uid` | `process.entity_id` | |
| `objectName` / `objectUrl` | `file.name` / `url.url_string` | `file.name` / `url.full` | |
| `objectHashSha1` | `file.hashes[sha1]` | `file.hash.sha1` | |
| `file.hashSha2256` | `file.hashes[sha256]` | `file.hash.sha256` | |
| `networkTraffic.remoteIpAddress` / `remotePort` | `dst_endpoint.ip` / `port` | `destination.ip` / `destination.port` | direction in `direction` |
| `networkTraffic.localIpAddress` | `src_endpoint.ip` | `source.ip` | |
| `edrRuleUuid` | `finding_info.analytic.uid` | `rule.id` | ESET Inspect rule |
| `responses` | `remediation` / `action` | `event.action` | what ESET already did |
| `resolved` | `status` | `event.outcome` (custom) | |

## Incident (`GET /v2/incidents`)
| ESET field | OCSF (Incident Finding) | ECS |
|---|---|---|
| `uuid` | `finding_info.uid` | `event.id` |
| `displayName`, `description` | `finding_info.title`, `finding_info.desc` | `message` |
| `severity` (`INCIDENT_SEVERITY_LEVEL_*`) | `severity` | `event.severity` |
| `status` (`INCIDENT_STATUS_*`) | `status` | `event.kind=alert` + custom |
| `createTime`, `updateTime` | `finding_info.created_time`, `modified_time` | `event.created` |
| `detectionUuids`, `deviceUuids` | `finding_info.related_events[]`, `device.uid` | `related.*` |
| `assigneeUuid` | `assignee.uid` | custom |
| `resolveReason` (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `SUSPICIOUS`) | `verdict` | custom |

## Device (`GET /v1/devices`)
| ESET field | OCSF | ECS |
|---|---|---|
| `uuid`, `displayName` | `device.uid`, `device.hostname` | `host.id`, `host.name` |
| `operatingSystem.displayName` / `version` | `device.os.name` / `version` | `host.os.name` / `host.os.version` |
| `primaryLocalIpAddress`, `publicIpAddress` | `device.ip` | `host.ip` |
| `lastSyncTime` | `device.last_seen_time` | custom |
| `functionalityStatus` | `device.is_compliant` (approx.) | custom |
| `parentGroupUuid` | `device.groups[].uid` | custom |

## Executable (`GET /v1/executables`)
`hashSha1`/`hashSha2256`/`hashMd5` → `file.hashes` / `file.hash.*`; `devicesCount` → prevalence (no direct OCSF field);
`signatures` → `file.signature` / `file.code_signature`; `firstOccurTime` → `file.created_time` (first seen, approx.);
`isBlocked` → custom.
