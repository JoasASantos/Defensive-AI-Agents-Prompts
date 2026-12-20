# Sumo Logic fields to OCSF / ECS (main fields)

Log metadata fields (all logs) and Cloud SIEM normalized record fields. Record field names follow the Cloud SIEM
schema; confirm in your tenant (Cloud SIEM > Records) because mappings are configurable.

## Log metadata
| Sumo field | OCSF | ECS |
|---|---|---|
| `_messageTime` | `time` | `@timestamp` |
| `_receiptTime` | `metadata.logged_time` | `event.ingested` |
| `_sourceCategory` | `metadata.log_name` | `event.dataset` |
| `_sourceHost` | `device.hostname` (collector view) | `host.name` / `observer.hostname` |
| `_sourceName` | `metadata.log_provider` | `log.file.path` |
| `_collector` | `metadata.collector` | `agent.name` |
| `_raw` | `raw_data` | `event.original` |

## Cloud SIEM record fields
| Cloud SIEM field | OCSF | ECS |
|---|---|---|
| `timestamp` | `time` | `@timestamp` |
| `metadata_vendor`, `metadata_product` | `metadata.product.vendor_name`, `.name` | `observer.vendor`, `observer.product` |
| `metadata_deviceEventId` | `metadata.event_code` | `event.code` |
| `device_hostname` | `device.hostname` | `host.name` |
| `device_ip` | `device.ip` | `host.ip` |
| `srcDevice_ip` / `srcPort` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` |
| `dstDevice_ip` / `dstPort` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` |
| `user_username` | `actor.user.name` / `user.name` | `user.name` |
| `commandLine` | `process.cmd_line` | `process.command_line` |
| `baseImage` | `process.file.path` | `process.executable` |
| `parentBaseImage` | `process.parent_process.file.path` | `process.parent.executable` |
| `file_hash_sha256` | `file.hashes[].value` | `file.hash.sha256` |
| `http_url` | `url.url_string` | `url.full` |
| `http_userAgent` | `http_request.user_agent` | `user_agent.original` |
| `dns_query` | `query.hostname` | `dns.question.name` |
| `bytesOut` / `bytesIn` | `traffic.bytes_out` / `bytes_in` | `source.bytes` / `destination.bytes` |
| `action` / `success` | `disposition` / `status` | `event.outcome` |

## Insight / Signal objects (API)
| Field | OCSF (Detection Finding) | ECS |
|---|---|---|
| `id` / `readableId` | `finding_info.uid` | `event.id` |
| `name` | `finding_info.title` | `rule.name` |
| `severity` | `severity` | `event.severity` |
| `entity.value`, `entity.entityType` | `resources[]` | `host.name` / `user.name` |
| `signals[].ruleId` | `finding_info.analytic.uid` | `rule.id` |
| `tags` (MITRE `_mitreAttackTechnique:*`) | `attacks[]` | `threat.technique.id` |
| `status`, `assignee` | `status`, `assignee` | custom |

Several record field names above (`baseImage`, `parentBaseImage`, `file_hash_sha256`) are `TODO-verify` against your tenant's schema.
