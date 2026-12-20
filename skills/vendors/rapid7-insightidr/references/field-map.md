# Rapid7 InsightIDR fields → OCSF / ECS (main fields only)

Sources (checked 2026-12): InsightIDR log entry schemas
(`https://log-entry-schema.idr.insight.rapid7.com/schemas/<type>/latest/<type>.schema.json`) and the v1/v2 API specs.

## Investigations and alerts (API v2)
| InsightIDR | OCSF | ECS | Notes |
|---|---|---|---|
| `rrn` | `finding_info.uid` / Incident Finding `uid` | `event.id` / case id | Use RRN in all pivots |
| `title` | `finding_info.title` | `rule.name` / `message` | Attacker-influenced text possible |
| `status` (`OPEN`/`INVESTIGATING`/`CLOSED`) | `status` | `event.outcome` (custom) | |
| `priority` | `severity` | `event.severity` | Map CRITICAL→critical … UNSPECIFIED→informational |
| `disposition` (`BENIGN`/`MALICIOUS`/`NOT_APPLICABLE`/`UNDECIDED`) | `verdict` | custom | Map to repo verdicts: MALICIOUS→true_positive, BENIGN→benign_true_positive or false_positive (decide), NOT_APPLICABLE→not_applicable |
| `source` (`ALERT`/`MANUAL`/`HUNT`) | `finding_info.src_url` / labels | `event.kind` | |
| `assignee.email` | `assignee.email_addr` | `user.email` (case owner) | |
| `created_time`, `first_alert_time`, `latest_alert_time` | `created_time`, `start_time`, `end_time` | `@timestamp`, `event.start`, `event.end` | UTC |
| alert `alertType`, `detectionRuleRrn` | `finding_info.types[]`, `analytic.uid` | `rule.category`, `rule.id` | |

## Process Start Events (`process_start_event`)
| InsightIDR | OCSF (Process Activity) | ECS |
|---|---|---|
| `hostname` | `device.hostname` | `host.hostname` |
| `user`, `process.username` | `actor.user.name` | `user.name` |
| `process.name`, `process.exe_path` | `process.name`, `process.file.path` | `process.name`, `process.executable` |
| `process.cmd_line` | `process.cmd_line` | `process.command_line` |
| `process.pid`, `process.ppid` | `process.pid`, `process.parent_process.pid` | `process.pid`, `process.parent.pid` |
| `parent_process.name`, `.exe_path`, `.cmd_line` | `process.parent_process.name`, `.file.path`, `.cmd_line` | `process.parent.name`, `.executable`, `.command_line` |
| `process.exe_file.hashes.sha256` / `.sha1` / `.md5` | `process.file.hashes[]` | `process.hash.sha256` / `sha1` / `md5` |
| `process.exe_file.signing_status`, `.author` | `process.file.signature.*`, `process.file.company_name` | `process.code_signature.status`, `process.pe.company` |
| `process.hash_reputation.*` | `osint[]` / `reputation` | `threat.indicator.*` |
| `process.start_time` | `process.created_time` | `process.start` |

## Authentication (`asset_auth`, `ingress_auth`)
| InsightIDR | OCSF (Authentication) | ECS |
|---|---|---|
| `destination_account` / `account` | `user.name` | `user.name` / `user.target.name` |
| `source_account` | `actor.user.name` | `source.user.name` |
| `source_asset_address` / `source_ip` | `src_endpoint.ip` | `source.ip` |
| `destination_asset` | `dst_endpoint.hostname` | `destination.domain` / `host.hostname` |
| `result` (e.g. `SUCCESS`, `FAILED_BAD_PASSWORD`) | `status`, `status_detail` | `event.outcome`, `event.reason` |
| `logon_type` | `logon_type` | `winlog.logon.type` |
| `service` | `service.name` | `service.name` |
| `geoip_country_name`, `geoip_city`, `geoip_organization` | `src_endpoint.location.country`, `.city`, `src_endpoint.autonomous_system.name` | `source.geo.country_name`, `source.geo.city_name`, `source.as.organization.name` |
| `user_agent` | `http_request.user_agent` | `user_agent.original` |

## Network (`dns`, `firewall`, `web_proxy`)
| InsightIDR | OCSF | ECS |
|---|---|---|
| `query`, `query_type`, `top_private_domain` | `query.hostname`, `query.type` | `dns.question.name`, `dns.question.type`, `dns.question.registered_domain` |
| `source_address` / `source_ip`, `source_port` | `src_endpoint.ip`, `.port` | `source.ip`, `source.port` |
| `destination_address` / `destination_ip`, `destination_port` | `dst_endpoint.ip`, `.port` | `destination.ip`, `destination.port` |
| `transport_protocol`, `connection_status`, `direction` | `connection_info.protocol_name`, `disposition`, `connection_info.direction` | `network.transport`, `event.outcome`, `network.direction` |
| `incoming_bytes`, `outgoing_bytes` | `traffic.bytes_in`, `traffic.bytes_out` | `destination.bytes`, `source.bytes` |
| `url`, `url_host`, `http_method`, `is_blocked` | `http_request.url.*`, `http_request.http_method`, `disposition` | `url.full`, `url.domain`, `http.request.method`, `event.action` |
| `asset`, `user` | `device.hostname`, `actor.user.name` | `host.hostname`, `user.name` |
