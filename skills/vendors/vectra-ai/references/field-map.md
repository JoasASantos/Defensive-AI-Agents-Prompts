# Vectra AI fields → OCSF / ECS (main fields)

Vectra REST v3.x objects (detections, entities) and Investigations tables (Zeek-style). Check names against your
API version (`fields` parameter, `get_investigation_schema`).

## Detections (`/api/v3.4/detections`)
| Vectra | OCSF | ECS | Notes |
|---|---|---|---|
| `id` | `finding_info.uid` | `event.id` | |
| `detection_type` | `finding_info.title` | `rule.name` | e.g. "Hidden HTTPS Tunnel" |
| `detection_category` / `category` | `finding_info.types[]` | `threat.tactic.name` (approx.) | command_and_control, lateral_movement, exfiltration, reconnaissance, botnet_activity, info |
| `threat` / `certainty` | `severity_id` (derived), `confidence_score` | `event.severity`, `event.risk_score` | 0–99 scores |
| `src_ip` | `src_endpoint.ip` | `source.ip` | |
| `src_host.name` / `src_host.id` | `src_endpoint.hostname` / `device.uid` | `host.name` / `host.id` | |
| `src_account.name` | `actor.user.name` | `user.name` | account detections |
| `first_timestamp` / `last_timestamp` | `finding_info.first_seen_time` / `last_seen_time` | `event.start` / `event.end` | UTC |
| `state` | `status` | `event.outcome` (approx.) | active / inactive / fixed |
| `is_targeting_key_asset` | `resources[].criticality` | `host.risk` (approx.) | |
| `summary` / `grouped_details` | `evidences[]` | `threat.indicator` / custom | destinations, ports, bytes |

## Entities (`/api/v3.4/entities`, `/hosts`, `/accounts`)
| Vectra | OCSF | ECS |
|---|---|---|
| `id`, `type` (host/account) | `device.uid` / `user.uid` | `host.id` / `user.id` |
| `name` | `device.hostname` / `user.name` | `host.name` / `user.name` |
| `ip` (host) | `device.ip` | `host.ip` |
| `urgency_score`, `attack_rating`, `importance` | `risk_score`, `risk_level` | `host.risk.calculated_score` / `user.risk.calculated_score` |
| `is_prioritized` | `risk_level` | custom |
| `tags` | `device.labels` | `tags` |

## Investigations (network.*)
| Vectra / Zeek | OCSF | ECS |
|---|---|---|
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` |
| `orig_hostname`, `resp_hostname` | `src_endpoint.hostname`, `dst_endpoint.hostname` | `source.domain`, `destination.domain` |
| `orig_bytes` / `resp_bytes` | `traffic.bytes_out` / `bytes_in` | `source.bytes` / `destination.bytes` |
| `conn_state` | `connection_info` (approx.) | `network.connection.state` (custom) |
| `query`, `qtype_name`, `rcode_name` (dns) | `query.hostname`, `query.type`, `rcode` | `dns.question.name`, `dns.question.type`, `dns.response_code` |
| `server_name`, `cipher` (ssl) | `tls.sni`, `tls.cipher` | `tls.client.server_name`, `tls.cipher` |
| `user_agent`, `uri`, `method` (http) | `http_request.user_agent`, `.url.path`, `.http_method` | `user_agent.original`, `url.path`, `http.request.method` |
| `client`, `service`, `request_type` (kerberos) | `user.name`, `service.name`, `auth_protocol` | `user.name`, `service.name`, custom |
| `timestamp` | `time` | `@timestamp` |
