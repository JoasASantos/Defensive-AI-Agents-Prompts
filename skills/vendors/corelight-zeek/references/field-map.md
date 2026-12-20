# Zeek / Corelight / Suricata fields to OCSF / ECS (main fields)

Elastic's Zeek integration already emits ECS; Splunk and raw JSON keep Zeek names. Check your parser.

## Common (all Zeek logs)

| Zeek field | OCSF | ECS | Notes |
|---|---|---|---|
| `ts` | `time` | `@timestamp` | Epoch seconds UTC (Corelight JSON may be ISO 8601) |
| `uid` | `metadata.uid` / `connection_info.uid` | `zeek.session_id` / `event.id` | Joins Zeek logs |
| `community_id` | `connection_info.community_uid` | `network.community_id` | Joins Zeek ↔ Suricata ↔ EDR/firewall |
| `id.orig_h` / `id.orig_p` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` | Originator (client) |
| `id.resp_h` / `id.resp_p` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` | Responder (server) |
| `_path` / `#path` | `metadata.log_name` | `event.dataset` | `conn`, `dns`, ... |
| `_system_name` (Corelight) | `metadata.product.name` / `device.hostname` | `observer.name` | Sensor |

## conn.log (OCSF Network Activity 4001)

| Zeek | OCSF | ECS |
|---|---|---|
| `proto` | `connection_info.protocol_name` | `network.transport` |
| `service` | `app_name` | `network.protocol` |
| `duration` | `duration` | `event.duration` (ns) |
| `orig_bytes` / `resp_bytes` | `traffic.bytes_out` / `traffic.bytes_in` | `source.bytes` / `destination.bytes` |
| `orig_pkts` / `resp_pkts` | `traffic.packets_out` / `traffic.packets_in` | `source.packets` / `destination.packets` |
| `conn_state` | `status_detail` | `zeek.connection.state` |
| `local_orig` / `local_resp` | `connection_info.direction_id` (derive) | `network.direction` (derive) |
| `history` | `connection_info.tcp_flags` (approx.) | `zeek.connection.history` |

## dns.log (OCSF DNS Activity 4003)

| Zeek | OCSF | ECS |
|---|---|---|
| `query` | `query.hostname` | `dns.question.name` |
| `qtype_name` | `query.type` | `dns.question.type` |
| `rcode_name` | `rcode` | `dns.response_code` |
| `answers` | `answers[].rdata` | `dns.answers.data` / `dns.resolved_ip` |
| `TTLs` | `answers[].ttl` | `dns.answers.ttl` |
| `trans_id` | `query.packet_uid` | `dns.id` |

## http.log / ssl.log / x509 (OCSF HTTP Activity 4002, Network Activity + TLS)

| Zeek | OCSF | ECS |
|---|---|---|
| `method` | `http_request.http_method` | `http.request.method` |
| `host` + `uri` | `http_request.url.hostname` + `.path` | `url.domain` + `url.original` |
| `user_agent` | `http_request.user_agent` | `user_agent.original` |
| `status_code` | `http_response.code` | `http.response.status_code` |
| `referrer` | `http_request.referrer` | `http.request.referrer` |
| `server_name` (ssl) | `tls.sni` | `tls.client.server_name` |
| `version` (ssl) | `tls.version` | `tls.version` |
| `ja3` / `ja3s` (package) | `tls.ja3_hash.value` / `tls.ja3s_hash.value` | `tls.client.ja3` / `tls.server.ja3s` |
| `validation_status` | `tls.certificate.is_self_signed` (derive) | `tls.server.x509...` (n/a) |
| `cert_chain_fps` / x509 `fingerprint` | `tls.certificate.fingerprints[]` | `tls.server.hash.sha1` |
| x509 `certificate.subject` / `.issuer` | `tls.certificate.subject` / `.issuer` | `tls.server.x509.subject.distinguished_name` / `.issuer...` |

## files.log (OCSF File Activity / Network File)

| Zeek | OCSF | ECS |
|---|---|---|
| `fuid` | `file.uid` | `zeek.files.fuid` |
| `filename` | `file.name` | `file.name` |
| `mime_type` | `file.mime_type` | `file.mime_type` |
| `md5` / `sha1` / `sha256` | `file.hashes[]` | `file.hash.md5` / `.sha1` / `.sha256` |
| `tx_hosts` / `rx_hosts` | `src_endpoint.ip` / `dst_endpoint.ip` | `source.ip` / `destination.ip` (approx.) |
| `source` | `app_name` | `zeek.files.source` |

## Identity-related (kerberos, ntlm, rdp, smb)

| Zeek | OCSF | ECS |
|---|---|---|
| kerberos `client` / `service` | `user.name` / `service.name` | `user.name` / `zeek.kerberos.service` |
| kerberos `request_type`, `success`, `cipher` | `auth_protocol`, `status`, (custom) | `zeek.kerberos.*` |
| ntlm `username`, `domainname`, `hostname` | `user.name`, `user.domain`, `src_endpoint.hostname` | `user.name`, `user.domain`, `source.domain` |
| rdp `cookie` | `user.name` (hint) | `zeek.rdp.cookie` |
| smb_files `path` / `name` / `action` | `file.path` / `file.name` / `activity_name` | `file.path` / `file.name` / `event.action` |
| dce_rpc `endpoint` / `operation` | `rpc_interface` / `api.operation` | `zeek.dce_rpc.endpoint` / `.operation` |

## notice.log and Suricata EVE alerts (OCSF Detection Finding 2004)

| Field | OCSF | ECS |
|---|---|---|
| notice `note` / `msg` | `finding_info.title` / `message` | `rule.name` / `message` |
| Suricata `alert.signature` / `alert.signature_id` | `finding_info.title` / `finding_info.uid` | `rule.name` / `rule.id` |
| Suricata `alert.severity` (1 high … 3 low) | `severity_id` (invert) | `event.severity` |
| Suricata `alert.category` | `finding_info.types[]` | `rule.category` |
| Suricata `flow_id` | `connection_info.uid` | `suricata.eve.flow_id` |
| Suricata `src_ip` / `dest_ip` / `dest_port` | `src_endpoint.ip` / `dst_endpoint.ip` / `.port` | `source.ip` / `destination.ip` / `.port` |

## Investigator alerts / detections

| Investigator field | OCSF | ECS |
|---|---|---|
| `alert_id` / `detection_id` | `finding_info.uid` | `event.id` |
| `alert_info.alert_name` / `alert_type` | `finding_info.title` / `finding_info.types[]` | `rule.name` / `rule.category` |
| `score` / `rank.severity` | `risk_score` / `severity_id` | `event.risk_score` / `event.severity` |
| `alert_timestamp.start` / `.end` | `start_time` / `end_time` | `event.start` / `event.end` |
| `alert_entity.entity_name` / `entity_type` | `resources[].name` / `.type` | `host.ip` / `host.name` (by type) |
| `detection_status` | `status` | `kibana.alert.workflow_status` |
| `system_names` | `metadata.product.name` (sensor) | `observer.name` |
