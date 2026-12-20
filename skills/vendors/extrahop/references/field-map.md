# ExtraHop fields to OCSF / ECS (main fields)

Record field names are record-type specific; confirm with `get_eql_schema` (`GET /search/eql/records/schema`).

## Detections (`/detections/search`, `/detections/{id}`)

| ExtraHop field | OCSF (Detection Finding) | ECS | Notes |
|---|---|---|---|
| `id` | `finding_info.uid` | `event.id` | Integer |
| `type` / `title` | `finding_info.analytic.uid` / `finding_info.title` | `rule.id` / `rule.name` | Type key; display name via `get_detectiontypemetadata` |
| `risk_score` (0–99) | `risk_score` / `severity_id` | `event.risk_score` | ≥ 80 high, ≥ 31 medium (`TODO-verify` UI banding) |
| `categories` | `finding_info.types` | `event.category` (custom) | |
| `mitre_tactics` / `mitre_techniques` | `finding_info.attacks[].tactic.uid` / `.technique.uid` | `threat.tactic.id` / `threat.technique.id` | |
| `start_time` / `end_time` / `mod_time` | `start_time` / `end_time` / `modified_time` | `event.start` / `event.end` | ms since epoch |
| `status` (null = Open, `new`, `in_progress`, `acknowledged`, `closed`) | `status` | `kibana.alert.workflow_status` | |
| `resolution` (`action_taken`, `no_action_taken`) | `disposition` (custom) | — | |
| `assignee`, `ticket_id` | `assignee.name`, `ticket.uid` | — | |
| `participants[]` (`role`: offender/victim, `object_type`, `object_id`, `object_value`) | `evidences[]` / `src_endpoint` (offender) / `dst_endpoint` (victim) | `source.*` / `destination.*` | `object_id` = device API id |
| `properties` | `unmapped` | — | Type-specific evidence |

## Devices (`/devices/{id}`)

| ExtraHop field | OCSF | ECS |
|---|---|---|
| `id` | `device.uid` | `host.id` |
| `display_name` / `default_name` / `dns_name` | `device.hostname` | `host.name` |
| `ipaddr4` / `ipaddr6` | `device.ip` | `host.ip` |
| `macaddr` | `device.mac` | `host.mac` |
| `vendor`, `model` / `role` | `device.manufacturer`, `device.type` | `host.type` |
| `critical` (high value) | `device.is_managed`/custom criticality | — |
| `analysis` (standard / advanced) | — | — |
| `discover_time` / `last_seen_time` | `device.first_seen_time` / `device.last_seen_time` | — |

## Records

| Record type / field | OCSF | ECS |
|---|---|---|
| `~flow` `senderAddr` / `receiverAddr` | `src_endpoint.ip` / `dst_endpoint.ip` | `source.ip` / `destination.ip` |
| `~flow` `senderPort` / `receiverPort` | `src_endpoint.port` / `dst_endpoint.port` | `source.port` / `destination.port` |
| `~flow` `bytes`, `pkts`, `l7proto` | `traffic.bytes`, `traffic.packets`, `connection_info.protocol_name` | `network.bytes`, `network.packets`, `network.protocol` |
| `~http` `clientAddr` / `serverAddr` / `serverPort` | `src_endpoint.ip` / `dst_endpoint.ip` / `dst_endpoint.port` | `source.ip` / `destination.ip` / `destination.port` |
| `~http` `host`, `uri`, `method`, `statusCode` | `http_request.url.hostname`, `http_request.url.path`, `http_request.http_method`, `http_response.code` | `url.domain`, `url.path`, `http.request.method`, `http.response.status_code` |
| `~http` `userAgent`, `referer` | `http_request.user_agent`, `http_request.referrer` | `user_agent.original`, `http.request.referrer` |
| `~ssl_open` `host` (SNI), `ja4Fingerprint`, `certificateIsSelfSigned` | `tls.sni`, `tls.ja3_hash`-style (`tls.ja4` custom), `tls.certificate` | `tls.client.server_name`, `tls.client.ja4` (custom) |
| `~dns_request` query name / type (`TODO-verify` field names) | `query.hostname` / `query.type` | `dns.question.name` / `dns.question.type` |
| `_source` timestamp (`timestamp`, ms) | `time` | `@timestamp` |
