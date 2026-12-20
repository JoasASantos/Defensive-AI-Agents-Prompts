# PAN-OS log fields → OCSF / ECS (main fields)

PAN-OS names follow the log filter / web UI names; syslog and CEF names differ (for example CEF `src`, `dst`).
OCSF classes: traffic → Network Activity (4001), threat → Detection Finding (2004) or Network Activity, URL → HTTP Activity (4002),
config → Device Config State Change / API Activity, system → Event Log Activity, GlobalProtect/auth → Authentication (3002).

| PAN-OS field | OCSF | ECS | Notes |
|---|---|---|---|
| `receive_time` / `time_generated` | `time` | `@timestamp` / `event.created` | Device local time in the UI; syslog may carry UTC: check |
| `addr.src` (`src`) | `src_endpoint.ip` | `source.ip` | Pre-NAT source |
| `addr.dst` (`dst`) | `dst_endpoint.ip` | `destination.ip` | Pre-NAT destination |
| `natsrc` / `natdst` | `src_endpoint.intermediate_ips` (approx.) | `source.nat.ip` / `destination.nat.ip` | |
| `port.src` / `port.dst` | `src_endpoint.port` / `dst_endpoint.port` | `source.port` / `destination.port` | |
| `proto` | `connection_info.protocol_name` | `network.transport` | |
| `app` | `app_name` (extension) / `connection_info` | `network.application` | App-ID |
| `zone.src` / `zone.dst` | `src_endpoint.zone` / `dst_endpoint.zone` | `observer.ingress.zone` / `observer.egress.zone` | |
| `user.src` / `user.dst` | `actor.user.name` | `source.user.name` / `destination.user.name` | From User-ID |
| `rule` | `firewall_rule.name` | `rule.name` | |
| `action` | `action` / `disposition` | `event.action` | allow, deny, drop, reset-*, alert, block-url, sinkhole |
| `session_end_reason` | `status_detail` | `event.reason` (approx.) | |
| `bytes_sent` / `bytes_received` | `traffic.bytes_out` / `traffic.bytes_in` | `source.bytes` / `destination.bytes` | |
| `packets` | `traffic.packets` | `network.packets` | |
| `sessionid` | `connection_info.uid` (approx.) | `network.session_id` (custom) | |
| `threatid` / `threat_name` | `finding_info.uid` / `finding_info.title` | `rule.id` / `threat.indicator` (approx.), `event.code` | Threat ID + name |
| `subtype` (threat) | `finding_info.types` | `event.category` (approx.) | vulnerability, spyware, virus, wildfire, file, url |
| `severity` | `severity` | `event.severity` (map 1–5) | |
| `category` (URL) | `url.categories` | `url.category` (custom) | |
| `url` / `misc` | `http_request.url.url_string` | `url.original` | Attacker-controlled |
| `filedigest` (WildFire) | `file.hashes[sha256]` | `file.hash.sha256` | |
| `filename` | `file.name` | `file.name` | |
| `device_name` / `serial` | `device.name` / `device.uid` | `observer.name` / `observer.serial_number` | |
| `admin` (config) | `actor.user.name` | `user.name` | |
| `cmd` / `path` (config) | `activity_name` / `resources` | `event.action` / `message` | |
