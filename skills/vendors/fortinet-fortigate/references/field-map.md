# FortiOS log fields → OCSF / ECS (main fields)

OCSF classes: traffic → Network Activity (4001); attack/IPS, virus, botnet → Detection Finding (2004);
webfilter → HTTP Activity (4002); dns → DNS Activity (4003); event/vpn and admin login → Authentication (3002);
event/system config → Device Config State Change / API Activity.

| FortiOS field | OCSF | ECS | Notes |
|---|---|---|---|
| `date` + `time` / `eventtime` | `time` | `@timestamp` | date/time are device-local; `eventtime` epoch (precision varies by version) |
| `srcip` / `dstip` | `src_endpoint.ip` / `dst_endpoint.ip` | `source.ip` / `destination.ip` | |
| `srcport` / `dstport` | `src_endpoint.port` / `dst_endpoint.port` | `source.port` / `destination.port` | |
| `transip` / `tranip` | `src_endpoint.intermediate_ips` (approx.) | `source.nat.ip` / `destination.nat.ip` | SNAT / DNAT |
| `proto` / `service` | `connection_info.protocol_num` / `app_name` | `network.iana_number` / `network.protocol` | |
| `srcintf` / `dstintf` | `src_endpoint.interface_name` / `dst_endpoint.interface_name` | `observer.ingress.interface.name` / `observer.egress.interface.name` | |
| `srcintfrole` / `dstintfrole` | (extension) | `observer.ingress.zone` / `observer.egress.zone` (approx.) | lan, wan, dmz, undefined |
| `policyid` / `policyname` | `firewall_rule.uid` / `firewall_rule.name` | `rule.id` / `rule.name` | |
| `action` | `action` / `disposition` | `event.action` | accept, deny, close, timeout, dropped, detected, blocked, passthrough |
| `sentbyte` / `rcvdbyte` | `traffic.bytes_out` / `traffic.bytes_in` | `source.bytes` / `destination.bytes` | |
| `duration` | `duration` | `event.duration` (ns in ECS) | seconds in FortiOS |
| `app` / `appcat` | `app_name` / (extension) | `network.application` | |
| `user` / `unauthuser` | `actor.user.name` | `user.name` / `source.user.name` | |
| `srcmac` / `srcname` | `src_endpoint.mac` / `src_endpoint.hostname` | `source.mac` / `source.domain` (approx.) | |
| `dstcountry` | `dst_endpoint.location.country` | `destination.geo.country_name` | |
| `attack` / `attackid` | `finding_info.title` / `finding_info.uid` | `rule.name` / `rule.id` | IPS signature |
| `cve` | `vulnerabilities[].cve.uid` | `vulnerability.id` | |
| `severity` / `level` | `severity` | `event.severity` (map) / `log.level` | |
| `hostname` / `url` | `http_request.url.hostname` / `http_request.url.path` | `url.domain` / `url.path` | Attacker-controlled |
| `cat` / `catdesc` | `url.category_ids` / `url.categories` | `url.category` (custom) | |
| `qname` / `qtype` | `query.hostname` / `query.type` | `dns.question.name` / `dns.question.type` | |
| `botnetdomain` / `botnetip` | `observables` / `finding_info` | `threat.indicator.domain` / `threat.indicator.ip` | |
| `virus` / `filename` / `filehash` | `malware[].name` / `file.name` / `file.hashes` | `threat.software.name` (approx.) / `file.name` / `file.hash.*` | |
| `remip` / `tunneltype` (VPN) | `src_endpoint.ip` / `auth_protocol` (approx.) | `source.ip` / `network.protocol` (approx.) | |
| `devname` / `devid` / `vd` | `device.name` / `device.uid` / (extension) | `observer.name` / `observer.serial_number` / `observer.vdom` (custom) | |
| `cfgpath` / `cfgobj` / `cfgattr` | `resources` / `activity_name` | `message` / `event.action` | Config change details |
