# Cisco Secure Firewall / Umbrella fields to OCSF / ECS (main fields)

Names vary by export path (eStreamer, syslog, SAL) and by SIEM parser. Check them against your data.

## FTD connection events (eStreamer / syslog 430002-430003)

| FTD / eStreamer field | Syslog key | OCSF (Network Activity) | ECS | Notes |
|---|---|---|---|---|
| `InitiatorIP` | `SrcIP` | `src_endpoint.ip` | `source.ip` | |
| `InitiatorPort` | `SrcPort` | `src_endpoint.port` | `source.port` | |
| `ResponderIP` | `DstIP` | `dst_endpoint.ip` | `destination.ip` | |
| `ResponderPort` | `DstPort` | `dst_endpoint.port` | `destination.port` | |
| `Protocol` | `Protocol` | `connection_info.protocol_name` | `network.transport` | |
| `ACPolicy` | `ACPolicy` | `firewall_rule.uid` (policy) | `rule.ruleset` | Access control policy name |
| `AccessControlRuleName` | `AccessControlRuleName` | `firewall_rule.name` | `rule.name` | |
| `AccessControlRuleAction` | `AccessControlRuleAction` | `action` / `disposition` | `event.action` | Allow, Block, Trust, Monitor |
| `User` | `User` | `actor.user.name` | `user.name` | From identity policy |
| `ApplicationProtocol` / `Client` / `WebApplication` | same | `app_name` | `network.application` | OpenAppID |
| `URL` | `URL` | `http_request.url.url_string` | `url.full` | |
| `URLCategory` / `URLReputation` | same | `http_request.url.categories` | `url.category` (custom) | |
| `InitiatorBytes` / `ResponderBytes` | same | `traffic.bytes_out` / `traffic.bytes_in` | `source.bytes` / `destination.bytes` | |
| `IngressZone` / `EgressZone` | same | `src_endpoint.zone` / `dst_endpoint.zone` | `observer.ingress.zone` / `observer.egress.zone` | |
| `DeviceUUID` / sensor name | syslog host | `device.uid` / `device.hostname` | `observer.name` | |
| `ConnectionID`, `FirstPacketSecond` | — | `connection_info.uid`, `time` | `event.id`, `@timestamp` | |

## FTD intrusion and file events

| Field | OCSF | ECS |
|---|---|---|
| `SignatureID` (`GID:SID:Rev`) / `Message` | `finding_info.uid` / `finding_info.title` | `rule.id` / `rule.name` |
| `Priority` / `Impact` | `severity_id` | `event.severity` |
| `InlineResult` (blocked / would block) | `action` | `event.action` |
| `SHA_Disposition`, `FileSHA256`, `FileName` | `file.hashes[sha256]`, `file.name`, `disposition` | `file.hash.sha256`, `file.name` |

## FMC access rule (REST)

| FMC field | OCSF / neutral | Notes |
|---|---|---|
| `id`, `name` | `firewall_rule.uid`, `firewall_rule.name` | |
| `action` | `firewall_rule.action` | `ALLOW`, `BLOCK`, `TRUST`, `MONITOR`, `BLOCK_RESET`, ... |
| `enabled` | `firewall_rule.is_enabled` (custom) | |
| `sourceNetworks` / `destinationNetworks` | `firewall_rule.condition` | Literals and object references |
| `logBegin` / `logEnd` / `sendEventsToFMC` | — | Logging coverage evidence |

## Umbrella activity (Reporting API v2)

| Umbrella field | OCSF (DNS Activity / HTTP Activity) | ECS |
|---|---|---|
| `timestamp` / `date` + `time` | `time` | `@timestamp` |
| `domain` | `query.hostname` | `dns.question.name` |
| `querytype` | `query.type` | `dns.question.type` |
| `returncode` | `rcode_id` | `dns.response_code` |
| `verdict` (`allowed`, `blocked`, `proxied`) | `disposition` | `event.action` |
| `internalip` / `externalip` | `src_endpoint.ip` / `src_endpoint.intermediate_ips` | `source.ip` / `source.nat.ip` |
| `identities[].label` / `identities[].type.type` | `actor.user.name` or `device.hostname` | `user.name` / `host.name` |
| `categories[].label` | `query.categories` (custom) | `dns.question.category` (custom) |
| `threats[].label` / `threats[].type` | `malware[].name` / `malware[].classification` | `threat.indicator.description` |
| `url` (proxy) | `http_request.url.url_string` | `url.full` |
| `sha256` (proxy / AMP) | `file.hashes[sha256]` | `file.hash.sha256` |
