# F5 fields to OCSF / ECS (main fields)

Check names against your release and log format (ASM REST, key=value syslog, CEF, Elastic `f5_bigip`, XC JSON).
OCSF class for WAF events: HTTP Activity (4002) with `firewall_rule` / Detection Finding where a signature fired.

## ASM / Advanced WAF request log

| REST field | Syslog / Splunk field | OCSF | ECS | Notes |
|---|---|---|---|---|
| `id` | `support_id` | `metadata.uid` | `event.id` | Support ID shown on the block page |
| `requestDatetime` | `date_time` | `time` | `@timestamp` | Convert to UTC |
| `clientIp` | `ip_client` | `src_endpoint.ip` | `source.ip` | May be the proxy unless XFF is trusted |
| `clientPort` | `src_port` | `src_endpoint.port` | `source.port` | |
| `destinationIp` / `destinationPort` | `dest_ip` / `dest_port` | `dst_endpoint.ip` / `.port` | `destination.ip` / `.port` | VIP |
| `virtualServerName` | `vs_name` | `dst_endpoint.svc_name` | `service.name` | |
| `requestPolicy.name` / `policyName` | `policy_name` | `firewall_rule.name` (policy) | `rule.ruleset` | |
| `method` | `method` | `http_request.http_method` | `http.request.method` | |
| `url` / `uri` | `uri` | `http_request.url.path` | `url.path` | Untrusted |
| `queryString` | `query_string` | `http_request.url.query_string` | `url.query` | Untrusted |
| `host` (header) | `headers` (Host) | `http_request.url.hostname` | `url.domain` | |
| `userAgent` (header) | `headers` | `http_request.user_agent` | `user_agent.original` | Untrusted |
| `responseCode` | `response_code` | `http_response.code` | `http.response.status_code` | |
| `enforcementState.isBlocked` | `request_status` (`blocked`/`passed`/`alerted`) | `action` / `disposition` | `event.action` | |
| `enforcementState.rating` | `violation_rating` | `risk_score` | `event.risk_score` | 1–5 |
| `enforcementState.violations[]` | `violations` | `finding_info.types[]` | `rule.name` | e.g. `VIOL_ATTACK_SIGNATURE` |
| `enforcementState.attackTypeReferences[]` | `attack_type` | `attacks[].technique` (map) | `threat.technique.name` | Map to T1190 etc. |
| signature IDs | `sig_ids`, `sig_names` | `firewall_rule.uid` | `rule.id` | |
| `geoLocation` | `geo_location` | `src_endpoint.location.country` | `source.geo.country_iso_code` | |
| `username` (login page) | `username` | `actor.user.name` | `user.name` | Only with login enforcement |

## AFM (network firewall) log

| F5 field | OCSF (Network Activity) | ECS |
|---|---|---|
| `ip_client` / `src_port` | `src_endpoint.ip` / `.port` | `source.ip` / `.port` |
| `dest_ip` / `dest_port` | `dst_endpoint.ip` / `.port` | `destination.ip` / `.port` |
| `protocol` | `connection_info.protocol_name` | `network.transport` |
| `action` (`Accept`, `Drop`, `Reject`) | `action` / `disposition` | `event.action` |
| `acl_policy_name` / `acl_rule_name` | `firewall_rule.name` | `rule.name` |
| `context_name` | `firewall_rule.condition` | `observer.ingress.zone` |

## Distributed Cloud (XC) security events

| XC field | OCSF | ECS |
|---|---|---|
| `time` / `@timestamp` | `time` | `@timestamp` |
| `req_id` | `metadata.uid` | `event.id` / `http.request.id` |
| `src_ip` | `src_endpoint.ip` | `source.ip` |
| `vh_name` | `dst_endpoint.svc_name` | `service.name` |
| `sec_event_type` (`waf_sec_event`, bot, API, service policy) | `finding_info.types[]` | `event.category` |
| `action` (`allow`, `block`) | `action` | `event.action` |
| `method`, `req_path`, `authority` | `http_request.http_method`, `.url.path`, `.url.hostname` | `http.request.method`, `url.path`, `url.domain` |
| `signatures[].id` / `.name` | `firewall_rule.uid` / `.name` | `rule.id` / `rule.name` |
| `user_agent` | `http_request.user_agent` | `user_agent.original` |
| `country`, `asn` | `src_endpoint.location.country`, `src_endpoint.autonomous_system.number` | `source.geo.country_iso_code`, `source.as.number` |
