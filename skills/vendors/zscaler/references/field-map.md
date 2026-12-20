# Zscaler ZIA NSS fields → OCSF / ECS (main fields)

NSS feed variables are configurable; names below are the common web/firewall/DNS feed fields as parsed by
major SIEM add-ons. Verify against your feed definition.

| ZIA NSS field (web) | Sentinel CEF (`CommonSecurityLog`) | OCSF (HTTP Activity 4002) | ECS |
|---|---|---|---|
| `datetime` / `epochtime` | `TimeGenerated` | `time` | `@timestamp` |
| `login` / `user` | `SourceUserName` | `actor.user.email_addr` / `actor.user.name` | `user.email` / `user.name` |
| `cip` / `src` (client IP) | `SourceIP` | `src_endpoint.ip` | `source.ip` |
| `cintip` (client internal IP) | `SourceTranslatedAddress` (`TODO-verify`) | `src_endpoint.intermediate_ips` | `source.nat.ip` |
| `sip` (server IP) | `DestinationIP` | `dst_endpoint.ip` | `destination.ip` |
| `url` | `RequestURL` | `http_request.url.url_string` | `url.full` |
| `host` / `ehost` | `DestinationHostName` | `http_request.url.hostname` | `url.domain` |
| `reqmethod` / `requestmethod` | `RequestMethod` | `http_request.http_method` | `http.request.method` |
| `respcode` | `DeviceCustomString*` | `http_response.code` | `http.response.status_code` |
| `ua` / `useragent` | `RequestClientApplication` | `http_request.user_agent` | `user_agent.original` |
| `action` (Allowed/Blocked) | `DeviceAction` | `action` / `disposition` | `event.action` / `event.outcome` |
| `urlcat` / `urlcategory` | `DeviceCustomString2` (typical) | `http_request.url.categories` | `url.category` (custom) |
| `urlsupercat` | `DeviceCustomString*` | `http_request.url.category_ids` | `zscaler.urlsupercategory` |
| `threatname` | `DeviceCustomString*` | `malware[].name` | `threat.indicator.name` / `rule.name` |
| `malwarecat` / `malwareclass` | | `malware[].classification_ids` | `threat.software.type` |
| `bamd5` | `FileHash` | `file.hashes[md5]` | `file.hash.md5` |
| `filename`, `filetype` | `FileName`, `FileType` | `file.name`, `file.type` | `file.name`, `file.extension` |
| `reqsize` / `respsize` | `SentBytes` / `ReceivedBytes` | `traffic.bytes_out` / `traffic.bytes_in` | `source.bytes` / `destination.bytes` |
| `urlfilterrulelabel` / `rulelabel` | `DeviceCustomString*` | `policy.name` | `rule.name` |
| `ssldecrypted` | | `tls` presence | `tls.established` (approx.) |
| `appname`, `appclass` | `ApplicationProtocol` (`TODO-verify`) | `app_name` | `network.application` |
| `location`, `dept` | | `device.location` / `actor.user.org` | `observer.geo.name` / `user.department` |

Firewall feed: `csip`/`cdip` → `src_endpoint.ip`/`dst_endpoint.ip`, `csport`/`cdport` →
`src_endpoint.port`/`dst_endpoint.port`, `nwapp`/`nwsvc` → `app_name`/`network.protocol`, `action` →
`disposition`. DNS feed: `req` → `query.hostname` / `dns.question.name`, `res` → `answers` /
`dns.answers.data`, `reqtype` → `query.type` / `dns.question.type`.
