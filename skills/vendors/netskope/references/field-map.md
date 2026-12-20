# Netskope event fields → OCSF / ECS (main fields)

Netskope fields as returned by REST v2 events/alerts and Log Streaming. Verify names in your tenant schema.

| Netskope field | OCSF | ECS |
|---|---|---|
| `timestamp` (Unix s) | `time` | `@timestamp` |
| `_id` | `metadata.uid` | `event.id` |
| `type` (page / application / network / alert) | `class_uid` (HTTP 4002 / Web Resource 6001 / Network 4001 / Detection 2004) | `event.category` |
| `alert_type` | `finding_info.types` | `event.kind=alert`, `rule.category` |
| `alert_name` / `policy` | `finding_info.title` / `policy.name` | `rule.name` |
| `action` (allow / block / alert / useralert) | `disposition` | `event.action` |
| `user` / `ur_normalized` | `actor.user.email_addr` | `user.email` |
| `srcip` / `userip` | `src_endpoint.ip` | `source.ip` |
| `dstip` | `dst_endpoint.ip` | `destination.ip` |
| `srcport` / `dstport` | `src_endpoint.port` / `dst_endpoint.port` | `source.port` / `destination.port` |
| `src_country`, `src_location` | `src_endpoint.location.country/city` | `source.geo.country_iso_code` / `source.geo.city_name` |
| `url` / `domain` | `http_request.url.url_string` / `url.hostname` | `url.full` / `url.domain` |
| `useragent` | `http_request.user_agent` | `user_agent.original` |
| `app` / `appcategory` | `web_resources[].type` / `app_name` | `network.application` / `cloud.service.name` |
| `instance_id` | `cloud.account.uid` (app instance) | `cloud.account.id` |
| `activity` (Upload, Download, Share, Login, Delete…) | `activity_name` | `event.action` |
| `object`, `object_type`, `file_type`, `file_size` | `web_resources[].name`, `file.name`, `file.type`, `file.size` | `file.name`, `file.mime_type`, `file.size` |
| `md5`, `sha256` | `file.hashes` | `file.hash.md5`, `file.hash.sha256` |
| `malware_name`, `malware_type` | `malware[].name`, `malware[].classification_ids` | `threat.software.name`, `threat.software.type` |
| `dlp_profile`, `dlp_rule`, `dlp_incident_id` | `data_security.detection_system` / `policy.name` / `finding_info.uid` | `rule.ruleset`, `rule.name`, `event.reference` |
| `severity` | `severity` | `event.severity` |
| `access_method` (Client, Reverse Proxy, API Connector, IPsec, GRE) | `metadata.product.feature.name` | `observer.type` (approx.) |
| `device`, `os`, `browser` | `device.name`, `device.os.name`, `http_request.user_agent` | `host.name`, `host.os.name`, `user_agent.name` |
| `bytes` / `client_bytes` / `server_bytes` | `traffic.bytes` / `bytes_out` / `bytes_in` | `network.bytes` / `source.bytes` / `destination.bytes` |
