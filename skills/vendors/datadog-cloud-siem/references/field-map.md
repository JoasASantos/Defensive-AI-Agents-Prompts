# Datadog standard attributes → OCSF / ECS (main fields)

Datadog standard attributes are a naming convention applied by pipelines; not every source is remapped.
Check the facet list or `get_datadog_security_signals_schema` for your org.

| Concept | Datadog | OCSF | ECS |
|---|---|---|---|
| Event time | `@timestamp` / `timestamp` | `time` | `@timestamp` |
| Log source | `source` | `metadata.product.name` | `event.module` / `event.dataset` |
| Host | `host` | `device.hostname` | `host.name` |
| Service | `service` | `metadata.product.feature.name` (approx.) | `service.name` |
| Severity / status | `status` | `severity` | `log.level` |
| User name | `@usr.name` | `actor.user.name` / `user.name` | `user.name` |
| User ID | `@usr.id` | `actor.user.uid` | `user.id` |
| User email | `@usr.email` | `user.email_addr` | `user.email` |
| Client IP | `@network.client.ip` | `src_endpoint.ip` | `source.ip` |
| Client port | `@network.client.port` | `src_endpoint.port` | `source.port` |
| Destination IP | `@network.destination.ip` | `dst_endpoint.ip` | `destination.ip` |
| Client geo country | `@network.client.geoip.country.iso_code` | `src_endpoint.location.country` | `source.geo.country_iso_code` |
| Event name | `@evt.name` | `activity_name` / `api.operation` | `event.action` |
| Event category | `@evt.category` | `category_name` | `event.category` |
| Outcome | `@evt.outcome` | `status` | `event.outcome` |
| HTTP method | `@http.method` | `http_request.http_method` | `http.request.method` |
| HTTP status | `@http.status_code` | `http_response.code` | `http.response.status_code` |
| URL | `@http.url` | `http_request.url.url_string` | `url.full` |
| User agent | `@http.useragent` | `http_request.user_agent` | `user_agent.original` |
| Cloud account (CloudTrail) | `@userIdentity.accountId` | `cloud.account.uid` | `cloud.account.id` |
| Signal rule | `@workflow.rule.name` / `@workflow.rule.id` | `finding_info.title` / `finding_info.analytic.uid` | `rule.name` / `rule.id` |
| Signal triage state | `@workflow.triage.state` | `status` (finding) | `kibana.alert.workflow_status` (approx.) |
