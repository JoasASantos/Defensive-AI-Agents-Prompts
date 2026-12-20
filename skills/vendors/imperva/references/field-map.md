# Imperva Cloud WAF fields to OCSF / ECS (main fields)

## Visits API (`/api/visits/v1`, SessionItem / ActionItem / ThreatItem)

| Imperva field | OCSF (HTTP Activity / Detection Finding) | ECS | Notes |
|---|---|---|---|
| `id` | `metadata.uid` | `event.id` | Visit (session) ID; evidence `ref` |
| `siteId` | `dst_endpoint.uid` / `resources[].uid` | `service.id` | |
| `startTime` / `endTime` | `start_time` / `end_time` | `event.start` / `event.end` | Epoch ms |
| `clientIPs[]` | `src_endpoint.ip` | `source.ip` | Can be several per visit |
| `country` / `countryCode` | `src_endpoint.location.country` | `source.geo.country_iso_code` | |
| `userAgent` | `http_request.user_agent` | `user_agent.original` | Untrusted |
| `clientApplication` / `clientType` | `http_request.user_agent` (parsed) / custom | `user_agent.name` | Imperva client classification (browser, bot...) |
| `entryPage` / `entryReferer` | `http_request.url.url_string` / `http_request.referrer` | `url.full` / `http.request.referrer` | |
| `servedVia` | `metadata.product.feature.name` (PoP) | `observer.name` | Imperva PoP |
| `actions[].url` | `http_request.url.path` | `url.path` | |
| `actions[].queryString` / `postData` | `http_request.url.query_string` / `http_request.body` | `url.query` / `http.request.body.content` | Attacker payload: quote only |
| `actions[].httpStatus` | `http_response.code` | `http.response.status_code` | |
| `actions[].requestResult` | `disposition` / `action` | `event.action` / `event.outcome` | e.g. blocked vs passed |
| `actions[].threats[].securityRule` | `finding_info.title` / `firewall_rule.uid` | `rule.name` / `rule.id` | e.g. `api.threats.sql_injection` |
| `actions[].threats[].securityRuleAction` | `action` | `event.action` | e.g. `api.threats.action.block_request` |
| `actions[].threats[].attackCodes` | `finding_info.types` | `rule.ruleset` | |
| `actions[].incidentId` | `finding_info.related_events` / `incident.uid` | `event.reference` | Links to Attack Analytics |

## SIEM log stream (CEF, common keys)

| CEF key | OCSF | ECS | Notes |
|---|---|---|---|
| `src` / `cpt` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` | |
| `request` / `requestMethod` | `http_request.url.url_string` / `http_request.http_method` | `url.full` / `http.request.method` | |
| `act` | `disposition` | `event.action` | e.g. `REQ_PASSED`, `REQ_BLOCKED` (`TODO-verify`) |
| `cs1`..`cs*` with `cs*Label` | depends on label | depends on label | Read the label, not the position |
| `suid` / `siteid` | `dst_endpoint.uid` | `service.id` | `TODO-verify` key names |
| `fileId` / `sessionid` | `metadata.uid` | `event.id` | |

## Configuration objects

| Imperva field | OCSF | ECS |
|---|---|---|
| Site `id`, `name`, `accountId` | `resources[].uid` / `.name` / `cloud.account.uid` | `service.id` / `service.name` / `cloud.account.id` |
| Domain `name`, `cname` | `resources[].name` | `url.domain` |
| Policy `id`, `name`, `policyType` (ACL, WHITELIST, WAF_RULES) | `policy.uid` / `.name` / `.type` | `rule.ruleset` |
| ACL rule `id` (`api.acl.blacklisted_ips`...), `ips[]` | `firewall_rule.uid` / `firewall_rule.condition` | `rule.id` |
