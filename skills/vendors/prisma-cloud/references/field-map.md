# Prisma Cloud → OCSF / ECS field map (main fields)

Config-policy alerts map to OCSF **Compliance Finding (2003)**; audit_event / anomaly alerts to **Detection Finding
(2004)**; RQL event items to **API Activity (6003)**. Field names come from the pan.dev response schemas of
`GET /v2/alert`, `POST /search/config` and `POST /search/event`; nested alert fields are `TODO-verify` against a
real `detailed=true` response.

## Alerts (`/v2/alert`, `/alert/{id}`)

| Prisma field | OCSF | ECS | Notes |
|---|---|---|---|
| `id` (e.g. `P-12345`) | `finding_info.uid` | `event.id` | |
| `status` (`open`, `dismissed`, `snoozed`, `resolved`, `pending_resolution`) | `status` | `event.outcome` (approx.) | |
| `alertTime` / `firstSeen` / `lastSeen` (epoch ms) | `finding_info.created_time` / `first_seen_time` / `last_seen_time` | `@timestamp` | Convert ms → ISO 8601 UTC |
| `policy.name` | `finding_info.title` | `rule.name` | |
| `policy.policyId` | `finding_info.analytic.uid` | `rule.id` | |
| `policy.severity` | `severity` | `event.severity` | informational=1 … critical=5 |
| `policy.policyType` (`config`, `network`, `audit_event`, ...) | `finding_info.types[]` | `event.category` | |
| `policy.recommendation` / `policy.remediable` | `remediation.desc` | — | |
| `resource.id` / `resource.rrn` | `resources[].uid` | `cloud.instance.id` / `cloud.resource.id` (approx.) | |
| `resource.name` | `resources[].name` | `cloud.instance.name` | |
| `resource.resourceType` / `resource.resourceApiName` | `resources[].type` | `cloud.service.name` (approx.) | |
| `resource.account` / `resource.accountId` | `cloud.account.name` / `cloud.account.uid` | `cloud.account.name` / `cloud.account.id` | |
| `resource.region` / `resource.regionId` | `cloud.region` | `cloud.region` | |
| `resource.cloudType` | `cloud.provider` | `cloud.provider` | |
| `dismissalNote`, `reason` | `comment` / `status_detail` | — | |

## Config search items (`POST /search/config`)

| Prisma field | OCSF | ECS |
|---|---|---|
| `id` / `rrn` / `assetId` | `resources[].uid` | `cloud.resource.id` (approx.) |
| `name` | `resources[].name` | `cloud.instance.name` |
| `resourceType` | `resources[].type` | `cloud.service.name` |
| `accountId`, `cloudType`, `regionId` | `cloud.account.uid`, `cloud.provider`, `cloud.region` | `cloud.account.id`, `cloud.provider`, `cloud.region` |
| `tags` | `resources[].labels` | `labels` / `tags` |
| `data` (raw JSON) | `resources[].data` | — |

## Event search items (`POST /search/event`)

| Prisma field | OCSF | ECS |
|---|---|---|
| `eventTs` | `time` | `@timestamp` |
| `name` (operation) | `api.operation` | `event.action` |
| `subject` / `subjectType` | `actor.user.name` / `actor.user.type` | `user.name` / `user.type` (approx.) |
| `accessKey`, `accessKeyUsed` | `actor.user.credential_uid` | `aws.cloudtrail.user_identity.access_key_id` |
| `role` | `actor.session.issuer` (approx.) | — |
| `ip` | `src_endpoint.ip` | `source.ip` |
| `countryName`, `cityName` | `src_endpoint.location.country` / `.city` | `source.geo.country_name` / `.city_name` |
| `userAgentOs`, `userAgentBrowser` | `http_request.user_agent` (approx.) | `user_agent.os.name` / `user_agent.name` |
| `success` | `status` | `event.outcome` |
| `account`, `regionName` | `cloud.account.uid`, `cloud.region` | `cloud.account.id`, `cloud.region` |
| `rawEvent` | `raw_data` | `event.original` |
