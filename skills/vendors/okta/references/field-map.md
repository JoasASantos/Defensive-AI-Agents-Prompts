# Okta System Log → OCSF / ECS (main fields)

| Okta field | OCSF | ECS | Notes |
|---|---|---|---|
| `published` | `time` | `@timestamp` | UTC |
| `uuid` | `metadata.uid` | `event.id` | |
| `eventType` | `metadata.event_code` | `event.action` | e.g. `user.session.start` |
| `displayMessage` | `message` | `message` | untrusted text |
| `outcome.result` | `status` (Success/Failure) | `event.outcome` | `SUCCESS`, `FAILURE`, `DENY`, `ALLOW`, `CHALLENGE` |
| `outcome.reason` | `status_detail` | `event.reason` | |
| `severity` | `severity` | `log.level` | |
| `actor.id` | `actor.user.uid` | `user.id` | `00u...` |
| `actor.alternateId` | `actor.user.email_addr` / `user.name` | `user.email` / `user.name` | login |
| `actor.displayName` | `actor.user.full_name` | `user.full_name` | |
| `client.ipAddress` | `src_endpoint.ip` | `source.ip` | |
| `client.geographicalContext.country` / `city` | `src_endpoint.location.country` / `city` | `source.geo.country_name` / `city_name` | |
| `client.userAgent.rawUserAgent` | `http_request.user_agent` | `user_agent.original` | untrusted |
| `client.device` | `device.type` | `host.type` | |
| `securityContext.asNumber` / `asOrg` | `src_endpoint.autonomous_system.number` / `name` | `source.as.number` / `source.as.organization.name` | |
| `securityContext.isProxy` | `src_endpoint.proxy` (flag) | `threat.indicator` context | anonymizer |
| `authenticationContext.externalSessionId` | `session.uid` | `session.id` (custom) | redact in reports |
| `authenticationContext.credentialType` | `auth_protocol` / `mfa` context | `okta.authentication_context.credential_type` | |
| `target[].id` / `type` / `alternateId` | `user` (target) / `resources[]` | `user.target.id` / `okta.target` | list |
| `transaction.id` | `metadata.correlation_uid` | `transaction.id` | |
| `debugContext.debugData.*` | `unmapped` | `okta.debug_context` | risk, behaviors, threatSuspected |

OCSF classes: sign-ins → Authentication (3002); role, group and factor changes → Account Change (3001)
and Group Management (3006).
