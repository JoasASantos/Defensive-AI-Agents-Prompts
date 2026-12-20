# PingOne field map → OCSF / ECS (main fields)

PingOne activity (audit) objects mapped to OCSF Authentication (3002) / Account Change (3001) and ECS.
Verify names against a real event: the SIEM connector may flatten them (`actors_user_name_s`, `actors.user.name`).

| PingOne activity field | OCSF | ECS | Notes |
|---|---|---|---|
| `id` | `metadata.uid` | `event.id` | |
| `recordedAt` | `time` | `@timestamp` | UTC ISO 8601 |
| `createdAt` | `metadata.logged_time` | `event.created` | |
| `correlationId` | `metadata.correlation_uid` | `trace.id` | Ties events of one sign-on transaction |
| `action.type` | `activity_name` | `event.action` | e.g. user/auth/device/role events |
| `action.description` | `message` | `message` | |
| `result.status` | `status` | `event.outcome` | SUCCESS / FAILED |
| `result.description` | `status_detail` | `event.reason` | |
| `actors.user.id` | `actor.user.uid` | `user.id` | Who did it |
| `actors.user.name` | `actor.user.name` | `user.name` | |
| `actors.client.id` / `.name` | `actor.app_uid` / `actor.app_name` | `client.user.id` / `service.name` | Worker or application |
| `resources[].id` / `.type` / `.name` | `user.uid` / `user.type` / `user.name` (target) | `user.target.id` / `user.target.name` | Target of the change |
| `resources[].population.id` | `user.org.ou_uid` | `organization.id` | |
| source IP (field name `TODO-verify`) | `src_endpoint.ip` | `source.ip` | |
| user agent (`TODO-verify`) | `http_request.user_agent` | `user_agent.original` | |
| `environment.id` | `cloud.account.uid` | `cloud.account.id` | |

User object (`GET /users`):

| PingOne user field | OCSF `user` | ECS |
|---|---|---|
| `id` | `uid` | `user.id` |
| `username` | `name` | `user.name` |
| `email` | `email_addr` | `user.email` |
| `enabled` | — (`is_enabled` in some profiles) | — |
| `population.id` | `org.ou_uid` | `user.domain` / `organization.id` |
| `lastSignOn.at` / `.remoteIp` (`TODO-verify`) | `last_login_time` | — |

Session object: `id` → `session.uid`, `createdAt` → `session.created_time`, `lastSignOn` → `session.*` (`TODO-verify`).
MFA device: `id`, `type` (SMS, EMAIL, TOTP, MOBILE, FIDO2…), `status`, `createdAt` → OCSF `device`/`auth_factor` (`factor_type`).
