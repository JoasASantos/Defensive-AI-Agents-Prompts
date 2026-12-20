# Google Workspace Reports activity → OCSF / ECS (main fields)

| Reports field | OCSF | ECS | Notes |
|---|---|---|---|
| `id.time` | `time` | `@timestamp` | UTC RFC 3339 |
| `id.uniqueQualifier` | `metadata.uid` | `event.id` | |
| `id.applicationName` | `metadata.product.feature.name` | `event.dataset` (e.g. `google_workspace.login`) | |
| `events[].name` | `activity_name` / `metadata.event_code` | `event.action` | `login_failure`, `download`... |
| `events[].type` | `category_name` (approx.) | `event.category` | |
| `actor.email` | `actor.user.email_addr` | `user.email` | |
| `actor.profileId` | `actor.user.uid` | `user.id` | |
| `actor.callerType` | `actor.user.type` | `user.type` (custom) | `USER` / `KEY` |
| `ipAddress` | `src_endpoint.ip` | `source.ip` | |
| `events[].parameters[login_type]` | `auth_protocol` | `google_workspace.login.type` | |
| `events[].parameters[is_suspicious]` | `risk_level` (flag) | `google_workspace.login.is_suspicious` | |
| `events[].parameters[login_challenge_method]` | `mfa` detail | `google_workspace.login.challenge_method` | |
| `events[].parameters[doc_id/doc_title]` | `file.uid` / `file.name` | `file.id` / `file.name` | Drive; untrusted title |
| `events[].parameters[visibility]` | `unmapped` | `google_workspace.drive.visibility` | |
| `events[].parameters[target_user]` | `user` (target) | `user.target.email` | |
| `events[].parameters[client_id/app_name/scope]` | `app.uid` / `app.name` / `unmapped` | `google_workspace.token.client.id` / `app_name` / `scope` | |

Alert Center `alert`: `alertId` → `finding_info.uid`, `type` → `finding_info.title`, `createTime` → `time`,
`source` → `metadata.product.name`, `data` → `unmapped` (OCSF Detection Finding 2004).

OCSF classes: `login` → Authentication (3002); `user_accounts`, `admin` role changes → Account Change (3001);
`drive` → File Activity (1001) / Web Resources Activity; `token` → Authorize Session (3003).
