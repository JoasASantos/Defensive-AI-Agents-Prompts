# SailPoint ISC fields → OCSF / ECS (main fields)

Check against your tenant's search documents (`GET /v3/search/{index}/{id}` returns one full document).

## `events` index (→ OCSF Account Change 3001 / Entity Management 3004 / Authentication 3002 for AUTH)
| ISC field | OCSF | ECS | Notes |
|---|---|---|---|
| `created` | `time` | `@timestamp` | ISO 8601 UTC |
| `type` | `category_name` / `type_name` | `event.category` | e.g. ACCESS_ITEM, PROVISIONING, AUTH (tenant-specific) |
| `action` | `activity_name` | `event.action` | |
| `technicalName` | `metadata.event_code` | `event.code` | Stable machine name |
| `status` | `status` | `event.outcome` | PASSED / FAILED |
| `actor.name` | `actor.user.name` | `user.name` | Who did it |
| `target.name` | `user.name` (target) | `user.target.name` | Who it was done to |
| `ipAddress` | `src_endpoint.ip` | `source.ip` | When present |
| `attributes.sourceName` | `dst_endpoint.svc_name` / `resource.name` | `service.name` | Source / connected app |
| `id` | `metadata.uid` | `event.id` | |

## `identities` index (→ OCSF User object)
| ISC field | OCSF | ECS |
|---|---|---|
| `id` | `user.uid` | `user.id` |
| `name` | `user.name` | `user.name` |
| `displayName` | `user.full_name` | `user.full_name` |
| `email` | `user.email_addr` | `user.email` |
| `manager.name` | `user.org.owner` (approx.) | `user.manager.name` (custom) |
| `attributes.department` | `user.org.ou_name` | `user.group.name` (approx.) |
| `access[].name` / `.type` / `.privileged` | `user.groups[]` / `privileges[]` | `user.roles` |
| `accounts[].source.name`, `.disabled` | `account.name` / `user.account.type` | `user.domain` (approx.) |
| `attributes.cloudLifecycleState` | `user.state` (custom) | — |

## `accountactivities` index (→ OCSF Account Change 3001)
| ISC field | OCSF | ECS |
|---|---|---|
| `created` / `completed` | `time` / `end_time` | `@timestamp` / `event.end` |
| `requester.name` | `actor.user.name` | `user.name` |
| `recipient.name` | `user.name` | `user.target.name` |
| `action` / `type` | `activity_name` | `event.action` |
| `approvals[].owner.name` | `actor.authorizations` (approx.) | — |
| `stage` / `status` | `status` | `event.outcome` |
