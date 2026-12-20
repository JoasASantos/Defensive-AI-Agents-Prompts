# Tines case / event fields to OCSF / ECS (main fields)

## Case

| Tines field | Meaning | OCSF (Incident Finding) | ECS |
|---|---|---|---|
| `case_id` | Case ID | `finding_info.uid` | `event.id` |
| `name` | Title | `finding_info.title` | `message` |
| `description` | Markdown (untrusted) | `finding_info.desc` | `event.reason` |
| `status` (open/closed), `sub_status` | Workflow | `status_id`, `status_detail` | custom |
| `priority` (critical/high/medium/low/info) | Priority | `severity_id` (mapped) | `event.severity` (mapped) |
| `assignees[]` | Owners | `assignee` | custom `case.assignee` |
| `tags[]` | Tags | `metadata.labels` | `tags` |
| `fields[]` (key/value custom fields) | Verdict, host, user... | `unmapped` / mapped per field | custom |
| `records[]` | Structured data (IOCs, entities) | `observables[]` | `threat.indicator.*` |
| `created_at`, `updated_at`, `opened_at`, `resolved_at` | Times | `finding_info.created_time`, `modified_time`, `start_time`, `end_time` | `event.created`, `event.start`, `event.end` |
| `team` | Owning team | `metadata.tenant_uid` (approx.) | `organization.name` |
| `activities[]` | Audit of case changes | `metadata` / activity | `event.action` per entry |

## Event (story run data)

| Tines field | OCSF | ECS |
|---|---|---|
| `id`, `created_at` | `metadata.uid`, `time` | `event.id`, `@timestamp` |
| `story_id`, `agent_id` (action) | `metadata.product.feature.uid` | `event.module` / custom |
| `payload` (untrusted JSON) | `raw_data` | `event.original` |

## Audit log

| Tines field | OCSF (API Activity) | ECS |
|---|---|---|
| `operation_name` | `api.operation` | `event.action` |
| `user_email`, `user_id` | `actor.user.email_addr`, `actor.user.uid` | `user.email`, `user.id` |
| `request_ip` | `src_endpoint.ip` | `source.ip` |
| `created_at` | `time` | `@timestamp` |

Field names for audit logs and events: check one real response; exact keys `TODO-verify`.
