# ServiceNow SIR / CMDB / sys_user fields → OCSF / ECS (main fields only)

Field names are platform defaults; SIR fields and choice values differ by release and customization. Verify with
`servicenow_secops_api.py table sys_dictionary --query 'name=sn_si_incident' --fields element,column_label` or a
sample record. OCSF classes: Incident Finding (2005) for cases, Device / User objects for CMDB and users.

## Security incident (`sn_si_incident`) → case model
| ServiceNow | OCSF (Incident Finding) | ECS | Notes |
|---|---|---|---|
| `number` | `finding_info.uid` | `event.id` / `case.id` (custom) | SIR0010001 |
| `sys_id` | `metadata.uid` | `event.reference` | Needed for PATCH and journal |
| `short_description` | `finding_info.title` | `message` | Untrusted text |
| `description` | `finding_info.desc` | `event.reason` | Untrusted text |
| `state`, `substate` | `status`, `status_detail` | `event.outcome` (custom map) | Map values via `sys_choice` |
| `priority` / `severity` | `priority`, `severity_id` | `event.severity` | 1 = critical |
| `risk_score` | `risk_score` | `risk.calculated_score` | |
| `category`, `subcategory` | `finding_info.types[]` | `event.category` (custom) | |
| `assigned_to`, `assignment_group` | `assignee`, `assignee_group` | `user.name` (assignee, custom) | References |
| `opened_at`, `closed_at` | `start_time` / `created_time`, `end_time` | `event.start`, `event.end` | Instance TZ: convert to UTC |
| `sys_updated_on` | `modified_time` | `event.ingested` (approx.) | |
| `cmdb_ci` | `resources[]` / `device.uid` | `host.id` | Dot-walk for name |
| `affected_user` | `actor.user` / `users[]` | `user.id` | TODO-verify field name |
| `mitre_tactic`, `mitre_technique` | `attacks[].tactic.uid`, `attacks[].technique.uid` | `threat.tactic.id`, `threat.technique.id` | If populated |
| `work_notes` / `comments` (`sys_journal_field.value`) | `comment` (custom) | `event.original` (no) / custom | Untrusted text |

## CMDB (`cmdb_ci`, `cmdb_ci_computer`, `cmdb_ci_server`) → device / asset
| ServiceNow | OCSF | ECS | Notes |
|---|---|---|---|
| `name`, `fqdn` | `device.name`, `device.hostname` | `host.name`, `host.hostname` | |
| `ip_address` | `device.ip` | `host.ip` | Often stale |
| `mac_address` | `device.mac` | `host.mac` | |
| `os`, `os_version` | `device.os.name`, `device.os.version` | `host.os.name`, `host.os.version` | |
| `sys_class_name` | `device.type` | `host.type` | |
| `owned_by`, `managed_by`, `support_group` | `device.owner` | `host.owner` (custom) | Owner for notifications |
| `business_criticality` | `device.risk_level` / criticality label | `host.risk.static_level` (custom) | 1 = most critical |
| `environment` | `device.groups[]` / label | `labels.environment` | Production / Test / Dev |
| `serial_number` | `device.hw_info.serial_number` | `host.serial` (custom) | |

## Users (`sys_user`) → user
| ServiceNow | OCSF | ECS | Notes |
|---|---|---|---|
| `user_name` | `user.name` | `user.name` | |
| `email` | `user.email_addr` | `user.email` | Minimize in output |
| `name` | `user.full_name` | `user.full_name` | |
| `title`, `department` | `user.org.ou_name` | `user.roles` (no) / `organization.name` (custom) | HR context |
| `manager` | custom | custom | |
| `active`, `locked_out` | `user.account.status` (custom) | custom | |
| `vip` | label | label | Raises severity |
| `last_login_time` | `user.last_login_time` (custom) | custom | ServiceNow login only, not IdP |
