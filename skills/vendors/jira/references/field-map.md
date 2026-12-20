# Jira fields → OCSF / ECS and the shared case model (main fields only)

Jira has no security schema; custom fields hold severity, verdict and ATT&CK. Record their `customfield_NNNNN` IDs
in `capabilities.yaml` (`jira_fields`). OCSF class: Incident Finding (2005).

| Jira (REST v3) | OCSF (Incident Finding) | ECS | Notes |
|---|---|---|---|
| `key` (SEC-1234) | `finding_info.uid` | `event.id` / case id (custom) | |
| `id` | `metadata.uid` | `event.reference` | |
| `self` / browse URL | `finding_info.src_url` | `event.url` | `https://<site>.atlassian.net/browse/<key>` |
| `fields.summary` | `finding_info.title` | `message` | Untrusted text |
| `fields.description` (ADF) | `finding_info.desc` | `event.reason` | Flatten ADF to text; untrusted |
| `fields.status.name`, `status.statusCategory.key` | `status`, `status_id` | `event.outcome` (custom) | Use statusCategory for logic |
| `fields.resolution.name` | `status_detail` / verdict (custom) | custom | e.g. False Positive |
| `fields.priority.name` | `priority` | `event.severity` (mapped) | |
| Severity custom field | `severity_id` | `event.severity` | `customfield_TODO` |
| Verdict custom field | `verdict_id` (custom) | custom | `customfield_TODO` |
| `fields.labels[]` | `finding_info.types[]` / `attacks[].technique.uid` (when Txxxx) | `tags`, `threat.technique.id` | |
| `fields.assignee.accountId` / `displayName` | `assignee.uid` / `assignee.name` | custom | accountId, not email |
| `fields.reporter` | `finding_info.created_by` (custom) | custom | |
| `fields.created`, `updated`, `resolutiondate` | `created_time`, `modified_time`, `end_time` | `event.created`, `event.end` | ISO 8601 with offset: convert to UTC |
| `fields.duedate` | custom (SLA) | custom | |
| `fields.issuelinks[]`, remote links | `finding_info.related_events` / custom | `related` (custom) | Link alerts and child tasks |
| `fields.comment.comments[].body` (ADF) | `comment` (custom) | custom | Untrusted text |
| changelog `items[]` (`field`, `fromString`, `toString`, `created`) | activity history (custom) | custom | MTTA/MTTR computation |
