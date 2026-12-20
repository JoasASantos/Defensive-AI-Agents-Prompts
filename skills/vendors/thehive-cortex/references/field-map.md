# TheHive / Cortex fields to OCSF / ECS (main fields)

## Case / Alert

| TheHive field | Meaning | OCSF (Incident Finding / Detection Finding) | ECS |
|---|---|---|---|
| `_id` (`~123`), `number` | ID and case number | `finding_info.uid` | `event.id` |
| `title` | Title | `finding_info.title` | `message` / `rule.name` |
| `description` | Markdown description (untrusted) | `finding_info.desc` | `event.reason` |
| `severity` 1-4 | low..critical | `severity_id` (2..5 after mapping) | `event.severity` |
| `tlp`, `pap` | Sharing / action protocol | `metadata.labels` | `labels.tlp` |
| `stage` (`New`,`InProgress`,`Closed`), `status` | Workflow state | `status_id`, `status` | custom |
| `assignee` | Owner | `assignee.name` | `user.name` (case owner, custom) |
| `tags[]` | Tags / taxonomies | `metadata.labels` | `tags` |
| `_createdAt`, `_updatedAt`, `startDate`, `endDate` | Times (epoch ms) | `finding_info.created_time`, `modified_time`, `start_time`, `end_time` | `event.created`, `event.start`, `event.end` |
| `source`, `sourceRef`, `type` (alert) | Origin product and its ID | `metadata.product.name`, `finding_info.src_url`/uid | `observer.product`, `event.reference` |
| `customFields` | Org-specific | `unmapped` | custom |

## Observable

| TheHive field | OCSF Observable | ECS |
|---|---|---|
| `data` | `value` | `threat.indicator.*` / `source.ip`, `url.full`, `file.hash.sha256`... |
| `dataType` (ip, domain, url, hash, mail, filename, fqdn, user-agent, other) | `type_id` | `threat.indicator.type` |
| `ioc` (bool), `sighted` | reputation context | `threat.indicator.confidence` (mapped) |
| `tlp` | `metadata.labels` | `labels.tlp` |
| `reports` (analyzer taxonomies) | `enrichments[]` | `threat.enrichments` |

## Procedure (TTP)

| Field | OCSF | ECS |
|---|---|---|
| `patternId` (T1566.001), `tactic` | `attacks[].technique.uid`, `attacks[].tactic.name` | `threat.technique.id`, `threat.tactic.name` |
| `occurDate` | `attacks[].time` (custom) | `@timestamp` |

## Cortex job / report

| Field | OCSF | ECS |
|---|---|---|
| `analyzerName`, `status` (Success/Failure/InProgress) | `enrichments[].provider`, status | `threat.enrichments.indicator.provider` |
| `report.summary.taxonomies[]` (`level`: info/safe/suspicious/malicious, `namespace`, `predicate`, `value`) | `enrichments[].data`, `reputation` | `threat.enrichments.indicator.*` |
| `report.full` | raw (untrusted) | `event.original` |
