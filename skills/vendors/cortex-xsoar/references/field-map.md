# Cortex XSOAR incident and indicator fields to OCSF / ECS

Main fields only. XSOAR custom fields live under `CustomFields.<machinename>` and vary by content pack.

## Incident

| XSOAR field | Meaning | OCSF (Incident Finding / Detection Finding) | ECS |
|---|---|---|---|
| `id` | Incident ID | `finding_info.uid` | `event.id` |
| `name` | Title | `finding_info.title` | `rule.name` / `message` |
| `type` | Incident type (Phishing, Malware...) | `finding_info.types[]` | `event.category` (mapped) |
| `severity` | 0 unknown, 0.5 info, 1 low, 2 medium, 3 high, 4 critical | `severity_id` (0,1,2,3,4,5 after mapping) | `event.severity` |
| `status` | 0 pending, 1 active, 2 closed, 3 archived | `status_id` | `event.outcome` (n/a) / custom |
| `owner` | Assigned analyst | `assignee.name` | `user.name` (custom `case.assignee`) |
| `occurred` | When the event happened | `time` / `finding_info.first_seen_time` | `@timestamp` |
| `created` | When XSOAR created it | `finding_info.created_time` | `event.created` |
| `modified` | Last change | `finding_info.modified_time` | `event.ingested` (approx.) |
| `closed`, `closeReason`, `closeNotes` | Closure | `end_time`, `status_detail` | `event.end`, custom |
| `sourceBrand`, `sourceInstance` | Integration that fetched it | `metadata.product.name` | `observer.product` |
| `labels[]` | Key/value from the source | `unmapped` | `labels` |
| `rawJSON` | Original source payload | `raw_data` | `event.original` |
| `CustomFields.*` | Hostname, username, src IP, file hash... | `resources[]`, `actor.user`, `src_endpoint.ip` | `host.name`, `user.name`, `source.ip`, `file.hash.sha256` |
| `playbookId` | Attached playbook | n/a | custom |
| `investigationId` | War Room ID (same as incident id) | n/a | custom |

## War Room entry

| Field | OCSF / ECS |
|---|---|
| `id`, `created`, `user` | `metadata.uid`, `time`, `actor.user.name` / `event.id`, `@timestamp`, `user.name` |
| `contents` / `contentsFormat` | `message` (untrusted text) |
| `brand`, `instance` | `metadata.product.name` / `observer.product` |
| `type` (1 note, 4 error...) | custom (TODO-verify enum) |

## Indicator (IocObject)

| Field | OCSF (Observable / Threat Intel) | ECS (`threat.indicator.*`) |
|---|---|---|
| `value` | `observables[].value` | `threat.indicator.(ip|domain|url.full|file.hash.*)` |
| `indicator_type` | `observables[].type_id` | `threat.indicator.type` |
| `score` (0 none, 1 good, 2 suspicious, 3 bad) | `reputation.score_id` | `threat.indicator.confidence` (mapped) |
| `firstSeen`, `lastSeen` | `first_seen_time`, `last_seen_time` | `threat.indicator.first_seen`, `.last_seen` |
| `investigationIDs[]` | related findings | custom |
| `sourceBrands[]` | `metadata.product` | `threat.indicator.provider` |
| `expirationStatus` | n/a | custom |
