# Bitdefender GravityZone fields to OCSF / ECS (main fields)

Fields from the Public API responses (`getIncidentsList` / `getIncident`, `getEndpointsList` /
`getManagedEndpointDetails`, `getQuarantineItemsList`). Nested `details` content differs by incident type and release:
check against a real response before relying on a path (`TODO-verify` where marked).

## Incidents (incidents v1.2)

| GravityZone field | OCSF (Detection Finding / Incident Finding) | ECS | Notes |
|---|---|---|---|
| `incidentId` | `finding_info.uid` | `event.id` | 24-hex ID used by `getIncident` |
| `incidentNumber` | `finding_info.title` suffix / `incident.uid` (custom) | `event.reference` | Human-facing number |
| `incidentType` | `class_name` | `event.kind` | `incident` = endpoint (EDR), `extendedIncident` = organization (XDR) |
| `status` | `status` | `kibana.alert.workflow_status` | `open`, `in_progress`, `closed`, `false_positive`, `closed_mdr_reviewed` |
| `priority` | `priority` | `event.severity` (mapped) | `unknown`, `low`, `medium`, `high`, `critical` |
| `severityScore` | `risk_score` | `event.risk_score` | 1–100 |
| `mainAction` | `disposition` | `event.action` | `reported`, `blocked`, `partially_blocked` |
| `attackTypes` | `finding_info.types` | `threat.tactic.name` (approx.) | |
| `created` / `lastUpdated` | `time` / `modified_time` | `@timestamp` / `event.ingested` (approx.) | ISO 8601 |
| `lastProcessed`, `lastIncidentChange`, `lastClosed` | `modified_time` (variants) | — | |
| `assignee` | `assignee.name` | `user.name` (assignee) | |
| `company` | `metadata.tenant_uid` | `organization.id` | |
| `incidentLink` | `finding_info.src_url` | `event.url` | Console deep link |
| `details.detectionName` | `finding_info.analytic.name` | `rule.name` | `TODO-verify` path |
| `details.computerName` / `details.computerIp` | `device.hostname` / `device.ip` | `host.name` / `host.ip` | `TODO-verify` path |

## Endpoints (network area)

`id`, `name`, `isIsolated` are used by the docs and the WYRE-AI server; other endpoint field names are `TODO-verify`
against a real `getManagedEndpointDetails` response.

| GravityZone field | OCSF | ECS |
|---|---|---|
| `id` / `endpointId` | `device.uid` | `host.id` |
| `name` | `device.hostname` | `host.name` |
| `fqdn` | `device.domain` + hostname | `host.hostname` |
| `ip` / `macs` | `device.ip` / `device.mac` | `host.ip` / `host.mac` |
| `operatingSystemVersion` | `device.os.name` / `.version` | `host.os.full` |
| `isIsolated` | `device.is_managed` n/a → custom `containment_state` | — |
| `policy.name`, `policy.applied` | `device.policy` (custom) | — |
| `agent` / product version, outdated flag | `device.agent_list[].version` | `agent.version` |
| `lastSuccessfulScan` | custom | — |
| `group` / `parentId` | `device.groups[]` | `host.group` (custom) |

## Quarantine items

| GravityZone field | OCSF (File) | ECS | Notes |
|---|---|---|---|
| `endpointId`, `endpointName` | `device.uid`, `device.hostname` | `host.id`, `host.name` | |
| `threatName` | `malware[].name` | `threat.software.name` | |
| `details.filePath` | `file.path` | `file.path` | `TODO-verify` path |
| file hash | `file.hashes[]` | `file.hash.sha256` | `TODO-verify` field name |
| `quarantinedOn` | `time` | `@timestamp` | |

## Blocklist items

| GravityZone field | OCSF | ECS |
|---|---|---|
| hash value, `hashType` (1 = SHA256, 2 = MD5) | `file.hashes[].value` / `.algorithm_id` | `file.hash.sha256` / `.md5` |
| `sourceInfo` | `comment` | `event.reason` |
