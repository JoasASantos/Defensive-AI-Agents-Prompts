# Google SCC: field map to OCSF / ECS (main fields)

## Finding (`listFindingsResults[].finding`)

| SCC v2 field | OCSF (Detection 2004 / Vulnerability 2002 / Compliance 2003) | ECS |
|---|---|---|
| `name` | `finding_info.uid` | `event.id` |
| `canonicalName` | `finding_info.uid_alt` | - |
| `category` | `finding_info.title` / `finding_info.analytic.name` | `rule.name` |
| `findingClass` (THREAT, VULNERABILITY, MISCONFIGURATION, OBSERVATION, TOXIC_COMBINATION...) | `class_uid` choice / `finding_info.types` | `event.category` |
| `severity` (CRITICAL, HIGH, MEDIUM, LOW) | `severity` | `event.severity` (map) |
| `state` (ACTIVE, INACTIVE) | `status` | `event.outcome` / workflow status |
| `mute` (MUTED, UNMUTED, UNDEFINED) | `status_detail` | - |
| `eventTime` | `time` / `finding_info.last_seen_time` | `@timestamp` |
| `createTime` | `finding_info.created_time` | `event.created` |
| `resourceName` | `resources[].uid` | `cloud.resource.id` (TODO-verify ECS) |
| `parent` (source) | `metadata.product.feature.name` | `observer.product` |
| `description` | `finding_info.desc` | `message` |
| `nextSteps` | `remediation.desc` | - |
| `mitreAttack.primaryTactic` / `primaryTechniques` | `attacks[].tactic` / `attacks[].technique` | `threat.tactic.name` / `threat.technique.id` |
| `access.principalEmail` | `actor.user.email_addr` | `user.email` |
| `access.callerIp` | `src_endpoint.ip` | `source.ip` |
| `access.methodName` / `serviceName` | `api.operation` / `api.service.name` | `event.action` |
| `access.userAgent` | `http_request.user_agent` | `user_agent.original` |
| `processes[].binary.path` / `args` | `process.file.path` / `process.cmd_line` | `process.executable` / `process.args` |
| `indicator.ipAddresses` / `domains` | `observables[]` | `threat.indicator.ip` / `.domain` |
| `vulnerability.cve.id` / `cvssv3.baseScore` | `vulnerabilities[].cve.uid` / `cvss.base_score` | `vulnerability.id` / `vulnerability.score.base` |
| `kubernetes.pods[].name`, `ns` | `resources[]` (k8s) | `orchestrator.resource.name` / `orchestrator.namespace` |
| `attackExposure.score` | `risk_score` | `risk.calculated_score` |
| `externalUri` | `finding_info.src_url` | `event.url` |

## Resource (`listFindingsResults[].resource`)

| SCC field | OCSF | ECS |
|---|---|---|
| `name` | `resources[].uid` | `cloud.resource.id` |
| `type` | `resources[].type` | - |
| `gcpMetadata.project` / `projectDisplayName` | `cloud.account.uid` / `cloud.account.name` | `cloud.project.id` / `cloud.project.name` |
| `gcpMetadata.organization` | `cloud.org.uid` | `cloud.account.id` (org-level) |
| `location` | `cloud.region` | `cloud.region` |

## Audit log entry (`LogEntry` with `protoPayload` AuditLog)

| Field | OCSF (API Activity 6003) | ECS |
|---|---|---|
| `timestamp` | `time` | `@timestamp` |
| `protoPayload.authenticationInfo.principalEmail` | `actor.user.email_addr` | `user.email` |
| `protoPayload.requestMetadata.callerIp` | `src_endpoint.ip` | `source.ip` |
| `protoPayload.requestMetadata.callerSuppliedUserAgent` | `http_request.user_agent` | `user_agent.original` |
| `protoPayload.methodName` | `api.operation` | `event.action` |
| `protoPayload.serviceName` | `api.service.name` | `event.provider` |
| `protoPayload.resourceName` | `resources[].uid` | - |
| `protoPayload.status.code` | `status_code` | `event.outcome` (0 = success) |
| `resource.labels.project_id` | `cloud.account.uid` | `cloud.project.id` |
| `insertId` | `metadata.uid` | `event.id` |
