# Defender for Cloud: field map to OCSF / ECS (main fields)

## Security alert (`Microsoft.Security/alerts`, `SecurityAlert` table)

| MDC API (`properties.*`) | `SecurityAlert` column | OCSF (Detection Finding 2004) | ECS |
|---|---|---|---|
| `systemAlertId` | `SystemAlertId` | `finding_info.uid` | `event.id` |
| `alertDisplayName` | `AlertName` / `DisplayName` | `finding_info.title` | `rule.name` |
| `alertType` | `AlertType` | `finding_info.analytic.uid` | `rule.id` |
| `description` | `Description` | `finding_info.desc` | `message` |
| `severity` | `AlertSeverity` | `severity` | `event.severity` (map) |
| `status` | `Status` | `status` | `event.outcome` / `kibana.alert.workflow_status` |
| `startTimeUtc` / `endTimeUtc` | `StartTime` / `EndTime` | `finding_info.first_seen_time` / `last_seen_time` | `event.start` / `event.end` |
| `timeGeneratedUtc` | `TimeGenerated` | `time` | `@timestamp` |
| `compromisedEntity` | `CompromisedEntity` | `resources[].name` | `host.name` or `cloud.instance.name` |
| `resourceIdentifiers[].azureResourceId` | `ResourceId` | `resources[].uid` | `cloud.instance.id` / `orchestrator.resource.name` |
| `intent` | `Tactics` | `attacks[].tactic.name` | `threat.tactic.name` |
| `techniques` / `subTechniques` | `Techniques` / `SubTechniques` | `attacks[].technique.uid` / `sub_technique.uid` | `threat.technique.id` / `threat.technique.subtechnique.id` |
| `entities[type=ip].address` | `Entities` | `src_endpoint.ip` (context-dependent) | `source.ip` |
| `entities[type=account].name` | `Entities` | `actor.user.name` | `user.name` |
| `entities[type=process].commandLine` | `Entities` | `process.cmd_line` | `process.command_line` |
| `entities[type=file].name` + `directory` | `Entities` | `file.name` / `file.parent_folder` | `file.name` / `file.directory` |
| `remediationSteps` | `RemediationSteps` | `remediation.desc` | - |
| `alertUri` | `AlertLink` | `finding_info.src_url` | `event.url` |
| subscription (from id) | `_ResourceId` parse | `cloud.account.uid` | `cloud.account.id` |

## Assessment / recommendation (`Microsoft.Security/assessments`, ARG `securityresources`)

| MDC | OCSF (Compliance Finding 2003) | ECS |
|---|---|---|
| `name` (assessment key GUID) | `finding_info.analytic.uid` | `rule.id` |
| `properties.displayName` | `finding_info.title` | `rule.name` |
| `properties.status.code` (Healthy/Unhealthy/NotApplicable) | `compliance.status` (Pass/Fail/N/A) | `result.evaluation` |
| `properties.metadata.severity` | `severity` | `event.severity` |
| `properties.resourceDetails.Id` | `resources[].uid` | `resource.id` |
| `properties.metadata.remediationDescription` | `remediation.desc` | - |
| `properties.metadata.categories` | `finding_info.types` | `rule.category` |

## Activity Log (`AzureActivity`)

| Column | OCSF (API Activity 6003) | ECS |
|---|---|---|
| `TimeGenerated` | `time` | `@timestamp` |
| `Caller` | `actor.user.uid` / `name` | `user.name` / `user.id` |
| `CallerIpAddress` | `src_endpoint.ip` | `source.ip` |
| `OperationNameValue` | `api.operation` | `event.action` |
| `ActivityStatusValue` | `status` | `event.outcome` |
| `_ResourceId` | `resources[].uid` | `cloud.resource.id` (TODO-verify ECS name) |
| `SubscriptionId` | `cloud.account.uid` | `cloud.account.id` |
| `CorrelationId` | `metadata.correlation_uid` | `trace.id` |
