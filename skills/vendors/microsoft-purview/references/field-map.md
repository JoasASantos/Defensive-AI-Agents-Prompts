# Microsoft Purview → OCSF / ECS (main fields)

## Graph `alerts_v2` (DLP / Insider Risk alerts)

| Purview / Graph field | OCSF (Detection Finding 2004 / Data Security Finding) | ECS | Notes |
|---|---|---|---|
| `id` | `finding_info.uid` | `event.id` | |
| `providerAlertId` | `finding_info.product_uid` | `event.reference` | |
| `incidentId` | `finding_info.related_events_uid` / incident uid | `event.group_id` (custom) | Defender incident |
| `title` | `finding_info.title` | `rule.name` | |
| `description` | `finding_info.desc` | `message` | untrusted text |
| `alertPolicyId` | `finding_info.analytic.uid` | `rule.id` | DLP policy / alert policy |
| `serviceSource` | `metadata.product.feature.name` | `event.provider` | `dataLossPrevention` |
| `productName` | `metadata.product.name` | `observer.product` | |
| `severity` | `severity` | `event.severity` (mapped) | informational/low/medium/high |
| `status` | `status` (New/In Progress/Resolved) | `event.kind=alert` + custom status | |
| `classification` / `determination` | `confidence` / `disposition` (custom) | `event.outcome` context | |
| `createdDateTime` | `time` | `@timestamp` | UTC |
| `firstActivityDateTime` / `lastActivityDateTime` | `start_time` / `end_time` | `event.start` / `event.end` | |
| `assignedTo` | `assignee` (custom) | `user.target.name` (custom) | |
| `evidence[]` userEvidence `userAccount.userPrincipalName` | `actor.user.email_addr` | `user.email` | pseudonymized for IRM when enabled |
| `evidence[]` fileEvidence `fileDetails.fileName`, `sha256` | `file.name`, `file.hashes` | `file.name`, `file.hash.sha256` | |
| `evidence[]` mailboxEvidence / analyzedMessageEvidence | `email` | `email.*` | |
| `alertWebUrl` | `finding_info.src_url` | `event.url` | |

## Audit record (Graph `auditLogRecord` / Management Activity API)

| Graph record | Management API (`auditData`) | OCSF (API Activity 6003 / File Activity 1001) | ECS |
|---|---|---|---|
| `createdDateTime` | `CreationTime` | `time` | `@timestamp` |
| `id` | `Id` | `metadata.uid` | `event.id` |
| `operation` | `Operation` | `api.operation` / `activity_name` | `event.action` |
| `auditLogRecordType` | `RecordType` (int) | `metadata.log_name` | `event.category` (custom) |
| `service` | `Workload` | `metadata.product.feature.name` | `event.provider` |
| `userPrincipalName` / `userId` | `UserId` | `actor.user.email_addr` / `actor.user.uid` | `user.email` / `user.id` |
| `userType` | `UserType` | `actor.user.type` | `user.roles` (custom) |
| `clientIp` | `ClientIP` | `src_endpoint.ip` | `source.ip` |
| `objectId` | `ObjectId` | `file.path` / `resource.uid` | `file.path` / `url.full` |
| `auditData.ResultStatus` | `ResultStatus` | `status` | `event.outcome` |
| `auditData.UserAgent` | `UserAgent` | `http_request.user_agent` | `user_agent.original` (untrusted) |
| `organizationId` | `OrganizationId` | `cloud.account.uid` | `cloud.account.id` |

## DLP event (`DLP.All`)

| Field | OCSF (Data Security Finding) | ECS |
|---|---|---|
| `PolicyDetails[].PolicyName` / `PolicyId` | `policy.name` / `policy.uid` | `rule.ruleset` / `rule.uuid` |
| `PolicyDetails[].Rules[].RuleName` / `Severity` / `Actions` | `finding_info.analytic.name` / `severity` / `disposition` | `rule.name` / `event.severity` / `event.action` |
| `...SensitiveInformation[].SensitiveInformationTypeName`, `Count`, `Confidence` | `data_security.data_classification` (custom) | `labels` / custom `dlp.*` |
| `SharePointMetaData.FilePathUrl` / `ExchangeMetaData.Subject`, `To`, `From` | `file.path` / `email.subject`, `email.to`, `email.from` | `file.path` / `email.*` |
| `SensitiveInfoDetectionIsIncluded` | – | – (true only with `ActivityFeed.ReadDlp`) |

Matched sensitive values are data, not evidence to copy: summarize SIT name and count only.
