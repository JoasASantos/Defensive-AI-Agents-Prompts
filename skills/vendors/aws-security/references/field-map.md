# AWS → OCSF / ECS field map (main fields)

## CloudTrail (OCSF API Activity 6003)
| CloudTrail | OCSF | ECS |
|---|---|---|
| `eventTime` | `time` | `@timestamp` |
| `eventID` | `metadata.uid` | `event.id` |
| `eventSource` | `api.service.name` | `event.provider` |
| `eventName` | `api.operation` | `event.action` |
| `awsRegion` | `cloud.region` | `cloud.region` |
| `recipientAccountId` | `cloud.account.uid` | `cloud.account.id` |
| `userIdentity.type` | `actor.user.type` | `user.roles` (approx.) / `aws.cloudtrail.user_identity.type` |
| `userIdentity.arn` | `actor.user.uid` | `user.id` / `aws.cloudtrail.user_identity.arn` |
| `userIdentity.userName` | `actor.user.name` | `user.name` |
| `userIdentity.accessKeyId` | `actor.user.credential_uid` | `aws.cloudtrail.user_identity.access_key_id` |
| `userIdentity.sessionContext.sessionIssuer.arn` | `actor.session.issuer` | `aws.cloudtrail.user_identity.session_context.session_issuer.arn` |
| `sessionContext.attributes.mfaAuthenticated` | `actor.session.is_mfa` | `aws.cloudtrail.user_identity.session_context.mfa_authenticated` |
| `sourceIPAddress` | `src_endpoint.ip` | `source.ip` |
| `userAgent` | `http_request.user_agent` | `user_agent.original` |
| `errorCode` / `errorMessage` | `status_code` / `status_detail` (`status` = Failure) | `event.outcome=failure`, `error.code`, `error.message` |
| `requestParameters` | `api.request.data` | `aws.cloudtrail.request_parameters` |
| `responseElements` | `api.response.data` | `aws.cloudtrail.response_elements` |
| `resources[].ARN` | `resources[].uid` | `aws.cloudtrail.resources.arn` |
| `readOnly` | — (derive `activity`) | `aws.cloudtrail.read_only` |

## GuardDuty (OCSF Detection Finding 2004)
| GuardDuty | OCSF | ECS |
|---|---|---|
| `id` | `finding_info.uid` | `event.id` |
| `type` (e.g. `UnauthorizedAccess:IAMUser/…`) | `finding_info.title` / `finding_info.types[]` | `rule.name` |
| `severity` (1.0–10.0) | `severity_id` (Low <4, Medium 4–6.9, High 7–8.9, Critical ≥9) | `event.severity` |
| `createdAt` / `updatedAt` | `finding_info.created_time` / `modified_time` | `@timestamp` / `event.end` |
| `service.eventFirstSeen` / `eventLastSeen` | `finding_info.first_seen_time` / `last_seen_time` | `event.start` / `event.end` |
| `accountId` / `region` | `cloud.account.uid` / `cloud.region` | `cloud.account.id` / `cloud.region` |
| `resource.resourceType` | `resources[].type` | `cloud.service.name` (approx.) |
| `resource.instanceDetails.instanceId` | `resources[].uid` | `cloud.instance.id` |
| `resource.accessKeyDetails.accessKeyId` / `userName` | `actor.user.credential_uid` / `actor.user.name` | `user.name` |
| `service.action.awsApiCallAction.api` | `api.operation` | `event.action` |
| `service.action.*.remoteIpDetails.ipAddressV4` | `src_endpoint.ip` | `source.ip` |
| `…remoteIpDetails.organization.asn` / `asnOrg` | `src_endpoint.autonomous_system.number` / `.name` | `source.as.number` / `source.as.organization.name` |
| `…remoteIpDetails.country.countryName` | `src_endpoint.location.country` | `source.geo.country_name` |
| `service.action.dnsRequestAction.domain` | `query.hostname` | `dns.question.name` |
| `service.count` | `count` | `event.sequence` (approx.) |
| `service.archived` | `status` (Archived/Suppressed) | — |

## Security Hub ASFF (v1)
| ASFF | OCSF | ECS |
|---|---|---|
| `Id` | `finding_info.uid` | `event.id` |
| `Title` / `Description` | `finding_info.title` / `.desc` | `rule.name` / `message` |
| `Severity.Label` | `severity` | `event.severity` |
| `Workflow.Status` | `status` | — |
| `Compliance.Status` / `SecurityControlId` | `compliance.status` / `compliance.control` | `rule.id` |
| `ProductName` / `GeneratorId` | `metadata.product.name` / `finding_info.analytic.uid` | `observer.product` / `rule.uuid` |
| `Resources[].Id` / `Type` / `Region` | `resources[].uid` / `.type` / `cloud.region` | `cloud.resource.id` (custom) |
| `AwsAccountId` | `cloud.account.uid` | `cloud.account.id` |
| `Remediation.Recommendation.Text` | `remediation.desc` | — |
| `FirstObservedAt` / `LastObservedAt` | `first_seen_time` / `last_seen_time` | `event.start` / `event.end` |
Security Hub v2 (`GetFindingsV2`) already returns **OCSF** findings: use the OCSF names directly.
