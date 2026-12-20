# Microsoft Entra ID → OCSF / ECS (main fields)

## Sign-in (Graph `signIn` / Sentinel `SigninLogs`) → OCSF Authentication (3002)

| Graph field | Sentinel column | OCSF | ECS |
|---|---|---|---|
| `createdDateTime` | `TimeGenerated` | `time` | `@timestamp` |
| `id` | `Id` | `metadata.uid` | `event.id` |
| `correlationId` | `CorrelationId` | `metadata.correlation_uid` | `trace.id` |
| `userPrincipalName` | `UserPrincipalName` | `user.email_addr` / `user.name` | `user.name` / `user.email` |
| `userId` | `UserId` | `user.uid` | `user.id` |
| `ipAddress` | `IPAddress` | `src_endpoint.ip` | `source.ip` |
| `location.countryOrRegion` / `city` | `Location`, `LocationDetails` | `src_endpoint.location.country` / `city` | `source.geo.country_iso_code` / `city_name` |
| `appDisplayName` / `appId` | `AppDisplayName` / `AppId` | `service.name` / `service.uid` (or `app_name`) | `azure.signinlogs.properties.app_display_name` |
| `resourceDisplayName` | `ResourceDisplayName` | `dst_endpoint.svc_name` | `azure.signinlogs.properties.resource_display_name` |
| `clientAppUsed` | `ClientAppUsed` | `auth_protocol` (approx.) | `azure.signinlogs.properties.client_app_used` |
| `status.errorCode` | `ResultType` | `status_code` | `event.outcome` (0 = success) |
| `status.failureReason` | `ResultDescription` | `status_detail` | `event.reason` |
| `deviceDetail.operatingSystem` / `browser` | `DeviceDetail` | `device.os.name` / `http_request.user_agent` | `user_agent.os.name` / `user_agent.name` |
| `deviceDetail.isCompliant` / `isManaged` | `DeviceDetail` | `device.is_compliant` / `device.is_managed` | n/a |
| `conditionalAccessStatus` | `ConditionalAccessStatus` | `unmapped` | `azure.signinlogs.properties.conditional_access_status` |
| `riskLevelDuringSignIn`, `riskEventTypes_v2` | `RiskLevelDuringSignIn`, `RiskEventTypes_V2` | `risk_level`, `unmapped` | `azure.signinlogs.properties.risk_level_during_signin` |
| `isInteractive` | `IsInteractive` / separate non-interactive table | `is_remote` (n/a) / `logon_type` | n/a |

## Directory audit (`directoryAudit` / `AuditLogs`) → OCSF Account Change (3001) / Group Management (3006)

| Graph field | Sentinel column | OCSF | ECS |
|---|---|---|---|
| `activityDateTime` | `TimeGenerated` | `time` | `@timestamp` |
| `activityDisplayName` | `OperationName` | `activity_name` / `metadata.event_code` | `event.action` |
| `category` | `Category` | `category_name` | `event.category` |
| `result` | `Result` | `status` | `event.outcome` |
| `initiatedBy.user.userPrincipalName` / `.app.displayName` | `InitiatedBy` | `actor.user.name` / `actor.app_name` | `user.name` |
| `targetResources[].id`, `.displayName`, `.modifiedProperties` | `TargetResources` | `user` (target) / `resources[]` | `user.target.*` |
| `initiatedBy.user.ipAddress` | `InitiatedBy.user.ipAddress` | `src_endpoint.ip` | `source.ip` |
