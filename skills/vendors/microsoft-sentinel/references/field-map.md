# Microsoft Sentinel field map (main fields → OCSF / ECS)

Sentinel stores data per table; there is no single schema. The ASIM (Advanced Security Information Model)
normalized parsers (`_Im_Authentication`, `_Im_NetworkSession`, `_Im_ProcessEvent`, `_Im_Dns`, `_Im_WebSession`,
`_Im_FileEvent`, `_Im_AuditEvent`) give vendor-neutral names; use them for cross-source hunts when deployed.

## Common / incident

| Sentinel | OCSF | ECS |
|---|---|---|
| `TimeGenerated` (analytics) / `Timestamp` (Defender AH) | `time` | `@timestamp` |
| `SecurityIncident.IncidentNumber`, `IncidentName` | `finding_info.uid` | `event.id` |
| `SecurityIncident.Severity` | `severity` | `event.severity` (numeric) / `log.level` |
| `SecurityIncident.Status`, `Classification` | `status`, `disposition` | `event.outcome` (approx.) |
| `SecurityAlert.AlertName`, `Tactics`, `Techniques` | `finding_info.title`, `attacks[].tactic`, `attacks[].technique` | `rule.name`, `threat.tactic.name`, `threat.technique.id` |
| `SecurityAlert.Entities` (JSON) | `resources[]` / `observables[]` | `related.*` |

## Identity (SigninLogs / AuditLogs)

| Sentinel | OCSF | ECS |
|---|---|---|
| `UserPrincipalName` | `user.email_addr` / `user.name` | `user.email` / `user.name` |
| `UserId` | `user.uid` | `user.id` |
| `IPAddress` | `src_endpoint.ip` | `source.ip` |
| `LocationDetails.countryOrRegion` | `src_endpoint.location.country` | `source.geo.country_iso_code` |
| `AutonomousSystemNumber` | `src_endpoint.autonomous_system.number` | `source.as.number` |
| `AppDisplayName` | `service.name` / `dst_endpoint.svc_name` | `service.name` |
| `ResultType` (`"0"` = success) | `status_code`, `status` | `event.outcome` |
| `AuthenticationRequirement`, `MfaDetail` | `is_mfa`, `auth_factors[]` | — |
| `UserAgent` | `http_request.user_agent` | `user_agent.original` |
| `AuditLogs.OperationName` | `activity_name` | `event.action` |
| `AuditLogs.InitiatedBy.user.userPrincipalName` | `actor.user.name` | `user.name` (actor) |

## Endpoint (Defender tables: DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents)

| Sentinel | OCSF | ECS |
|---|---|---|
| `DeviceName`, `DeviceId` | `device.hostname`, `device.uid` | `host.name`, `host.id` |
| `FileName`, `FolderPath` | `process.file.name`, `process.file.path` | `process.name`, `process.executable` |
| `ProcessCommandLine` | `process.cmd_line` | `process.command_line` |
| `ProcessId` | `process.pid` | `process.pid` |
| `InitiatingProcessFileName`, `InitiatingProcessCommandLine` | `process.parent_process.name`, `.cmd_line` | `process.parent.name`, `process.parent.command_line` |
| `SHA256`, `SHA1`, `MD5` | `process.file.hashes[]` | `process.hash.sha256` … |
| `AccountName`, `AccountDomain` | `actor.user.name`, `actor.user.domain` | `user.name`, `user.domain` |
| `RemoteIP`, `RemotePort`, `RemoteUrl` | `dst_endpoint.ip`, `.port`, `url.url_string` | `destination.ip`, `destination.port`, `url.full` |
| `LocalIP` | `src_endpoint.ip` | `source.ip` |

## Network (CommonSecurityLog / CEF, DnsEvents)

| Sentinel | OCSF | ECS |
|---|---|---|
| `SourceIP`, `SourcePort` | `src_endpoint.ip`, `.port` | `source.ip`, `source.port` |
| `DestinationIP`, `DestinationPort` | `dst_endpoint.ip`, `.port` | `destination.ip`, `destination.port` |
| `DeviceAction` | `action` / `disposition` | `event.action` |
| `DeviceVendor`, `DeviceProduct` | `metadata.product.vendor_name`, `.name` | `observer.vendor`, `observer.product` |
| `RequestURL` | `url.url_string` | `url.full` |
| `DnsEvents.Name`, `IPAddresses` | `query.hostname`, `answers[].rdata` | `dns.question.name`, `dns.resolved_ip` |
