# Defender XDR Advanced Hunting fields → OCSF / ECS (main fields)

Check names against the live schema (`FetchAdvancedHuntingTablesDetailedSchema`). Defender uses `Timestamp`;
Sentinel copies use `TimeGenerated`.

| Neutral meaning | Defender column (table) | OCSF | ECS |
|---|---|---|---|
| Event time | `Timestamp` | `time` | `@timestamp` |
| Device ID | `DeviceId` | `device.uid` | `host.id` |
| Device name | `DeviceName` | `device.hostname` | `host.name` |
| Device OS | `OSPlatform` (DeviceInfo) | `device.os.name` | `host.os.name` |
| Event subtype | `ActionType` | `activity_name` | `event.action` |
| Process image name | `FileName` (DeviceProcessEvents) | `process.file.name` | `process.name` |
| Process path | `FolderPath` | `process.file.path` | `process.executable` |
| Process command line | `ProcessCommandLine` | `process.cmd_line` | `process.command_line` |
| Process ID | `ProcessId` | `process.pid` | `process.pid` |
| Process start time | `ProcessCreationTime` | `process.created_time` | `process.start` |
| Integrity level | `ProcessIntegrityLevel` | `process.integrity` | `process.Ext.token.integrity_level_name` (Elastic) |
| Parent image | `InitiatingProcessFileName` | `process.parent_process.file.name` | `process.parent.name` |
| Parent command line | `InitiatingProcessCommandLine` | `process.parent_process.cmd_line` | `process.parent.command_line` |
| Parent PID | `InitiatingProcessId` | `process.parent_process.pid` | `process.parent.pid` |
| Grandparent image | `InitiatingProcessParentFileName` | `process.parent_process.parent_process.file.name` | n/a |
| File SHA-256 / SHA-1 / MD5 | `SHA256`, `SHA1`, `MD5` | `file.hashes[]` | `file.hash.sha256` / `.sha1` / `.md5` |
| Signer | `InitiatingProcessSignerType`, `Signer` (DeviceFileCertificateInfo) | `file.signature.certificate.subject` | `file.code_signature.subject_name` |
| User (process) | `AccountName`, `AccountDomain`, `AccountSid` | `actor.user.name` / `.domain` / `.uid` | `user.name` / `user.domain` / `user.id` |
| UPN | `AccountUpn` | `user.email_addr` | `user.email` |
| Remote IP / port | `RemoteIP`, `RemotePort` | `dst_endpoint.ip` / `.port` | `destination.ip` / `.port` |
| Local IP / port | `LocalIP`, `LocalPort` | `src_endpoint.ip` / `.port` | `source.ip` / `.port` |
| Remote URL / domain | `RemoteUrl` | `dst_endpoint.domain` / `url.url_string` | `url.full` / `destination.domain` |
| Registry key / value | `RegistryKey`, `RegistryValueName`, `RegistryValueData` | `reg_key.path`, `reg_value.name`, `reg_value.data` | `registry.key`, `registry.value`, `registry.data.strings` |
| Sign-in IP | `IPAddress` (EntraIdSignInEvents, IdentityLogonEvents) | `src_endpoint.ip` | `source.ip` |
| Sign-in country | `Country` | `src_endpoint.location.country` | `source.geo.country_iso_code` |
| Sign-in app | `Application` | `service.name` | `event.module` / `cloud.service.name` |
| Email message ID | `NetworkMessageId`, `InternetMessageId` | `email.uid`, `email.message_uid` | `email.message_id` |
| Sender / recipient | `SenderFromAddress`, `RecipientEmailAddress` | `email.from`, `email.to` | `email.from.address`, `email.to.address` |
| Subject | `Subject` | `email.subject` | `email.subject` |
| Alert ID / title / severity | `AlertId`, `Title`, `Severity` (AlertInfo) | `finding_info.uid`, `finding_info.title`, `severity` | `kibana.alert.uuid`, `rule.name`, `event.severity` |
| MITRE technique | `AttackTechniques` (AlertInfo) | `attacks[].technique.uid` | `threat.technique.id` |
| CVE | `CveId` (DeviceTvmSoftwareVulnerabilities) | `vulnerabilities[].cve.uid` | `vulnerability.id` |

Graph alert evidence (`alerts_v2.evidence[]`) uses typed objects: `deviceEvidence.mdeDeviceId` → `device.uid`,
`processEvidence.processCommandLine` → `process.cmd_line`, `fileEvidence.fileDetails.sha256` → `file.hashes`,
`userEvidence.userAccount.userPrincipalName` → `user.email_addr`, `ipEvidence.ipAddress` → `src_endpoint.ip` or `dst_endpoint.ip` by role.
