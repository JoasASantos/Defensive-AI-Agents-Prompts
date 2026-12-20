# Trend Vision One search fields → OCSF / ECS (main fields)

Field names from the official MCP server tool descriptions (2026-12). Confirm in the console field picker.

| Neutral meaning | Trend field (source) | OCSF | ECS |
|---|---|---|---|
| Event time | `eventTime` / `eventTimeDT` (TODO-verify) | `time` | `@timestamp` |
| Host name | `endpointHostName` (endpoint, detections) | `device.hostname` | `host.name` |
| Agent / host ID | `endpointGuid` (endpoint), `endpointGUID` (detections), `agentGuid` (inventory, response) | `device.uid` | `host.id` / `agent.id` |
| Host IP | `endpointIp` | `device.ip` | `host.ip` |
| Logged-on user | `logonUser` | `actor.user.name` | `user.name` |
| Event type | `eventId`, `eventSubId` | `class_uid` / `activity_id` | `event.category` / `event.action` |
| Process command line | `processCmd` | `process.cmd_line` | `process.command_line` |
| Process path | `processFilePath` | `process.file.path` | `process.executable` |
| Process SHA-256 | `processFileHashSha256` | `process.file.hashes[]` | `process.hash.sha256` |
| Process PID | `processPid` | `process.pid` | `process.pid` |
| Parent command line | `parentCmd` | `process.parent_process.cmd_line` | `process.parent.command_line` |
| Parent path / PID | `parentFilePath`, `parentPid` | `process.parent_process.file.path` / `.pid` | `process.parent.executable` / `.pid` |
| Target (object) process / file | `objectCmd`, `objectFilePath`, `objectPid` | `process.*` (child) or `file.path` | `process.*` / `file.path` |
| Object file hash | `objectFileHashSha256`, `objectFileHashSha1`, `objectFileHashMd5` | `file.hashes[]` | `file.hash.*` |
| Object signer | `objectSigner`, `objectSignerValid` | `file.signature.certificate.subject`, `file.signature.state` | `file.code_signature.subject_name`, `.valid` |
| Registry | `objectRegistryKeyHandle`, `objectRegistryValue`, `objectRegistryData` | `reg_key.path`, `reg_value.name`, `reg_value.data` | `registry.key`, `registry.value`, `registry.data.strings` |
| Source IP / port | `src`, `spt` | `src_endpoint.ip` / `.port` | `source.ip` / `.port` |
| Destination IP / port | `dst`, `dpt` (also `objectIp`, `objectPort`) | `dst_endpoint.ip` / `.port` | `destination.ip` / `.port` |
| URL / request | `request` | `url.url_string` | `url.full` |
| Malware name | `malName` | `malware[].name` | `threat.software.name` |
| Email sender / recipients | `mailFromAddresses`, `mailToAddresses` | `email.from`, `email.to` | `email.from.address`, `email.to.address` |
| Email subject / ID | `mailMsgSubject`, `mailMsgId` | `email.subject`, `email.message_uid` | `email.subject`, `email.message_id` |
| Attachment hash | `attachmentSha256` | `email.files[].hashes` | `email.attachments.file.hash.sha256` |
| Sign-in user / IP / country | `userId`, `ipAddress`, `locationCountry` (identity) | `user.uid`, `src_endpoint.ip`, `src_endpoint.location.country` | `user.id`, `source.ip`, `source.geo.country_iso_code` |
| Cloud API call | `eventName`, `eventSource`, `sourceIPAddress`, `userIdentity` (cloud) | `api.operation`, `api.service.name`, `src_endpoint.ip`, `actor.user` | `event.action`, `event.provider`, `source.ip`, `user.*` |
| Workbench alert ID / model / score | `id`, `model`, `score`, `severity` | `finding_info.uid`, `finding_info.title`, `risk_score`, `severity` | `kibana.alert.uuid`, `rule.name`, `event.risk_score`, `event.severity` |
| OAT technique | `mitreTechniqueIds` (OAT, TODO-verify) | `attacks[].technique.uid` | `threat.technique.id` |
