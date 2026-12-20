# Cybereason fields to OCSF / ECS (main fields)

Feature names from the official "Query Elements and Features" page (Internet Archive copy, 2024) and the Cortex XSOAR
integration. Investigation results return them under `simpleValues` (scalars) and `elementValues` (links to other
elements, with `guid` and `name`). Times are epoch milliseconds. Verify names on your version.

## Process element

| Cybereason feature | OCSF | ECS | Notes |
|---|---|---|---|
| element GUID (result map key) | `process.uid` | `process.entity_id` | Use it for `guidList` and remediation `targetId` |
| `elementDisplayName` | `process.name` | `process.name` | |
| `commandLine` | `process.cmd_line` | `process.command_line` | |
| `creationTime` / `endTime` | `process.created_time` / `process.terminated_time` | `process.start` / `process.end` | epoch ms |
| `parentProcess` (element) / `parentProcessName` | `process.parent_process.uid` / `.name` | `process.parent.entity_id` / `process.parent.name` | |
| `imageFile` (element → File) | `process.file` | `process.executable` (path from the File element) | |
| `ownerMachine` (element) | `device.hostname` | `host.name` | |
| `calculatedUser` (element → User) | `actor.user.name` | `user.name` | `TODO-verify` feature name (used by the script) |
| `isImageFileSignedAndVerified` | `process.file.signature.state` | `process.code_signature.valid` | |
| `hasSuspicions`, `*Suspicion`, `*Evidence` | `finding_info.types` / `risk_details` | `event.kind: signal` + labels | Cybereason detection booleans |
| `productType` | — | — | Process category (browser, Office, ...) |

## File element

| Cybereason feature | OCSF | ECS |
|---|---|---|
| `elementDisplayName` | `file.name` | `file.name` |
| `correctedPath` | `file.path` | `file.path` |
| `md5String` / `sha1String` / `sha256String` | `file.hashes[md5/sha1/sha256]` | `file.hash.md5` / `.sha1` / `.sha256` |
| `ownerMachine` | `device.hostname` | `host.name` |
| `createdTime` / `modifiedTime` | `file.created_time` / `file.modified_time` | `file.created` / `file.mtime` |
| `size` | `file.size` | `file.size` |
| `maliciousClassificationType` | `file.reputation` / `malware.classification_ids` | `threat.indicator.*` |
| `signerInternalOrExternal`, `companyName`, `productName` | `file.signature.certificate.subject`, `file.company_name`, `file.product.name` | `file.code_signature.subject_name`, `file.pe.company`, `file.pe.product` |

## Connection element

| Cybereason feature | OCSF | ECS |
|---|---|---|
| `remoteAddress` / `remotePort` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` |
| `localAddress` / `localPort` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` |
| `direction` (`INCOMING`, `OUTGOING`, ...) | `connection_info.direction` | `network.direction` |
| `domainName` | `dst_endpoint.domain` | `destination.domain` |
| `ownerProcess` / `processName` | `actor.process.name` | `process.name` |
| `ownerMachine` | `device.hostname` | `host.name` |
| `remoteAddressCountryName` | `dst_endpoint.location.country` | `destination.geo.country_name` |

## Machine element and sensors API

| Cybereason field | OCSF | ECS | Notes |
|---|---|---|---|
| `elementDisplayName` / `machineName` | `device.hostname` | `host.name` | |
| `pylumId` | `device.agent_list[].uid` | `agent.id` | Sensor ID; isolation takes this |
| `sensorId` | `device.agent_list[].uid` | `agent.id` | Used by scan/archive actions |
| `isIsolated` / `isolated` (sensors API) | `device.is_compliant` (n/a) / custom | — | `TODO-verify` sensors field name |
| `isActiveProbeConnected` / `status` | — | — | Online state |
| `osVersionType` / `osType` | `device.os.name` | `host.os.name` | |
| `internalIpAddress` / `externalIpAddress` | `device.ip` | `host.ip` | Sensors API (`TODO-verify`) |
| `version` | `device.agent_list[].version` | `agent.version` | Sensors API (`TODO-verify`) |

## User and logon session

| Cybereason feature | OCSF | ECS |
|---|---|---|
| User `elementDisplayName` / `username` | `user.name` | `user.name` |
| User `isAdmin`, `isDomainUser` | `user.type_id` | `user.roles` |
| LogonSession `logonType` | `logon_type_id` | `winlog.logon.type` |
| LogonSession `remoteMachine` | `src_endpoint.hostname` | `source.address` |

## MalOps

| Cybereason field | OCSF (Detection Finding / Incident) | ECS |
|---|---|---|
| MalOp `guid` | `finding_info.uid` | `event.id` |
| `displayName` / detection type | `finding_info.title` | `rule.name` |
| `malopLastUpdateTime` / `creationTime` | `finding_info.modified_time` / `.created_time` | `event.created` |
| management status (`TODO`, `OPEN`, `UNREAD`, `CLOSED`, `FP`) | `status` | `kibana.alert.workflow_status` |
| investigation status (`Pending`, `UnderInvestigation`, `OnHold`, `Closed`, `ReOpened`) | `status_detail` | — |
| `severity` / priority | `severity` | `event.severity` (`TODO-verify` field) |
| affected machines / users (`elementValues`) | `resources[]` / `actor.user` | `host.name` / `user.name` |
| root cause element | `evidences[]` | `process.*` / `file.*` |
