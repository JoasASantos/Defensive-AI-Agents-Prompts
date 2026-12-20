# BeyondTrust → OCSF / ECS (main fields)

## Password Safe `GET Sessions` (SessionModel)
| BeyondTrust field | OCSF | ECS | Notes |
|---|---|---|---|
| `SessionID` | `session.uid` | `session.id` (custom) | |
| `StartTime` / `EndTime` | `start_time` / `end_time` | `event.start` / `event.end` | confirm time zone of the instance |
| `UserID` | `actor.user.uid` | `user.id` | BeyondInsight user who launched |
| `ManagedAccountName` / `ManagedAccountID` | `user.name` / `user.uid` (target account) | `user.target.name` / `user.target.id` | privileged account used |
| `AssetName` / `ManagedSystemID` | `dst_endpoint.hostname` / `dst_endpoint.uid` | `destination.address` / `host.id` | |
| `Protocol` / `SessionType` | `connection_info.protocol_name` | `network.protocol` | RDP, SSH, App |
| `Status` | `status_id` | `event.outcome` | status codes per docs |
| `RequestID` | `metadata.correlation_uid` | `transaction.id` | link to release request |
| `RecordKey` / `ArchiveStatus` | `unmapped` | `beyondtrust.session.record_key` | recording reference |

## Password Safe `GET Requests` (RequestModel)
| Field | OCSF | ECS |
|---|---|---|
| `RequestID` | `metadata.uid` | `event.id` |
| `RequestorName` / `RequestorUserID` | `actor.user.name` / `uid` | `user.name` / `user.id` |
| `AccountName`, `DomainName` | `user.name`, `user.domain` (target) | `user.target.name`, `user.target.domain` |
| `SystemName` | `dst_endpoint.hostname` | `destination.address` |
| `AccessType` | `auth_protocol` | `beyondtrust.access_type` |
| `Reason` | `message` | `message` (untrusted text) |
| `ApprovedDate`, `ExpiresDate`, `RequestReleaseDate`, `CanceledDate` | `time` / `end_time` | `event.created` / `event.end` |
| `Status` | `status` | `event.outcome` |

## Password Safe `GET UserAudits`
| Field | OCSF | ECS |
|---|---|---|
| `CreateDate` | `time` | `@timestamp` |
| `AuditID` | `metadata.uid` | `event.id` |
| `UserName` / `UserID` | `actor.user.name` / `uid` | `user.name` / `user.id` |
| `ActionType` | `activity_name` | `event.action` |
| `Section` | `category_name` / `resources[].type` | `event.category` (custom) |
| `IPAddress` | `src_endpoint.ip` | `source.ip` |

## PRA Reporting `AccessSession` (XML elements, main ones; names `TODO-verify` against `/api/reporting.xsd`)
| PRA element | OCSF | ECS |
|---|---|---|
| `session@lsid` | `session.uid` | `session.id` |
| `start_time` / `end_time` | `start_time` / `end_time` | `event.start` / `event.end` |
| `primary_customer` / Jump item name and hostname | `dst_endpoint.hostname` | `destination.address` |
| `primary_rep` / rep `username` | `actor.user.name` | `user.name` |
| rep `public_ip` / `private_ip` | `src_endpoint.ip` | `source.ip` |
| `session_events/event@event_type` | `activity_name` | `event.action` |
| command shell / file transfer events | `process.cmd_line` / `file.name` | `process.command_line` / `file.name` |

OCSF classes: Password Safe sessions and PRA sessions → Remote Access / Authentication context (`3002` Authentication
for checkouts and logons, `4xxx` Network Activity not used); audits and role changes → Account Change (`3001`) and
Entity Management (`3004`); Insights detections → Detection Finding (`2004`).
