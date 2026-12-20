# Mimecast → OCSF / ECS field map (main fields)

Field names from Mimecast TTP log and Message Finder responses as commonly documented; verify against your tenant.

## TTP URL Protection (`clickLogs`)
| Mimecast | OCSF (Email URL Activity 4012 / HTTP Activity) | ECS | Notes |
|---|---|---|---|
| `date` | `time` | `@timestamp` | |
| `userEmailAddress` | `actor.user.email_addr` | `user.email` | Who clicked |
| `url` | `url.url_string` | `url.full` | Defang in reports |
| `scanResult` | `disposition` / `finding_info.types` | `event.outcome` | `clean`, `malicious` |
| `action` | `action` | `event.action` | `allow`, `block`, `warn` |
| `userOverride`, `adminOverride` | `metadata.labels` | `labels` | User clicked through a warning |
| `category` | `url.categories` | `url.category` (custom) | |
| `route` | `email.direction` (custom) | `network.direction` | |
| `messageId` | `email.message_uid` | `email.message_id` | Join to Message Finder |
| `ttpDefinition` | `policy.name` | `rule.name` | |
| `userAgent` (when present) | `http_request.user_agent` | `user_agent.original` | |

## TTP Attachment Protection (`attachmentLogs`)
| Mimecast | OCSF | ECS |
|---|---|---|
| `date` | `time` | `@timestamp` |
| `senderAddress` | `email.from` | `email.from.address` |
| `recipientAddress` | `email.to` | `email.to.address` |
| `fileName` | `file.name` | `email.attachments.file.name` |
| `fileType` | `file.mime_type` | `email.attachments.file.mime_type` |
| `fileHash` | `file.hashes` (SHA-256) | `email.attachments.file.hash.sha256` |
| `result` | `disposition` | `event.outcome` |
| `actionTriggered` | `action` | `event.action` |
| `definition` | `policy.name` | `rule.name` |
| `messageId` | `email.message_uid` | `email.message_id` |

## TTP Impersonation Protection (`impersonationLogs`)
| Mimecast | OCSF | ECS |
|---|---|---|
| `eventTime` | `time` | `@timestamp` |
| `senderAddress`, `senderIpAddress` | `email.from`, `src_endpoint.ip` | `email.from.address`, `source.ip` |
| `recipientAddress` | `email.to` | `email.to.address` |
| `subject` | `email.subject` | `email.subject` |
| `identifiers` (e.g. `newly_observed_domain`, `internal_user_name`) | `finding_info.types` | `rule.name` / `labels` |
| `taggedMalicious`, `action` | `disposition`, `action` | `event.outcome`, `event.action` |
| `messageId` | `email.message_uid` | `email.message_id` |

## Message Finder (`trackedEmails`)
| Mimecast | OCSF (Email Activity 4009) | ECS |
|---|---|---|
| `received` | `time` | `@timestamp` |
| `senderAddress` / `fromEnv` / `fromHdr` | `email.smtp_from` / `email.from` | `email.sender.address` / `email.from.address` |
| `to` | `email.to` | `email.to.address` |
| `subject` | `email.subject` | `email.subject` |
| `senderIP` | `src_endpoint.ip` | `source.ip` |
| `status` | `disposition` | `event.outcome` |
| `route` | `email.direction` (custom) | `network.direction` |
| `id` | `metadata.uid` | `event.id` |
| `attachments` | `email.files` | `email.attachments` |
