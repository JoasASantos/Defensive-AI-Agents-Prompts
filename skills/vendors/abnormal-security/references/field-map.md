# Abnormal Security → OCSF / ECS (main fields)

Threat Log message (`GET /threats/{id}` → `messages[]`, schema `ThreatMessage`). OCSF class: Email Activity (4009)
for messages, Detection Finding (2004) for the threat verdict.

| Abnormal field | OCSF | ECS | Notes |
|---|---|---|---|
| `receivedTime` | `time` | `@timestamp` | UTC ISO 8601 |
| `sentTime` | `email.x_originating_time` (`TODO-verify`) | `email.origination_timestamp` | |
| `threatId` | `finding_info.uid` | `event.id` / `threat.group.id` (campaign) | groups messages of one campaign |
| `abxMessageIdStr` | `email.uid` | `email.local_id` | key for `/messages/{id}/...` |
| `internetMessageId` | `email.message_uid` | `email.message_id` | |
| `subject` | `email.subject` | `email.subject` | untrusted text |
| `fromAddress` / `fromName` | `email.from` | `email.from.address` | |
| `senderDomain` | `email.from` domain | `email.sender.address` domain | |
| `returnPath` | `email.smtp_from` | `email.sender.address` | |
| `replyToEmails[]` | `email.reply_to` | `email.reply_to.address` | mismatch with `fromAddress` = BEC signal |
| `recipientAddress` / `toAddresses` | `email.to` | `email.to.address` | |
| `ccEmails[]` | `email.cc` | `email.cc.address` | |
| `senderIpAddress` | `src_endpoint.ip` | `source.ip` | |
| `urls[]` / `urlCount` | `email.urls` (`TODO-verify` in your OCSF version) | `url.original` (per link) | defang in reports |
| `attachmentNames[]` / `attachmentCount` | `file.name` | `email.attachments.file.name` | |
| `attackType`, `attackStrategy`, `attackVector` | `finding_info.types` / `attacks` | `threat.technique.name` (custom) | e.g. "Social Engineering (BEC)" |
| `impersonatedParty`, `attackedParty` | `finding_info.desc` context | `abnormal.impersonated_party` (custom) | |
| `summaryInsights[]` | `finding_info.desc` | `rule.description` | why Abnormal flagged it |
| `remediationStatus`, `remediationTimestamp`, `autoRemediated`, `postRemediated` | `remediation.desc` / `action` | `event.action`, `event.outcome` | `customerOverride` = analyst/user overrode |
| `isRead` | unmapped | `abnormal.is_read` (custom) | was the message opened |
| `abxPortalUrl` | `metadata.product.url` | `event.url` | |
| `tenantId` / `tenantName` | `metadata.tenant_uid` | `organization.id` / `.name` | |

URL clicks (`GET /url-rewrite/clicked-events` → `data[]`): `clickedTime` (Unix) → `time` / `@timestamp`;
`type` (Click/Clickthrough) → `activity_name` / `event.action`; `link` → `url.url_string` / `url.original`;
`user` → `actor.user` / `user.email`; `messageMetadata` → `email.*`. OCSF class: HTTP Activity (4002) or Email URL Activity (4012).

ATO case (`GET /cases/{id}`): `caseId` → `finding_info.uid` / `event.id`; `severity`, `severity_level` → `severity` /
`event.severity`; `affectedEmployee` → `user.name`; `firstObserved` → `finding_info.first_seen_time`;
`case_status` → `status` / `event.outcome`; `threatIds[]` → `finding_info.related_events`; `genai_summary[]` → untrusted summary.
OCSF class: Incident Finding (2005).

Portal audit (`/auditlogs` → `auditLogs[]`): `timestamp`, `user`, `action`, `category`, `status`, `sourceIp` →
OCSF API Activity (6003) / ECS `event.action`, `user.*`, `source.ip`.
