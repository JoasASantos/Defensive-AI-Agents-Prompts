# Proofpoint TAP SIEM API → OCSF / ECS field map (main fields)

Source: TAP SIEM API JSON (messages and clicks). OCSF classes: messages → Email Activity (4009), clicks →
Email URL Activity (4012) / HTTP Activity. Verify names against a sample response from your tenant.

## Message events (`messagesDelivered`, `messagesBlocked`)

| TAP field | OCSF | ECS | Notes |
|---|---|---|---|
| `messageTime` | `time` | `@timestamp` | UTC ISO 8601 |
| `sender` | `email.smtp_from` | `email.sender.address` | Envelope sender |
| `headerFrom` | `email.from` | `email.from.address` | Display header From |
| `replyToAddress` | `email.reply_to` | `email.reply_to.address` | Mismatch with `headerFrom` is a BEC signal |
| `recipient` (array) | `email.to` | `email.to.address` | |
| `ccAddresses` | `email.cc` | `email.cc.address` | |
| `subject` | `email.subject` | `email.subject` | Untrusted text |
| `messageID` | `email.message_uid` | `email.message_id` | Internet Message-ID |
| `GUID` | `metadata.uid` | `event.id` | TAP unique ID |
| `QID` | `metadata.correlation_uid` | `email.local_id` | Queue ID; pivot into PPS logs |
| `senderIP` | `src_endpoint.ip` | `source.ip` | |
| `threatsInfoMap[].threatID` | `finding_info.uid` | `threat.indicator.id` (custom) | Pivot for forensics |
| `threatsInfoMap[].classification` | `finding_info.types` | `threat.tactic.name` (custom) / `event.category` | `malware`, `phish`, `spam`, `impostor` |
| `threatsInfoMap[].threat` | `observables` (url/hash) | `threat.indicator.url.full` / `threat.indicator.file.hash.sha256` | |
| `threatsInfoMap[].campaignID` | `finding_info.related_events` | `threat.group.id` (approx.) | |
| `messageParts[].filename` | `file.name` | `email.attachments.file.name` | |
| `messageParts[].sha256` | `file.hashes` (SHA-256) | `email.attachments.file.hash.sha256` | |
| `policyRoutes`, `modulesRun` | `metadata.labels` | `labels` | |
| `quarantineFolder` / `quarantineRule` | `disposition` | `event.action` | |
| `spamScore`, `phishScore`, `malwareScore`, `impostorScore` | `risk_score` (custom) | custom | |

## Click events (`clicksPermitted`, `clicksBlocked`)

| TAP field | OCSF | ECS | Notes |
|---|---|---|---|
| `clickTime` | `time` | `@timestamp` | |
| `recipient` | `actor.user.email_addr` | `user.email` | Who clicked |
| `clickIP` | `src_endpoint.ip` | `source.ip` | Client IP at click time |
| `userAgent` | `http_request.user_agent` | `user_agent.original` | |
| `url` | `url.url_string` | `url.full` | Defang in reports |
| `classification` | `finding_info.types` | `event.category` | |
| `threatID` | `finding_info.uid` | custom | |
| `messageID`, `GUID` | `email.message_uid`, `metadata.uid` | `email.message_id`, `event.id` | Join click to message |
| `campaignId` | `finding_info.related_events` | custom | |
| (endpoint) `clicks/permitted` vs `clicks/blocked` | `disposition` = Allowed / Blocked | `event.outcome` / `event.action` | |
