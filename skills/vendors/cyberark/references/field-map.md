# CyberArk → OCSF / ECS (main fields)

## REST objects

| CyberArk field | OCSF | ECS | Notes |
|---|---|---|---|
| Account `id` | `user.uid` (privileged account) / `resource.uid` | `user.id` | `<safeId>_<n>` |
| Account `userName` | `user.name` | `user.name` | the privileged identity |
| Account `address` | `dst_endpoint.hostname` | `destination.address` / `host.name` | target system |
| Account `safeName` | `resource.group.name` | `group.name` (custom) | Safe = authorization boundary |
| Account `platformId` | `resource.type` | `labels.platform` | |
| `secretManagement.automaticManagementEnabled`, `status`, `lastModifiedTime` | `unmapped` | `cyberark.secret_management.*` | rotation health |
| User `username`, `userType`, `suspended`, `enableUser` | `user.name`, `user.type`, `user.is_disabled` (custom) | `user.name`, `user.roles`, custom | vault user |
| LiveSession `SessionGuid` | `session.uid` | `session.id` (custom) | redact in reports if sensitive |
| LiveSession `User` | `actor.user.name` | `user.name` | human who opened the session |
| LiveSession `RemoteMachine` / `AccountUsername` | `dst_endpoint.hostname` / `user.name` (target) | `destination.address` / `user.target.name` | |
| LiveSession `FromIP` | `src_endpoint.ip` | `source.ip` | |
| LiveSession `Start` / `End` | `start_time` / `end_time` | `event.start` / `event.end` | epoch seconds |
| LiveSession `Protocol`, `Client` | `connection_info.protocol_name` | `network.protocol` | RDP, SSH, ... |

## Vault / PTA CEF (syslog)

| CEF key | OCSF | ECS |
|---|---|---|
| `rt` | `time` | `@timestamp` |
| `act` / `msg` | `activity_name` / `message` | `event.action` / `message` |
| `signature_id` (event code) | `metadata.event_code` | `event.code` |
| `suser` | `actor.user.name` | `user.name` |
| `duser` | `user.name` (target) | `user.target.name` |
| `src` / `shost` | `src_endpoint.ip` / `hostname` | `source.ip` / `source.address` |
| `dhost` / `dst` | `dst_endpoint.hostname` / `ip` | `destination.address` / `destination.ip` |
| `cs2` (Safe name) | `resource.group.name` | `cyberark.safe` (custom) |
| `cs3` (device type / platform), `fname` (object) | `resource.type`, `resource.name` | `file.name` / custom |
| `reason` | `status_detail` | `event.reason` |
| PTA `severity`, `cs1` (alert type) | `severity`, `finding_info.title` | `event.severity`, `rule.name` |

CEF custom-string slots (`cs1`..`cs6`) differ by event type and version: check `cs*Label` before mapping
(`TODO-verify` per event). OCSF classes: vault logon → Authentication (3002); retrieve password / use account →
Account Change (3001) or API Activity (6003); PSM session → Remote session (via Network Activity 4001 with
`session`); PTA alerts → Detection Finding (2004).
