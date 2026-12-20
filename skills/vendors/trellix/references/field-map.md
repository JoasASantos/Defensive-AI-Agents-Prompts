# Trellix fields to OCSF / ECS (main fields)

Field names from Trellix's published API sample responses (github.com/trellix-enterprise/MVISION_EDR_SampleScript,
`samplescript/results/*`), the Elastic `trellix_epo_cloud` integration sample events, and the Cortex XSOAR Helix
integration. Check against your tenant; RTS collector fields are listed in the console.

## EDR alerts (`/edr/v2/alerts`, `data[].attributes`)

| Trellix field | OCSF | ECS | Notes |
|---|---|---|---|
| `traceId` | `finding_info.uid` / `process.uid` | `event.id` / `process.entity_id` | Trace of the activity |
| `parentTraceId`, `rootTraceId`, `parentsTraceId[]` | `process.parent_process.uid` | `process.parent.entity_id` | Use to rebuild ancestry |
| `maGuid` | `device.uid` | `host.id` / `agent.id` | Trellix Agent GUID |
| `hostName` | `device.hostname` | `host.name` | |
| `h_os` | `device.os.name` | `host.os.family` | |
| `detectionDate` / `eventDate` | `time` / `start_time` | `@timestamp` / `event.created` | ISO 8601 UTC |
| `eventType` | `activity_name` | `event.action` | e.g. `Threat Detected` |
| `severity` (`s0`–`s5`) / `score` / `rank` | `severity_id` / `risk_score` | `event.severity` / `event.risk_score` | Higher = worse; banding `TODO-verify` |
| `detectionTags[]` (`@ATA.<tactic>`, `@ATE.T1059.001`, `@MSI.<rule>`) | `finding_info.attacks[]` | `threat.tactic.name` / `threat.technique.id` / `rule.name` | Parse prefixes |
| `ruleId` | `finding_info.analytic.uid` | `rule.id` | |
| `processName` / `pid` | `process.name` / `process.pid` | `process.name` / `process.pid` | |
| `cmdLine` | `process.cmd_line` | `process.command_line` | Untrusted |
| `user` / `domain` | `actor.user.name` / `actor.user.domain` | `user.name` / `user.domain` | |

## EDR threats and detections

| Trellix field | OCSF | ECS | Notes |
|---|---|---|---|
| threat `id` | `finding_info.uid` | `event.id` | Use for remediation (`threatId`) |
| `name`, `type` (`pe`, ...) | `finding_info.title`, `file.type` | `rule.name`, `file.type` | Threat = file/behaviour aggregate |
| `hashes.sha256` / `.sha1` / `.md5` | `file.hashes[]` | `file.hash.sha256` / `.sha1` / `.md5` | |
| `status` (`new`, `viewed`, ...) | `status` | `kibana.alert.workflow_status` | |
| `firstDetected` / `lastDetected` | `first_seen_time` / `last_seen_time` | `event.start` / `event.end` | |
| `aggregationKey` | `finding_info.related_events_uid` | — | |
| affected host `id` | — | — | Pass as `affectedHostIds` (not `maGuid`) |
| `host.maGuid`, `host.hostname` | `device.uid`, `device.hostname` | `host.id`, `host.name` | |
| `host.os.desc` | `device.os.name` | `host.os.name` | |
| `host.netInterfaces[].ip` / `.macAddress` | `device.ip` / `device.mac` | `host.ip` / `host.mac` | |
| detection `tags[]` | `finding_info.attacks[]` | `threat.technique.id` | Same `@ATE.` / `@ATA.` prefixes |

## ePO SaaS devices and events

| Trellix field | OCSF | ECS |
|---|---|---|
| `agentGuid` | `device.uid` | `agent.id` |
| `computerName` / `ipHostName` | `device.hostname` | `host.name` / `host.hostname` |
| `ipAddress` / `macAddress` | `device.ip` / `device.mac` | `host.ip` / `host.mac` |
| `osType` / `osVersion` | `device.os.name` / `device.os.version` | `host.os.family` / `host.os.version` |
| `lastUpdate` | `device.last_seen_time` | — |
| `tags` | `device.groups[]` (custom) | `tags` |
| event `threatname` / `threattype` / `threatcategory` | `malware[].name` / `finding_info.types` | `threat.indicator.name` / `event.category` |
| event `threatseverity` | `severity_id` | `event.severity` |
| event `threatactiontaken`, `threathandled` | `disposition` | `event.action`, `event.outcome` |
| event `detectedutc` / `timestamp` | `time` | `@timestamp` |
| event `targetfilename`, `targethash`, `targetprocessname`, `targetusername` | `file.path`, `file.hashes[]`, `process.name`, `user.name` | `file.path`, `file.hash.*`, `process.name`, `user.name` |
| event `sourceipv4`, `sourceurl`, `sourceprocessname` | `src_endpoint.ip`, `url.url_string`, `actor.process.name` | `source.ip`, `url.full`, `process.parent.name` |
| event `analyzername` / `analyzerhostname` | `metadata.product.name` / `device.hostname` | `observer.product` / `host.name` |

## Helix events (MQL)

| Helix field | OCSF | ECS |
|---|---|---|
| `meta_ts` | `time` | `@timestamp` |
| `class` / `metaclass` | `metadata.log_name` / `category_name` | `event.dataset` / `event.category` |
| `srcipv4` / `srcport` | `src_endpoint.ip` / `.port` | `source.ip` / `source.port` |
| `dstipv4` / `dstport` | `dst_endpoint.ip` / `.port` | `destination.ip` / `destination.port` |
| `hostname` | `device.hostname` | `host.name` |
| `username` | `actor.user.name` | `user.name` |
| `domain` / `uri` | `query.hostname` / `url.path` | `dns.question.name` or `url.domain` / `url.path` |
| `process` / `args` | `process.name` / `process.cmd_line` | `process.name` / `process.args` |
| `md5` / `sha256` | `file.hashes[]` | `file.hash.md5` / `.sha256` |
| `eventid` | `metadata.event_code` | `event.code` |

(`TODO-verify` Helix field names per parser class.)
