# Kaspersky fields to OCSF / ECS (main fields)

Check names against your deployment: KUMA field content depends on each source's normalizer, KSC attribute sets differ
by version, and KATA payloads differ by detection technology.

## KUMA normalized events (table `events`)

| KUMA field | OCSF | ECS | Notes |
|---|---|---|---|
| `Timestamp` | `time` | `@timestamp` | Epoch ms in storage; RFC 3339 in API output (`rawTimestamps=false`) |
| `ID` | `metadata.uid` | `event.id` | |
| `TenantID` | `metadata.tenant_uid` | `organization.id` | |
| `Type` | `category_name` (approx.) | `event.kind` | `Base`, `Audit`, `Correlated`… |
| `Name` | `activity_name` / `message` | `event.action` / `message` | |
| `DeviceVendor` / `DeviceProduct` | `metadata.product.vendor_name` / `.name` | `observer.vendor` / `observer.product` | Source product |
| `DeviceEventClassID` | `metadata.event_code` | `event.code` | e.g. Windows Event ID `4625` |
| `DeviceAddress` / `DeviceHostName` | `device.ip` / `device.hostname` | `observer.ip` / `observer.hostname` (or `host.*` for host logs) | |
| `SourceAddress` / `SourcePort` | `src_endpoint.ip` / `src_endpoint.port` | `source.ip` / `source.port` | |
| `SourceHostName` | `src_endpoint.hostname` | `source.domain` | |
| `DestinationAddress` / `DestinationPort` | `dst_endpoint.ip` / `dst_endpoint.port` | `destination.ip` / `destination.port` | |
| `DestinationHostName` | `dst_endpoint.hostname` | `destination.domain` | |
| `SourceUserName` | `actor.user.name` | `user.name` (actor) | |
| `DestinationUserName` / `DestinationNtDomain` | `user.name` / `user.domain` | `user.target.name` / `user.target.domain` | Target account in logons |
| `DeviceProcessName` / `SourceProcessName` | `process.file.name` / `actor.process.file.name` | `process.name` | |
| `FileName` / `FilePath` | `file.name` / `file.path` | `file.name` / `file.path` | |
| `FileHash` | `file.hashes[]` | `file.hash.*` | `TODO-verify` population per source |
| `RequestUrl` | `http_request.url.url_string` | `url.full` | |
| `BytesIn` / `BytesOut` | `traffic.bytes_in` / `traffic.bytes_out` | `destination.bytes` / `source.bytes` | |
| `ApplicationProtocol` / `TransportProtocol` | `connection_info.protocol_name` | `network.protocol` / `network.transport` | |
| `DeviceAction` / `EventOutcome` | `disposition` / `status` | `event.action` / `event.outcome` | |
| `Message` / `Extra` / `DeviceCustomString1..n` | `raw_data` / `unmapped` | `message` / `labels` | Often hold command lines |

## KUMA alerts (`GET /api/v1/alerts`)

Field names other than `id`, `name`, `status` and `tenantID` are `TODO-verify` against a real response.

| KUMA field | OCSF (Detection Finding) | ECS |
|---|---|---|
| `id` | `finding_info.uid` | `event.id` |
| `name` | `finding_info.title` | `rule.name` |
| `status` (`new`, `assigned`, `escalated`, `closed`) | `status` | `kibana.alert.workflow_status` |
| `severity` / priority | `severity` | `event.severity` (`TODO-verify` scale) |
| `tenantID` | `metadata.tenant_uid` | `organization.id` |
| `firstSeen` / `lastSeen` | `first_seen_time` / `last_seen_time` | `event.start` / `event.end` |
| `affected assets` / `accounts` | `resources[]` / `user` | `host.*` / `user.*` |
| correlated `events` | `evidences[]` | — |

## KSC hosts (`KLHST_WKS_*`)

| KSC attribute | OCSF | ECS |
|---|---|---|
| `KLHST_WKS_HOSTNAME` (GUID) | `device.uid` | `host.id` |
| `KLHST_WKS_DN` | `device.name` | `host.name` |
| `KLHST_WKS_FQDN` | `device.hostname` | `host.hostname` |
| `KLHST_WKS_IP_LONG` (integer) | `device.ip` | `host.ip` (convert from integer) |
| `KLHST_WKS_OS_NAME` | `device.os.name` | `host.os.name` |
| `KLHST_WKS_LAST_VISIBLE` | `device.last_seen_time` | — |
| `KLHST_WKS_GROUPID` | `device.groups[].uid` | — |
| `KLHST_WKS_STATUS` (bitmask) | custom | — |

## KATA / KEDR Expert

| KATA field | OCSF | ECS |
|---|---|---|
| `sensorId` | `device.uid` (agent) | `agent.id` |
| `hostIp` | `device.ip` | `host.ip` |
| `osName` / `osFamily` | `device.os.name` / `.type` | `host.os.name` / `host.os.family` |
| `version` | `device.agent_list[].version` | `agent.version` |
| `lastAccessTimestamp` | `device.last_seen_time` | — |
| `detects[]` items (fields per technology, `TODO-verify`) | Detection Finding | `event.*`, `threat.*` |
| isolation `autoTurnoffTimeoutInSec` | custom `containment_state` | — |
