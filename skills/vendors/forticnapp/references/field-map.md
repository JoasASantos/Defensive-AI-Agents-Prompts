# FortiCNAPP fields to OCSF / ECS (main fields)

API fields come from the Lacework API 2.0 response schemas; LQL columns from the FortiCNAPP LQL datasource
metadata (checked 2026-12). Check names against your tenant (`datasources <name>`).

## Alerts (`/api/v2/Alerts`)

| FortiCNAPP field | OCSF (Detection Finding) | ECS | Notes |
|---|---|---|---|
| `alertId` | `finding_info.uid` | `event.id` | Use unchanged in `/Alerts/{alertId}` |
| `alertName` / `alertType` | `finding_info.title` / `finding_info.types[]` | `rule.name` / `event.code` | |
| `severity` | `severity` | `event.severity` | `Critical`, `High`, `Medium`, `Low`, `Info` |
| `status` | `status` | `kibana.alert.workflow_status` | `Open`, `In Progress`, `Closed` (`TODO-verify` exact values) |
| `startTime` / `endTime` | `start_time` / `end_time` | `event.start` / `event.end` | UTC |
| `alertInfo` (description, subject) | `finding_info.desc` | `message` | Untrusted text |
| `derivedFields.category` / `sub_category` / `source` | `category_name` / custom | `event.category` | `TODO-verify` key names under `derivedFields` |
| `internetExposure`, `reachability` | custom (`unmapped`) | — | Exposure context |

## Evidence and cloud activity (`Events`, `CloudActivities`)

| FortiCNAPP field | OCSF | ECS |
|---|---|---|
| `eventType` | `activity_name` | `event.action` |
| `eventActor` | `actor.user.name` | `user.name` |
| `entityMap.API` | `api.operation` | `event.action` |
| `entityMap.Resource` | `resources[].uid` | `cloud.target.*` (custom) |
| `srcEvent` / `srcType` | `raw_data` / custom | `event.original` |

## CloudTrail via LQL (`CloudTrailRawEvents`, `LW_ACT_GCP_ACTIVITY`)

| Column | OCSF (API Activity) | ECS |
|---|---|---|
| `EVENT_TIME` | `time` | `@timestamp` |
| `EVENT_SOURCE` | `api.service.name` | `event.provider` |
| `EVENT_NAME` | `api.operation` | `event.action` |
| `ERROR_CODE` | `api.response.error` | `error.code` |
| `EVENT:userIdentity.arn` | `actor.user.uid` | `user.id` / `aws.cloudtrail.user_identity.arn` |
| `EVENT:sourceIPAddress` | `src_endpoint.ip` | `source.ip` |
| `EVENT:awsRegion` / `PROJECT_ID` | `cloud.region` / `cloud.project_uid` | `cloud.region` / `cloud.project.id` |

## Workload (agent) — Entities API and LQL

| API field / LQL column | OCSF | ECS | Notes |
|---|---|---|---|
| `mid` / `MID` | `device.uid` | `host.id` | FortiCNAPP machine ID |
| `hostname` / `HOSTNAME` | `device.hostname` | `host.name` | |
| `primaryIpAddr` | `device.ip` | `host.ip` | |
| `machineTags` / `TAGS` | `device.labels` / cloud tags | `host.*`, `cloud.instance.id` | Includes cloud instance metadata |
| `OS`, `OS_VERSION`, `KERNEL` | `device.os.name`, `.version` | `host.os.name`, `.version`, `host.os.kernel` | |
| `PID` / `PPID` | `process.pid` / `process.parent_process.pid` | `process.pid` / `process.parent.pid` | |
| `PID_HASH` / `PPID_HASH` | `process.uid` / `process.parent_process.uid` | `process.entity_id` / `process.parent.entity_id` | Stable per process instance |
| `EXE_PATH` / `filePath` | `process.file.path` | `process.executable` | |
| `CMDLINE` / `cmdline` (`cmdlineHash`) | `process.cmd_line` | `process.command_line` | |
| `USERNAME` / `username`, `uid` | `actor.user.name` / `.uid` | `user.name` / `user.id` | |
| `PROCESS_START_TIME` | `process.created_time` | `process.start` | |
| `containerId` / `CONTAINER_ID`, `podName` | `container.uid`, `container.pod_uuid` (name) | `container.id`, `orchestrator.resource.name` | |
| `FILEDATA_HASH` / `filedataHash` | `file.hashes[sha256]` | `file.hash.sha256` | `TODO-verify` algorithm (SHA-256 assumed) |
| `PATH` (files) | `file.path` | `file.path` | |
| DNS `HOSTNAME` / `SRV_IP_ADDR` (`LW_HA_DNS_REQUESTS`) | `query.hostname` / `dst_endpoint.ip` | `dns.question.name` / `destination.ip` | |
| `ENDPOINT_DETAILS:dst_ip_addr` / `src_ip_addr` | `dst_endpoint.ip` / `src_endpoint.ip` | `destination.ip` / `source.ip` | `LW_HA_CONNECTION_SUMMARY` |
| Logins `IP_ADDR`, `LOGIN_TIME` | `src_endpoint.ip`, `time` | `source.ip`, `@timestamp` | `LW_HA_USER_LOGINS` |

## Vulnerabilities (`/api/v2/Vulnerabilities/Hosts|Containers/search`)

| FortiCNAPP field | OCSF (Vulnerability Finding) | ECS |
|---|---|---|
| `vulnId` | `vulnerabilities[].cve.uid` | `vulnerability.id` |
| `severity` | `severity` | `vulnerability.severity` |
| `featureKey.name` / `.version` (`TODO-verify` subkeys) | `vulnerabilities[].affected_packages[].name` / `.version` | `package.name` / `package.version` |
| `fixInfo` (fixed version) | `vulnerabilities[].affected_packages[].fixed_in_version` | `vulnerability.*` (custom) |
| `status` | `status` | — |
| `riskScore`, `cveRiskScore`, `hostRiskScore` | `risk_score` | `vulnerability.score.*` (custom) |
| `mid` / `imageId`, `imageRepo` | `device.uid` / `container.image.uid`, `.name` | `host.id` / `container.image.*` |

## Compliance (`/api/v2/Configs/ComplianceEvaluations/search`)

| FortiCNAPP field | OCSF (Compliance Finding) | ECS |
|---|---|---|
| `id` / `reason` / `recommendation` | `compliance.control` / `finding_info.desc` / `remediation.desc` | `rule.id` / `message` |
| `status`, `severity` | `compliance.status`, `severity` | — |
| `account`, `region`, `resource` | `cloud.account.uid`, `cloud.region`, `resources[].uid` | `cloud.account.id`, `cloud.region`, `resource.id` |
| `section`, `reportTime` | `compliance.standards`, `time` | — |
