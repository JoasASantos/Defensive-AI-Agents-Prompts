# Wiz → OCSF / ECS field map (main fields)

Wiz Issues map best to OCSF **Compliance Finding (2003)** / **Detection Finding (2004)**; vulnerability findings
to **Vulnerability Finding (2002)**. Field names below come from the GraphQL objects in `queries.md`.

| Wiz field | OCSF | ECS | Notes |
|---|---|---|---|
| `issuesV2.id` | `finding_info.uid` | `event.id` | |
| `type` (`CLOUD_CONFIGURATION`, `TOXIC_COMBINATION`, `THREAT_DETECTION`) | `finding_info.types[]` / class choice | `event.category` | THREAT_DETECTION → Detection Finding |
| `severity` | `severity` (`severity_id`) | `event.severity` (numeric) / `vulnerability.severity` | INFORMATIONAL=1 … CRITICAL=5 |
| `status` (OPEN, IN_PROGRESS, RESOLVED, REJECTED) | `status` | `event.outcome` (approx.) | |
| `createdAt` | `finding_info.created_time` | `@timestamp` | UTC |
| `statusChangedAt` / `updatedAt` | `finding_info.modified_time` | `event.ingested` (approx.) | |
| `control.name` / `sourceRule.name` | `finding_info.title`, `compliance.control` | `rule.name` | |
| `control.id` / `sourceRule.id` | `compliance.control` / `finding_info.analytic.uid` | `rule.id` | |
| `control.resolutionRecommendation` | `remediation.desc` | — | |
| `project.name` | `metadata.tenant_uid` / `resources[].group.name` | `labels.project` | |
| `entitySnapshot.providerId` / `externalId` | `resources[].uid` | `cloud.instance.id` / `cloud.resource.id` | ARN, Azure resource ID, GCP full name |
| `entitySnapshot.name` | `resources[].name` | `cloud.instance.name` | |
| `entitySnapshot.nativeType` / `type` | `resources[].type` | `cloud.service.name` (approx.) | |
| `entitySnapshot.cloudPlatform` | `cloud.provider` | `cloud.provider` | |
| `entitySnapshot.region` | `cloud.region` | `cloud.region` | |
| `entitySnapshot.subscriptionExternalId` | `cloud.account.uid` | `cloud.account.id` | |
| `entitySnapshot.subscriptionName` | `cloud.account.name` | `cloud.account.name` | |
| `vulnerabilityFindings.name` (CVE) | `vulnerabilities[].cve.uid` | `vulnerability.id` | |
| `score` / `CVSSSeverity` | `vulnerabilities[].cve.cvss[].base_score` / `severity` | `vulnerability.score.base` / `vulnerability.severity` | |
| `hasExploit`, `hasCisaKevExploit` | `vulnerabilities[].is_exploit_available`, `vulnerabilities[].kev_info` | `vulnerability.*` (custom) | |
| `fixedVersion` | `vulnerabilities[].fix_available` + `affected_packages[].fixed_in_version` | `package.fixed_version` (custom) | |
| `detailedName` / `version` | `affected_packages[].name` / `.version` | `package.name` / `package.version` | |
| `firstDetectedAt` / `lastDetectedAt` | `first_seen_time` / `last_seen_time` | `event.start` / `event.end` | |
| Threat actor principal (Wiz Defend) | `actor.user.name` / `actor.user.uid` | `user.name` / `user.id` | `TODO-verify` field names |
| Threat source IP (Wiz Defend) | `src_endpoint.ip` | `source.ip` | `TODO-verify` field names |
