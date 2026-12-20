# Tenable Cloud Security → OCSF / ECS field map (main fields)

Findings map to OCSF **Compliance Finding (2003)** (posture), **Vulnerability Finding (2002)** (vulnerability
types) or **Detection Finding (2004)**; entities to OCSF `resources[]` / Cloud Resources Inventory.

| Tenable field | OCSF | ECS | Notes |
|---|---|---|---|
| `Findings.Id` | `finding_info.uid` | `event.id` | |
| `Policy` | `finding_info.title` / `compliance.control` | `rule.name` | |
| `Description` | `finding_info.desc` | `message` | |
| `Severity` | `severity` / `severity_id` | `event.severity` | Informational…Critical |
| `Status` / `SubStatus` | `status` / `status_detail` | — | |
| `CreationTime` / `OpenTime` | `finding_info.created_time` / `first_seen_time` | `@timestamp` / `event.start` | UTC |
| `StatusUpdateTime` | `finding_info.modified_time` | `event.end` (approx.) | |
| `Provider` | `cloud.provider` | `cloud.provider` | Aws / Azure / Gcp / Oci |
| `AccountId` / `AccountName` | `cloud.account.uid` / `.name` | `cloud.account.id` / `.name` | |
| `AccountPath` | `cloud.org.ou_name` (approx.) | `labels.account_path` | Folder path |
| `Resources` | `resources[]` (`uid`, `name`, `type`) | `cloud.resource.id` (custom) | |
| `Remediation` | `remediation.desc` | — | |
| `Link` | `finding_info.src_url` | `event.reference` | Console link |
| `Entities.Id` / `Name` | `resources[].uid` / `.name` | `cloud.instance.id` / `cloud.instance.name` | |
| `Entities.__typename` | `resources[].type` | — | |
| `Entities.Region` | `cloud.region` | `cloud.region` | |
| `Entities.Tags` / `Labels` | `resources[].labels` / `.tags` | `labels.*` | |
| `Entities.SyncTime` | `metadata.processed_time` | `event.ingested` | Data freshness |
| VPR score / severity | `vulnerabilities[].severity` + `vulnerabilities[].vendor_name`-specific score | `vulnerability.score.*` | field names `TODO-verify` |
| EPSS | `vulnerabilities[].cve.epss.score` | `vulnerability.*` (custom) | field name `TODO-verify` |
