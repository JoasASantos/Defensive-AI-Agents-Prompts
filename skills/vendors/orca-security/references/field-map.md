# Orca Security → OCSF / ECS field map (main fields)

Orca alerts map to OCSF **Compliance Finding (2003)** (posture), **Vulnerability Finding (2002)** (CVE alerts) or
**Detection Finding (2004)** (malware, CDR, suspicious activity). Field names are the Serving Layer / alert names
reported by integrations (`AlertId`, `OrcaScore`, `RiskLevel`, `Status`, `Title`); others are `TODO-verify` against
a real `get_alert` response, since the MCP response schema is not published.

| Orca field | OCSF | ECS | Notes |
|---|---|---|---|
| `AlertId` (`orca-1234567`) | `finding_info.uid` | `event.id` | |
| `Title` | `finding_info.title` | `rule.name` / `message` | |
| alert type / category (`TODO-verify` name) | `finding_info.types[]` | `event.category` | posture, vulnerability, malware, IAM, data, lateral movement, CDR |
| `RiskLevel` (`critical`, `high`, `medium`, `low`, `informational`) | `severity` | `event.severity` | |
| `OrcaScore` (0–10) | `risk_score` | `event.risk_score` | Context-aware score (exposure, blast radius) |
| `Status` (`open`, `in_progress`, `resolved`, snoozed `TODO-verify`) | `status` | `event.outcome` (approx.) | |
| created / last seen (`TODO-verify`) | `finding_info.created_time` / `last_seen_time` | `@timestamp` | UTC |
| asset unique ID / name | `resources[].uid` / `resources[].name` | `cloud.instance.id` / `cloud.instance.name` | |
| asset type / model (`AwsEc2Instance`, ...) | `resources[].type` | `cloud.service.name` (approx.) | |
| cloud provider / account / region | `cloud.provider`, `cloud.account.uid`, `cloud.region` | `cloud.provider`, `cloud.account.id`, `cloud.region` | |
| CVE ID (vuln alerts) | `vulnerabilities[].cve.uid` | `vulnerability.id` | |
| malware SHA-256 | `file.hashes[]` | `file.hash.sha256` | |
| recommendation | `remediation.desc` | — | |
| attack path (from `get_alert_attack_path_data`) | `finding_info.related_events` (approx.) / `details` | — | Keep under envelope `details` |
| `app_url` | `finding_info.src_url` | `event.url` | Deep link into Orca |
