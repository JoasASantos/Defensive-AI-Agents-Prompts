# Aqua and Trivy fields → OCSF / ECS (main fields)

Aqua field names come from the API objects in Aqua's open-source Terraform provider (image, vulnerability,
enforcer group, runtime policy). Audit-event fields are not public: TODO-verify against a forwarded event.

## Image (`GET /api/v2/images/{registry}/{repo}/{tag}`)
| Aqua | OCSF | ECS |
|---|---|---|
| `registry` | `container.image.labels` / custom | `container.image.registry` (custom) |
| `repository` + `tag` (`name`) | `container.image.name`, `container.image.tag` | `container.image.name`, `container.image.tag` |
| `digest` | `container.image.uid` | `container.image.hash.all` |
| `os`, `os_version` | `device.os.name`, `device.os.version` | `host.os.name`, `host.os.version` |
| `scan_status`, `scan_date` | `finding_info.last_seen_time` | `event.end` |
| `disallowed`, `permission`, `permission_comment` | `compliance.status` | `vulnerability.enumeration` n/a (custom) |
| `crit_vulns`/`high_vulns`/`med_vulns`/`low_vulns` | counts (custom) | custom |
| `malware`, `sensitive_data` | counts (custom) | custom |
| `assurance_results` | `compliance` | custom |

## Vulnerability (`GET /api/v2/risks/vulnerabilities`, `result[]`)
| Aqua | OCSF Vulnerability Finding (2002) | ECS |
|---|---|---|
| `name` (CVE id) | `vulnerabilities[].cve.uid` | `vulnerability.id` |
| `description` | `vulnerabilities[].desc` | `vulnerability.description` |
| `aqua_severity` / `vendor_severity` / `nvd_cvss3_severity` | `vulnerabilities[].severity` | `vulnerability.severity` |
| `nvd_cvss3_score`, `nvd_cvss3_vectors` | `vulnerabilities[].cve.cvss[].base_score` / `.vector_string` | `vulnerability.score.base` |
| `aqua_score` | `risk_score` | `vulnerability.score.temporal` (approx.) |
| `fix_version`, `solution` | `vulnerabilities[].fix_available`, `remediation.desc` | `vulnerability.remediation` (custom) |
| `exploitability`, `exploit_type` | `vulnerabilities[].is_exploit_available` | custom |
| `first_found_date`, `last_found_date` | `first_seen_time`, `last_seen_time` | `event.start`, `event.end` |
| `v_patch_status`, `v_patch_policy_name` | `remediation` (custom) | custom |
| `acknowledged_date`, `ack_author`, `ack_comment` | `status` = Suppressed, `comment` | custom |
| `resource` (package name/version) | `vulnerabilities[].affected_packages[]` | `package.name`, `package.version` |

## Enforcer group (`GET /api/v1/hostsbatch`)
| Aqua | Meaning |
|---|---|
| `id`, `logicalname`, `type` | Group identity and type (agent, kube_enforcer, micro_enforcer...) |
| `enforce` | `true` = blocking mode; `false` = audit only |
| `behavioral_engine`, `container_activity_protection`, `network_protection`, `host_behavioral_engine` | Which protections are on |

## Trivy JSON (`Results[].Vulnerabilities[]`)
| Trivy | OCSF | ECS |
|---|---|---|
| `VulnerabilityID` | `vulnerabilities[].cve.uid` | `vulnerability.id` |
| `PkgName`, `InstalledVersion`, `FixedVersion` | `affected_packages[].name/.version`, `fix_available` | `package.name`, `package.version` |
| `Severity` | `severity` | `vulnerability.severity` |
| `CVSS.nvd.V3Score` | `cve.cvss[].base_score` | `vulnerability.score.base` |
| `ArtifactName` (top level) | `container.image.name` / `resources[].name` | `container.image.name` |
