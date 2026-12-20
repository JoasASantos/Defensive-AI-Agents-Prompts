# Aqua Security query cookbook

Aqua has no hunting query language exposed through its API. Questions are answered with (A) API filters,
(B) Trivy scans (CLI or Trivy MCP), and (C) SIEM queries over Aqua audit events forwarded by syslog/webhook.
Validate field names against one real forwarded event before use: Aqua's audit schema is not public (TODO-verify).

## A. API (script `scripts/aqua_security_api.py`)

| # | Question | Command |
|---|---|---|
| 1 | All vulnerability risks across the environment, worst first | `vulns --limit 2000` then sort by `aqua_score` / filter `aqua_severity in (critical, high)` |
| 2 | Vulnerabilities of one image | `vulns --image library/nginx:1.25 --registry "Docker Hub"` |
| 3 | Exploitable CVEs with a fix (patch now) | from #1, keep `exploitability` not empty and `fix_version` not empty |
| 4 | Is the image blocked / passing assurance? | `image --registry R --repo P --tag T` → `disallowed`, `assurance_results`, `scan_status`, `malware`, `sensitive_data` |
| 5 | Is a CVE virtually patched (vShield)? | from #2, `v_patch_status`, `v_patch_policy_enforce` |
| 6 | Which risks were accepted, by whom, until when? | `acks` → `ack_author`, `ack_comment`, `ack_expiration_days` |
| 7 | Which enforcer groups are only auditing (not blocking)? | `enforcer-groups` → `enforce == false`, `behavioral_engine`, `container_activity_protection`, `network_protection` |
| 8 | What does the runtime policy block? | `runtime-policy "<name>"` → `drift_prevention`, `enforce`, `block_fileless_exec`, `enable_crypto_mining_dns`, `enable_ip_reputation`, `container_exec`, `allowed_executables` |

## B. Trivy (open source; MCP tools `scan_image`, `scan_filesystem`, `scan_repository`, `findings_list`, `findings_get`)

| # | Question | Trivy CLI equivalent |
|---|---|---|
| 9 | Critical/high CVEs with fixes in an image | `trivy image --severity CRITICAL,HIGH --ignore-unfixed --format json repo/app:1.4.2` |
| 10 | Secrets baked into an image (T1552.001) | `trivy image --scanners secret --format json repo/app:1.4.2` |
| 11 | Misconfigurations in IaC / K8s manifests | `trivy config --format json ./deploy` |
| 12 | Cluster-wide vulnerability and misconfig summary | `trivy k8s --report summary` (needs kube context: read-only RBAC) |
| 13 | SBOM for an incident image (for later CVE matching) | `trivy image --format cyclonedx --output sbom.json repo/app:1.4.2` |

## C. SIEM over forwarded Aqua audit events (field names TODO-verify)

| # | Question | Sketch (KQL-style; translate with `query-translator`) |
|---|---|---|
| 14 | Blocked runtime events in the last 24 h | `AquaAudit \| where TimeGenerated > ago(24h) and result == "block" \| summarize count() by rule, image, host` |
| 15 | Drift: executables not in the original image | `AquaAudit \| where category has "drift" \| project TimeGenerated, host, container, image, command` |
| 16 | Interactive exec into containers | `AquaAudit \| where action has "exec" \| project TimeGenerated, user, container, image, command` |

Ask the analyst which table/index Aqua audit lands in before writing the final query.
