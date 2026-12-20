# Tenable field map (vulnerability export → OCSF / ECS)

Source: vulnerability export chunk objects (`GET /vulns/export/{uuid}/chunks/{id}`). Field paths below are the
common ones; verify against a sample chunk from your tenant. OCSF class: Vulnerability Finding (2002).

| Tenable field | OCSF | ECS | Notes |
|---|---|---|---|
| `asset.uuid` | `resources[].uid` / `device.uid` | `host.id` | Tenable asset UUID |
| `asset.hostname` | `device.hostname` | `host.hostname` | |
| `asset.fqdn` | `device.domain` + hostname | `host.domain` | |
| `asset.ipv4` | `device.ip` | `host.ip` | |
| `asset.operating_system` | `device.os.name` | `host.os.full` | List |
| `asset.agent_uuid` | `device.agent_list[].uid` | `agent.id` | Nessus Agent |
| `plugin.id` | `finding_info.product_uid` / `vulnerabilities[].kb_article_list` | `vulnerability.id` (scanner-specific) | Plugin, not CVE |
| `plugin.name` | `finding_info.title` | `vulnerability.description` (short) | |
| `plugin.cve` | `vulnerabilities[].cve.uid` | `vulnerability.id` | One plugin may list many CVEs |
| `plugin.cvss3_base_score` | `vulnerabilities[].cve.cvss[].base_score` | `vulnerability.score.base` | Also `cvss_base_score` (v2) |
| `plugin.vpr.score` | `risk_score` (no exact OCSF field) | — (keep as `tenable.vpr`) | Tenable proprietary 0–10 |
| `plugin.exploit_available` | `vulnerabilities[].is_exploit_available` | — | |
| `plugin.solution` | `vulnerabilities[].remediation.desc` | — | |
| `severity` | `severity` / `severity_id` | `vulnerability.severity` | info, low, medium, high, critical |
| `state` | `status` (New/In Progress/Resolved) | — | OPEN/REOPENED → open; FIXED → resolved |
| `first_found` | `finding_info.first_seen_time` | `event.created` | ISO 8601 |
| `last_found` | `finding_info.last_seen_time` | `event.ingested` (approx.) | |
| `last_fixed` | `end_time` | — | Present when FIXED |
| `port.port`, `port.protocol` | `vulnerabilities[].affected_packages` (n/a) / `dst_endpoint.port` | `destination.port`, `network.transport` | Service where found |
| `output` | `raw_data` | `vulnerability.report_id` (n/a) / `message` | Plugin output: untrusted, may contain secrets |
| `scan.uuid` | `metadata.correlation_uid` | `vulnerability.scanner.vendor` + id | |
