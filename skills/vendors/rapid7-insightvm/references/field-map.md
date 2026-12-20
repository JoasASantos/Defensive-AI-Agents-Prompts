# Rapid7 InsightVM fields → OCSF / ECS (main fields only)

Sources: Bulk Export column list (rapid7-bulk-export-mcp agent skill) and the v3/v4 OpenAPI specs, checked 2026-12.
v4/v3 JSON names differ from Bulk Export columns; verify against a live response before automating.

| InsightVM (Bulk Export column / API) | OCSF (Vulnerability Finding, class 2002) | ECS | Notes |
|---|---|---|---|
| `assetId` / v3 `id` | `resource.uid` / `device.uid` | `host.id` | |
| `hostName` / v3 `hostName` | `device.hostname` | `host.hostname` | |
| `ip` / v3 `ip` | `device.ip` | `host.ip` | |
| `mac` | `device.mac` | `host.mac` | |
| `osFamily`, `osProduct`, `osVersion` / v3 `os` | `device.os.type`, `.name`, `.version` | `host.os.family`, `host.os.name`, `host.os.version` | |
| `agentId` | `device.agent_list[].uid` | `agent.id` | Insight Agent |
| `sites`, `assetGroups`, `tags` | `device.groups[]`, labels | `host` labels / `tags` | Criticality and owner tags live here |
| `vulnId` / v3 vulnerability `id` | `finding_info.uid` / `vulnerabilities[].uid` | `vulnerability.id` | Rapid7 check ID, e.g. `msft-cve-…` |
| `cves[]` | `vulnerabilities[].cve.uid` | `vulnerability.id` (CVE) | List column |
| `title` | `vulnerabilities[].title` | `vulnerability.description` (short) | |
| `severity` (`Critical`/`Severe`/`Moderate`) | `vulnerabilities[].severity` (map) | `vulnerability.severity` | Rapid7 three-level scale, not CVSS bands |
| `cvssV3Score`, `cvssV3Severity` | `vulnerabilities[].cve.cvss[].base_score`, `.severity` | `vulnerability.score.base`, `vulnerability.score.version` | |
| `epssscore`, `epsspercentile` | `vulnerabilities[].cve.epss.score`, `.percentile` | custom (`vulnerability.epss`) | |
| `hasExploits` | `vulnerabilities[].is_exploit_available` | custom label | Not the same as CISA KEV |
| `riskScoreV2_0` | `risk_score` | `risk.calculated_score` | Prefer over legacy `riskScore` |
| `firstFoundTimestamp` | `finding_info.first_seen_time` | `event.created` / custom | UTC |
| `reintroducedTimestamp` | custom | custom | Patch regression |
| `port`, `protocol` | `vulnerabilities[].affected_code` / `dst_endpoint.port` | `destination.port`, `network.transport` | |
| `bestSolutionSummary`, `bestSolutionFix` | `vulnerabilities[].remediation.desc` | `vulnerability.remediation` (custom) | Fix may contain HTML |
| `proof` (exceptions / remediation export) | `vulnerabilities[].affected_packages` / evidence | custom | Scanner evidence: untrusted text |
