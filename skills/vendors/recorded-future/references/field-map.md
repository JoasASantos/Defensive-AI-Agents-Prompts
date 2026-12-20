# Recorded Future → OCSF / ECS (main fields)

| Recorded Future | OCSF | ECS | Notes |
|---|---|---|---|
| `entity.id` (`ip:…`, `idn:…`, `hash:…`, `url:…`) | `osint[].uid` | `threat.indicator.reference` | Typed RF ID |
| `entity.name` | `observables[].value` | `threat.indicator.ip|url.domain|file.hash.*|url.full` | |
| `entity.type` (`IpAddress`, `InternetDomainName`, `Hash`, `URL`, `CyberVulnerability`) | `observables[].type_id` | `threat.indicator.type` | |
| `risk.score` (0–99) | `reputation.base_score` / `osint[].confidence` | `threat.indicator.confidence` (map) | |
| `risk.criticalityLabel` | `reputation.score` (label) | `event.severity` (map) | None/Unusual/Suspicious/Malicious/Very Malicious |
| `risk.evidenceDetails[].rule` / `.evidenceString` / `.timestamp` | `osint[].comment`, `osint[].modified_time` | `threat.indicator.description` | Cite rule + timestamp |
| `links` → Threat Actor / Malware / MITRE | `threat_actor.name`, `malware[].name`, `attacks[].technique.uid` | `threat.group.name`, `threat.software.name`, `threat.technique.id` | |
| `location.asn`, `location.location.country` | `src_endpoint.autonomous_system.number`, `src_endpoint.location.country` | `source.as.number`, `source.geo.country_name` | |
| `intelCard` | `osint[].src_url` | `threat.indicator.reference` | Portal link |
| Alert `id`, `title`, `log.triggered`, `review.statusInPortal` | `finding_info.uid`, `.title`, `time`, `status` | `event.id`, `rule.name`, `@timestamp`, `event.outcome` | Field paths TODO-verify in v3 payload |
| Playbook Alert `playbook_alert_id`, `category`, `priority`, `status` | `finding_info.uid`, `category_name`, `severity`, `status` | `event.id`, `event.category`, `event.severity` | |
| Identity exposure subject (email/username), `malware_family`, `dump` | `user.email_addr`, `malware[].name` | `user.email`, `threat.software.name` | Redact secrets |
| CVE `cvssv3.score` | `vulnerabilities[].cve.cvss[].base_score` | `vulnerability.score.base` | |
