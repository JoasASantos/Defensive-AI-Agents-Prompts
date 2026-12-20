# OpenCTI / STIX → OCSF / ECS (main fields)

| OpenCTI / STIX | OCSF | ECS | Notes |
|---|---|---|---|
| Observable `observable_value` + `entity_type` (`IPv4-Addr`, `Domain-Name`, `Url`, `StixFile`, `Email-Addr`) | `observables[].value`, `.type_id` | `threat.indicator.ip|url.domain|url.full|file.hash.*|email.address` | |
| File hashes (`hashes` SHA-256/SHA-1/MD5) | `file.hashes[]` | `threat.indicator.file.hash.*` | |
| Indicator `pattern` (STIX pattern) | `osint[].detection_pattern` | `threat.indicator.description` / rule query | `pattern_type` may be `stix`, `sigma`, `yara`, `snort`, `suricata` |
| `x_opencti_score` (0–100) | `osint[].confidence` / `reputation.base_score` | `threat.indicator.confidence` (map to Low/Medium/High) | |
| `confidence` (0–100) | `osint[].confidence_id` | `threat.indicator.confidence` | Entity confidence ≠ score |
| `valid_from`, `valid_until` | `osint[].created_time`, `osint[].expiration_time` | `threat.indicator.first_seen`, `threat.indicator.modified_at` / custom expiry | |
| `revoked` | label | `threat.indicator.marking` / label | |
| `createdBy.name` | `osint[].vendor_name` | `threat.indicator.provider` | |
| `objectMarking.definition` (`TLP:AMBER`, `PAP:…`) | `osint[].tlp` | `threat.indicator.marking.tlp` | |
| `objectLabel.value` | `osint[].labels` | `tags` | |
| `standard_id` (STIX ID) / `id` (internal) | `osint[].uid` | `threat.indicator.reference` | Cite both |
| Intrusion set / threat actor `name`, `aliases` | `threat_actor.name` | `threat.group.name`, `threat.group.alias` | |
| Malware `name` | `malware[].name` | `threat.software.name` | |
| Attack pattern `x_mitre_id` | `attacks[].technique.uid` | `threat.technique.id` | |
| Vulnerability `name` (CVE) | `vulnerabilities[].cve.uid` | `vulnerability.id` | |
| Case incident `name`, `severity`, `priority` | `incident_finding` `title`, `severity`, `priority` | `event.severity` | |
