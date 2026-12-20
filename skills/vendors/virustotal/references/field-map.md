# VirusTotal fields → OCSF / ECS (main fields only)

VT API v3 objects are `{"data": {"id", "type", "attributes": {...}}}`. Paths below are under `attributes`.
Verify against a live response (`virustotal_api.py file <hash>`); GTI-only fields (e.g. `gti_assessment`) are TODO-verify.

## File
| VirusTotal | OCSF | ECS | Notes |
|---|---|---|---|
| `data.id` / `sha256`, `sha1`, `md5` | `file.hashes[]` (`algorithm_id`, `value`) | `file.hash.sha256`, `.sha1`, `.md5` | |
| `meaningful_name`, `names[]` | `file.name` | `file.name` | Names are attacker-chosen |
| `size`, `type_description`, `magic` | `file.size`, `file.mime_type` (approx.) | `file.size`, `file.mime_type` | |
| `last_analysis_stats.malicious` / `.suspicious` / `.undetected` | `reputation.score` (custom) / `osint[].confidence` | `threat.indicator.confidence` (derived) | Report as counts, not a verdict |
| `last_analysis_results.<engine>.result` | `malware[].name` | `threat.software.name` | Per-engine names |
| `popular_threat_classification.suggested_threat_label` | `malware[].name`, `malware[].classification_ids` | `threat.software.name`, `threat.software.type` | |
| `first_submission_date`, `last_analysis_date` (epoch s) | `osint[].created_time`, `osint[].modified_time` | `threat.indicator.first_seen`, `threat.indicator.last_seen` | Convert to ISO 8601 UTC |
| `times_submitted`, `unique_sources` | custom | custom | Global prevalence |
| `signature_info.signers`, `.verified` | `file.signature.certificate.subject`, `file.signature.state_id` | `file.code_signature.subject_name`, `.status` | |
| `tags[]` | `osint[].labels` | `tags` | |
| `crowdsourced_yara_results[].rule_name` | `finding_info.analytic.name` | `rule.name` | |

## Behaviour summary (`/files/{id}/behaviour_summary`)
| VirusTotal | OCSF | ECS |
|---|---|---|
| `processes_created[]`, `command_executions[]` | `process.cmd_line` | `process.command_line` |
| `files_written[]`, `files_dropped[].path` | `file.path` | `file.path` |
| `registry_keys_set[].key` | `reg_key.path` | `registry.path` |
| `dns_lookups[].hostname`, `ip_traffic[].destination_ip` | `query.hostname`, `dst_endpoint.ip` | `dns.question.name`, `destination.ip` |
| `mutexes_created[]` | custom | custom |
| `mitre_attack_techniques[].id` | `attacks[].technique.uid` | `threat.technique.id` |

## Domain / IP / URL
| VirusTotal | OCSF | ECS |
|---|---|---|
| domain `data.id` | `observables[].value` (Domain), `dst_endpoint.domain` | `threat.indicator.url.domain` / `destination.domain` |
| `creation_date`, `whois`, `registrar` | `domain_info.created_time`, `.registrar` (custom) | `threat.indicator.first_seen` (approx.), labels |
| `last_dns_records[]` | `answers[]` | `dns.answers` |
| `categories{}` | `category_name` (custom) | `url.category` (custom) |
| IP `asn`, `as_owner`, `country` | `dst_endpoint.autonomous_system.number`, `.name`, `dst_endpoint.location.country` | `destination.as.number`, `destination.as.organization.name`, `destination.geo.country_iso_code` |
| URL `url`, `final_url`, `last_http_response_code` | `url.url_string`, `http_response.code` | `url.original`, `http.response.status_code` |
| `reputation` (community score) | custom | custom |
