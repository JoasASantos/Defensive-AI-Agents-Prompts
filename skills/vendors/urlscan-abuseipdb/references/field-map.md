# Field map: urlscan.io / AbuseIPDB / abuse.ch → OCSF / ECS

Main fields only, from the official API responses (checked 2026-12). OCSF targets are the `observables` /
`enrichments` objects plus the referenced attribute; ECS targets use `threat.*` and `threat.enrichments.*`.

## AbuseIPDB `/check` (`data.*`)
| AbuseIPDB | OCSF | ECS |
|---|---|---|
| `ipAddress` | `observables[].value` (type IP Address) | `threat.indicator.ip` |
| `abuseConfidenceScore` (0–100) | `enrichments[].data.score` / `reputation.base_score` | `threat.indicator.confidence` (map to Low/Medium/High) |
| `totalReports`, `numDistinctUsers` | `enrichments[].data` | `threat.indicator.sightings` (totalReports) |
| `lastReportedAt` | `enrichments[].data.last_seen_time` | `threat.indicator.last_seen` |
| `countryCode` | `location.country` | `threat.indicator.geo.country_iso_code` |
| `isp`, `domain` | `autonomous_system.name` / `domain` | `threat.indicator.as.organization.name` |
| `usageType` | `enrichments[].data` | custom (`threat.indicator.description`) |
| `isTor` | `enrichments[].data` | custom |
| `isWhitelisted` | `enrichments[].data` | custom |
| `reports[].categories`, `.comment`, `.reportedAt` (verbose) | `enrichments[].data` | `threat.enrichments[].indicator.description` |

## urlscan.io result (`/api/v1/result/{uuid}/`)
| urlscan | OCSF | ECS |
|---|---|---|
| `task.url` (submitted) | `url.url_string` | `url.original` |
| `page.url` (final) | `http_request.url.url_string` | `url.full` |
| `page.domain` | `url.hostname` / `dst_endpoint.domain` | `url.domain` |
| `page.ip`, `page.asn`, `page.asnname`, `page.country` | `dst_endpoint.ip`, `.autonomous_system.number/name`, `.location.country` | `destination.ip`, `destination.as.number`, `destination.as.organization.name`, `destination.geo.country_iso_code` |
| `page.title` | `web_resources[].name` (unmapped in some versions) | custom |
| `page.tlsIssuer`, `page.tlsValidFrom`, `page.tlsAgeDays` | `tls.certificate.issuer`, `.created_time` | `tls.server.issuer`, `tls.server.not_before` |
| `data.requests[].response.hash` | `file.hashes[].value` | `file.hash.sha256` |
| `lists.urls[]`, `lists.domains[]`, `lists.ips[]` | `observables[]` | `threat.indicator.*` (one per value) |
| `verdicts.overall.malicious`, `.score`, `.brands[]` | `enrichments[].data` / `malware` or `reputation` | `threat.indicator.confidence`, custom brand field |
| `task.time` | `time` | `@timestamp` |
| `task.uuid` | `metadata.uid` | `event.id` |

## URLhaus (`/url/`, `/host/`, `/payload/`)
| URLhaus | OCSF | ECS |
|---|---|---|
| `url`, `host` | `url.url_string`, `url.hostname` | `threat.indicator.url.full`, `threat.indicator.url.domain` |
| `url_status` (online/offline) | `enrichments[].data` | custom |
| `threat` (e.g. malware_download) | `malware[].classification_ids` | `threat.indicator.description` |
| `tags[]` | `malware[].name` | `threat.software.name` |
| `date_added`, `last_online` | `first_seen_time`, `last_seen_time` | `threat.indicator.first_seen`, `.last_seen` |
| `payloads[].response_sha256`, `.signature` | `file.hashes[]`, `malware[].name` | `file.hash.sha256`, `threat.software.name` |

## MalwareBazaar (`get_info` → `data[]`)
| MalwareBazaar | OCSF | ECS |
|---|---|---|
| `sha256_hash`, `sha1_hash`, `md5_hash` | `file.hashes[]` | `file.hash.sha256/sha1/md5` |
| `file_name`, `file_type`, `file_type_mime`, `file_size` | `file.name`, `file.type`, `file.mime_type`, `file.size` | `file.name`, `file.extension`, `file.mime_type`, `file.size` |
| `signature` | `malware[].name` | `threat.software.name` |
| `tags[]` | `malware[].classifications` | `tags` |
| `imphash`, `tlsh`, `ssdeep` | `file.hashes[]` (algorithm 99/other) | `file.pe.imphash`, custom |
| `first_seen`, `last_seen` | `first_seen_time`, `last_seen_time` | `threat.indicator.first_seen`, `.last_seen` |

## ThreatFox (`search_ioc` / `malwareinfo` → `data[]`)
| ThreatFox | OCSF | ECS |
|---|---|---|
| `ioc` (value), `ioc_type` (ip:port, domain, url, md5_hash, sha256_hash) | `observables[].value`, `.type_id` | `threat.indicator.type` + matching `threat.indicator.*` |
| `threat_type` (botnet_cc, payload_delivery...) | `malware[].classification_ids` | `threat.indicator.description` |
| `malware`, `malware_printable`, `malware_alias` | `malware[].name` | `threat.software.name`, `threat.software.alias` |
| `confidence_level` | `confidence_score` | `threat.indicator.confidence` |
| `first_seen`, `last_seen` | `first_seen_time`, `last_seen_time` | `threat.indicator.first_seen`, `.last_seen` |
| `reference`, `tags[]` | `enrichments[].data` | `threat.indicator.reference`, `tags` |
