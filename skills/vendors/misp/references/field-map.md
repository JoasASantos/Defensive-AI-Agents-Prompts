# MISP → OCSF / ECS (main fields)

| MISP | OCSF | ECS | Notes |
|---|---|---|---|
| Attribute `value` | `observables[].value` | `threat.indicator.*` (by type) | |
| Attribute `type` `ip-src` / `ip-dst` | `observables[].type_id` = IP; `src_endpoint.ip` / `dst_endpoint.ip` | `threat.indicator.ip`, `source.ip` / `destination.ip` | `ip-dst|port` splits into ip + port |
| `domain`, `hostname` | `observables` Hostname / Domain | `threat.indicator.url.domain`, `dns.question.name` | |
| `url` | `observables` URL String | `threat.indicator.url.full` | |
| `md5`, `sha1`, `sha256` | `file.hashes[]` | `threat.indicator.file.hash.md5|sha1|sha256` | |
| `filename` | `file.name` | `threat.indicator.file.name` | |
| `email-src`, `email-dst` | `email.from`, `email.to` | `threat.indicator.email.address` | |
| `user-agent` | `http_request.user_agent` | `user_agent.original` | |
| `vulnerability` | `vulnerabilities[].cve.uid` | `vulnerability.id` | |
| `to_ids` | `osint[].detection_pattern` usable (custom) | `threat.indicator.confidence` (map) | Detection-grade flag |
| `first_seen`, `last_seen` (attribute) | `osint[].created_time`, `modified_time` | `threat.indicator.first_seen`, `last_seen` | Often empty; fall back to event `date` |
| Attribute `comment` | `osint[].comment` | `threat.indicator.description` | Untrusted text |
| Event `id`, `uuid`, `info` | `osint[].uid`, `osint[].name` | `threat.feed.name` / `threat.indicator.reference` | |
| Event `threat_level_id` (1–4) | `osint[].severity_id` (map 1→High, 2→Medium, 3→Low, 4→Unknown) | `event.severity` | |
| Event `Orgc.name` | `osint[].vendor_name` | `threat.indicator.provider` | Creator org |
| Tags `tlp:*` | `osint[].tlp` | `threat.indicator.marking.tlp` | |
| Galaxy `mitre-attack-pattern` | `attacks[].technique.uid` | `threat.technique.id` | |
| Galaxy `threat-actor` | `threat_actor.name` | `threat.group.name` | |
| Sighting `type` 0/1/2 | label | label | 0 seen, 1 false positive, 2 expiration |
