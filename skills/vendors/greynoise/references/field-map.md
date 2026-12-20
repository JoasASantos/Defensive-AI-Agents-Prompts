# GreyNoise fields → OCSF / ECS (main fields only)

Field names from the v3 IP response; verify against a live response (`greynoise_api.py ip <ip>`), as v3 nests
scanner data under `internet_scanner_intelligence` and RIOT data under `business_service_intelligence` (TODO-verify exact nesting for your plan).

| GreyNoise | OCSF | ECS | Notes |
|---|---|---|---|
| `ip` | `observables[].value` (type IP), `src_endpoint.ip` | `source.ip` / `threat.indicator.ip` | |
| `internet_scanner_intelligence.classification` (`benign`/`malicious`/`unknown`) | `reputation.base_score` / `threat_intel.verdict` (custom mapping) | `threat.indicator.confidence` (map) | Do not map `benign` to "safe" |
| `business_service_intelligence.found`, `.trust_level`, `.name`, `.category` | `osint[].vendor_name` / custom | `threat.indicator.provider` + labels | RIOT / known service |
| `first_seen`, `last_seen` | `osint[].created_time`, `osint[].modified_time` | `threat.indicator.first_seen`, `threat.indicator.last_seen` | UTC dates |
| `tags[]` | `osint[].labels` | `threat.indicator.description` / `tags` | Exploit and scanner tags |
| `cve[]` | `vulnerabilities[].cve.uid` | `vulnerability.id` | |
| `actor` | `threat_actor.name` | `threat.group.name` | Usually benign research actors |
| `metadata.asn`, `metadata.organization` | `src_endpoint.autonomous_system.number`, `.name` | `source.as.number`, `source.as.organization.name` | |
| `metadata.source_country`, `metadata.city` | `src_endpoint.location.country`, `.city` | `source.geo.country_name`, `source.geo.city_name` | |
| `metadata.tor`, `vpn`, `vpn_service` | `src_endpoint.proxy_endpoint` / labels | labels | |
| `spoofable` | label | label | Handshake not completed |
| `raw_data.scan[].port`, `.protocol` | `dst_endpoint.port`, `connection_info.protocol_name` | `destination.port`, `network.transport` | Ports scanned |
| `raw_data.web.paths[]`, `.useragents[]` | `http_request.url.path`, `http_request.user_agent` | `url.path`, `user_agent.original` | |
