# Field map: Shodan / Censys → OCSF / ECS

Main fields only. Shodan fields are from the host/banner JSON (`/shodan/host/{ip}` → `data[]` banners);
Censys fields are from the Platform host/certificate schema (checked 2026-12). Verify against your API output.

| Concept | Shodan | Censys Platform | OCSF | ECS |
|---|---|---|---|---|
| IP address | `ip_str` | `host.ip` | `device.ip` / `dst_endpoint.ip` | `host.ip` / `destination.ip` |
| ASN | `asn` (`"AS64500"`) | `host.autonomous_system.asn` | `dst_endpoint.autonomous_system.number` | `destination.as.number` |
| AS org / ISP | `org`, `isp` | `host.autonomous_system.name` | `dst_endpoint.autonomous_system.name` | `destination.as.organization.name` |
| Country | `location.country_code` | `host.location.country_code` | `dst_endpoint.location.country` | `destination.geo.country_iso_code` |
| City | `location.city` | `host.location.city` | `dst_endpoint.location.city` | `destination.geo.city_name` |
| Hostnames / reverse DNS | `hostnames[]`, `domains[]` | `host.dns.reverse_dns.names[]`, `host.dns.names[]` | `dst_endpoint.hostname` / `dst_endpoint.domain` | `destination.domain` |
| Port | `data[].port` | `host.services[].port` | `dst_endpoint.port` | `destination.port` |
| Transport | `data[].transport` | `host.services[].transport_protocol` | `connection_info.protocol_name` | `network.transport` |
| Application protocol | `data[]._shodan.module` | `host.services[].protocol` | `app_name` / `connection_info.protocol_name` | `network.protocol` |
| Product / version | `data[].product`, `data[].version` | `host.services[].software[].product`, `.version`, `.vendor` | `software.name`, `software.version` (OCSF `product` object) | `service.name` / `package.name`, `package.version` |
| CPE | `data[].cpe23[]` | `host.services[].software[].cpe` | `cpe_name` | `vulnerability.*` / `package.*` (no direct ECS field) |
| Banner | `data[].data` | `host.services[].banner` | `raw_data` | `event.original` |
| TLS cert SHA-256 | `data[].ssl.cert.fingerprint.sha256` | `host.services[].cert.fingerprint_sha256` | `tls.certificate.fingerprints[].value` | `tls.server.hash.sha256` |
| TLS cert subject / issuer | `data[].ssl.cert.subject.CN`, `.issuer` | `cert.parsed.subject_dn`, `cert.parsed.issuer_dn` | `tls.certificate.subject`, `.issuer` | `tls.server.subject`, `tls.server.issuer` |
| JARM | `data[].ssl.jarm` | `host.services[].jarm.fingerprint` | `tls.ja3s_hash`-like (no JARM field; use `unmapped`) | no ECS field (custom) |
| JA4S / JA3S | `data[].ssl.ja3s` (TODO-verify) | `host.services[].tls.ja4s`, `.ja3s` | `tls.ja3s_hash.value` | `tls.server.ja3s` |
| HTTP title | `data[].http.title` | `host.services[].endpoints[].http.html_title` | `http_response.title` (unmapped in some versions) | `http.response.body.content` (no title field; custom) |
| HTTP status | `data[].http.status` | `host.services[].endpoints[].http.status_code` | `http_response.code` | `http.response.status_code` |
| Body hash | `data[].http.html_hash` (mmh3) | `...http.body_hash_sha256` | `unmapped` | custom |
| Favicon hash | `data[].http.favicon.hash` (mmh3) | `...http.favicons[].hash_md5` / `hash_phash` | `unmapped` | custom |
| Vulnerabilities (inferred) | `vulns` (keys are CVE IDs) / `data[].vulns` | `host.services[].vulns[].id`, `.kev`, `.severity` | `vulnerabilities[].cve.uid` | `vulnerability.id` |
| Threat label | `tags[]` (e.g. `c2`, `self-signed`) | `host.services[].threats[].name`, `host.services[].labels[].value` | `malware[].name` / `observables` | `threat.software.name` |
| Observation time | `data[].timestamp`, `last_update` | `host.services[].scan_time` | `time` / `last_seen_time` | `@timestamp` / `event.created` |
