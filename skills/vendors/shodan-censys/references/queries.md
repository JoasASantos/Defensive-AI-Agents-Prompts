# Shodan + Censys query pack (blue team)

Replace placeholders (`<cidr>`, `<org>`, `<sha256>`...). Censys field paths come from the Platform API schema
(checked 2026-12); validate each CenQL query with the MCP tool `validate_censys_query` or `search_field_help` before
running, because field paths change between schema versions. Shodan filters: https://www.shodan.io/search/filters.

Cost notes: Shodan `count` and facets are free of query credits; `search` with filters spends 1 credit per page.
Censys searches and aggregates draw from your org's credit wallet.

## 1. What is exposed on our ranges? (scoping)
- Shodan (count + facets): `net:<cidr>` with `facets=port,product,vuln`
- Censys (aggregate on `host.services.port`): `host.ip: "<cidr>"`

## 2. Remote administration exposed to the internet
- Shodan: `net:<cidr> port:3389,22,23,5900,5985,5986`
- Censys: `host.ip: "<cidr>" and host.services.port: {3389, 22, 23, 5900, 5985, 5986}` (set syntax: TODO-verify; else chain with `or`)

## 3. Databases and caches exposed
- Shodan: `net:<cidr> product:"MySQL","PostgreSQL","MongoDB","Redis","Elasticsearch","Microsoft SQL Server"`
  (if the comma list is rejected, run one product per query)
- Censys: `host.ip: "<cidr>" and host.services.protocol: {"MYSQL", "POSTGRES", "MONGODB", "REDIS", "ELASTICSEARCH", "MSSQL"}`

## 4. Edge devices / VPN portals (frequent KEV targets)
- Shodan: `org:"<org>" product:"Fortinet","Citrix","Ivanti","Palo Alto","Cisco ASA","SonicWall"`
- Shodan by CVE (paid plans): `net:<cidr> vuln:CVE-2024-3400`
- Censys: `host.ip: "<cidr>" and host.services.software.vendor: {"Fortinet", "Citrix", "Ivanti", "Palo Alto Networks"}`
- Censys by CVE: `host.ip: "<cidr>" and host.services.vulns.id: "CVE-2024-3400"`

## 5. Unknown hosts presenting our certificate (shadow IT, forgotten servers)
- Shodan: `ssl.cert.subject.cn:"*.example.com" -net:<cidr>` (wildcard behaviour TODO-verify; also try `ssl:"example.com"`)
- Censys: `host.services.cert.names: "example.com" and not host.ip: "<cidr>"`
- Censys certificates dataset: `cert.names: "example.com"` then `censys-cert <sha256>` for details

## 6. Pivot on a certificate fingerprint (attacker infrastructure)
- Shodan: `ssl.cert.fingerprint:<sha1-or-sha256>`
- Censys: `host.services.cert.fingerprint_sha256 = "<sha256>"`

## 7. Pivot on JARM / JA4S / JA3S
- Shodan: `ssl.jarm:"<jarm>"` (optionally add `-org:"Amazon" -org:"Cloudflare"` to drop CDN noise)
- Censys: `host.services.jarm.fingerprint = "<jarm>"`; `host.services.tls.ja4s = "<ja4s>"`
- Note: JARM alone is weak (shared by common TLS stacks). Combine with port, cert or HTTP features.

## 8. Pivot on HTTP features of a phishing kit / C2 panel
- Shodan title: `http.title:"<exact title>"`
- Shodan body hash: `http.html_hash:<int>`
- Shodan favicon (mmh3): `http.favicon.hash:<int>`
- Censys title: `host.services.endpoints.http.html_title: "<exact title>"`
- Censys body hash: `host.services.endpoints.http.body_hash_sha256 = "<sha256>"`
- Censys favicon: `host.services.endpoints.http.favicons.hash_md5 = "<md5>"` (field path TODO-verify with `search_field_help`)

## 9. Known C2 frameworks / malware classified by the scanner
- Shodan: `product:"Cobalt Strike Beacon"`, `tag:c2` (tag availability depends on plan; TODO-verify)
- Censys: `host.services.threats.name: "Cobalt Strike"`; scope to an ASN with `and host.autonomous_system.asn = <asn>`

## 10. Everything on the attacker's ASN with the same open-port fingerprint
- Shodan: `asn:AS<asn> port:<p1> port:<p2>` (multiple `port:` filters are OR in Shodan; check with `count` first)
- Censys: `host.autonomous_system.asn = <asn> and host.services: (port = <p1>) and host.services: (port = <p2>)`

## 11. SSH host-key reuse (same server image across IPs)
- Shodan: `ssh.hassh:<hassh>` (TODO-verify filter availability) or search the fingerprint string: `"<ssh fingerprint>"`
- Censys: `host.services.ssh.server_host_key.fingerprint_sha256 = "<sha256>"` (path TODO-verify)

## 12. Passive DNS around a domain or IP
- Shodan DNS: `dns-domain example.com` (subdomains + records); `dns-reverse <ip>`
- Censys: DNS resolution history endpoints (see `api.md`), web properties `web.hostname: "example.com"` (TODO-verify field)

## 13. Recently changed services on a host (did it just become a C2?)
- Shodan: `shodan-host <ip> --history`
- Censys: `censys-timeline <ip>` (host event history)

## 14. Products with a given CPE exposed on our ranges
- Shodan: `net:<cidr> cpe:"cpe:2.3:a:apache:http_server"`
- Censys: `host.ip: "<cidr>" and host.services.software.cpe: "cpe:2.3:a:apache:http_server"`
