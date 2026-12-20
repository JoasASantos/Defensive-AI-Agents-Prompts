# Benign DNS patterns that look like DGA, tunneling or fast-flux

Use in SKILL.md step 3. A match **tags** a record (`fp_pattern`, −40 score); it does not delete it.
Attackers abuse these same platforms (cloud-hosted C2, CDN fronting, DNS-over-legit-services), so a
matched pattern plus an unexpected issuing process or a server client still deserves a look.

Always confirm with the **issuing process**: a lookup under an AV vendor's domain made by that vendor's
signed agent is benign; the same lookup made by `powershell.exe` is not.

Patterns below are well-known examples; vendors change domains. Keep a local, reviewed copy (watchlist /
lookup table) with an owner and a review date, and add org-specific entries.

## 1. Security products doing reputation lookups over DNS
High-entropy, hash-like labels are the *design* (file hash, URL hash or IP encoded into the query).
| Pattern (examples) | Why it looks bad |
|---|---|
| Sophos `*.sophosxl.net` | Hash-encoded file/URL reputation labels, high volume |
| McAfee/Trellix GTI `*.avqs.mcafee.com`, `*.avts.mcafee.com` | Long encoded labels |
| ESET `*.e5.sk` and similar | Encoded queries |
| Spamhaus `*.zen.spamhaus.org`, `*.dbl.spamhaus.org`, `*.dq.spamhaus.net` | Reversed IP / domain lookups (DNSBL) |
| Other DNSBL/RBL: `*.barracudacentral.org`, `*.spamcop.net`, `*.sorbs.net`, `*.uribl.com`, `*.surbl.org`, `*.mailspike.net` | Reversed IP labels, very high volume from mail gateways |
| Team Cymru malware hash registry `*.hash.cymru.com`, ASN lookups `*.origin.asn.cymru.com` | Hash labels |
| EDR / NGAV cloud lookups (vendor-specific subdomains) | Periodic, hash-like |

Expected client: mail gateways, MTAs, AV/EDR agents, spam filters. Unexpected client (user process,
workstation running `nslookup` loops) = investigate.

## 2. CDNs and cloud platforms (random-looking hostnames, low TTL, many IPs)
Low TTLs and rotating IPs are normal here: do **not** score fast-flux for these apexes.
- `*.akamaiedge.net`, `*.akamai.net`, `*.edgekey.net`, `*.akamaihd.net`
- `*.cloudfront.net` (e.g. `d1a2b3c4d5e6f7.cloudfront.net`)
- `*.azureedge.net`, `*.azurefd.net`, `*.trafficmanager.net`, `*.cloudapp.azure.com`, `*.windows.net`
- `*.fastly.net`, `*.fastlylb.net`, `*.cdn.cloudflare.net`
- `*.googleusercontent.com`, `*.gvt1.com`, `*.gvt2.com`, `*.1e100.net`
- `*.amazonaws.com` (EC2/S3/ELB hostnames embed IPs and random IDs), `*.elb.amazonaws.com`
- `*.edgesuite.net`, `*.llnwd.net`, `*.cdn77.org`
Caution: free/self-service subdomains on these platforms (e.g. `*.cloudfront.net`, `*.azurewebsites.net`,
`*.herokuapp.com`, `*.workers.dev`, `*.pages.dev`, `*.ngrok-free.app`, `*.trycloudflare.com`) are also used for
C2 and phishing: tag but keep scoring on behavior and client.

## 3. Telemetry, update and OS connectivity
- Microsoft: `*.events.data.microsoft.com`, `*.update.microsoft.com`, `*.delivery.mp.microsoft.com`,
  `*.dl.delivery.mp.microsoft.com`, `msftconnecttest.com`, `*.msedge.net`, `*.wns.windows.com`
- Apple: `*.apple.com`, `*.icloud.com`, `*.push.apple.com`, `*.mzstatic.com`, `*.aaplimg.com`
- Google: `*.googleapis.com`, `connectivitycheck.gstatic.com`, `*.gstatic.com`
- Browser features: Chromium's random-label probes at startup (7–15 random lowercase letters, single label,
  NXDOMAIN, looking for DNS hijacking: "intranet redirect detector"). They resemble DGA bursts but are
  single-label names (no TLD) or resolved against the search suffix (`<random>.corp.example`).
- NTP: `*.pool.ntp.org`, `time.windows.com`, `time.apple.com`
- Telemetry SDKs/analytics: `*.sentry.io`, `*.newrelic.com`, `*.datadoghq.com`, `*.segment.io`,
  `*.app-measurement.com`, `*.crashlytics.com`
- Certificate checks: OCSP/CRL (`ocsp.*`, `crl.*` of public CAs such as `ocsp.digicert.com`, `r3.o.lencr.org`,
  `*.o.lencr.org`)

## 4. Collaboration / SaaS with random or long hostnames
- Microsoft 365: `*.sharepoint.com`, `*.teams.microsoft.com`, `*.office.com`, `*.outlook.com`, `*.lync.com`
- Zoom (`*.zoom.us` with numeric/zone labels), Webex (`*.webex.com`), Slack (`*.slack-edge.com`)
- WebRTC / ICE: `*.l.google.com`, TURN/STUN servers
- Salesforce `*.force.com`, ServiceNow `*.service-now.com`, Okta `*.okta.com`/`*.oktacdn.com`
  (tenant names can look random)

## 5. Internal and infrastructure patterns
- Reverse lookups: `*.in-addr.arpa`, `*.ip6.arpa` (PTR floods from logging/monitoring tools, SIEM
  enrichment, mail servers)
- Active Directory: `_ldap._tcp.dc._msdcs.<domain>`, `_kerberos._tcp.*`, `_gc._tcp.*`, GUID-based
  `<guid>._msdcs.<domain>` (DC replication: GUID labels look high-entropy)
- Search-suffix appends: external names with the corp suffix appended (`www.google.com.corp.example`) =
  NXDOMAIN noise, not DGA
- Kubernetes/service mesh: `*.svc.cluster.local`, `*.cluster.local` and search-path expansion
  (`ndots:5`) generating 4–5 NXDOMAINs per external lookup from pods
- Cloud internal: `*.compute.internal`, `*.ec2.internal`, `*.internal.cloudapp.net`, `*.c.<project>.internal`
- DHCP-registered workstation names with asset-tag style random strings
- Load balancer health checks and monitoring probes (high volume, perfectly periodic)

## 6. Legitimate DNS-heavy designs that resemble tunneling
- **Email authentication:** DKIM selectors (`<selector>._domainkey.<domain>` TXT, long RSA keys > 512 B),
  SPF (`TXT` lookups with includes), DMARC (`_dmarc.<domain>` TXT), MTA-STS, BIMI. Large TXT responses
  from mail gateways are normal.
- **Domain verification TXT records** (`google-site-verification`, `MS=ms…`, `_acme-challenge` for ACME DNS-01).
- **DNSSEC** validation: DNSKEY/RRSIG/DS responses > 512 B (EDNS0) from resolvers.
- **Service discovery:** `_srv` records, mDNS/Bonjour (`*.local`), `_tcp`/`_udp` labels.
- **Some VPN/remote-access and endpoint agents** encode device IDs in subdomains for check-in or
  connectivity tests; document by process and add a narrow entry.
- **Anti-spam DNS caches** querying the same reversed-IP patterns millions of times.

## 7. NXDOMAIN-heavy but benign
- Misconfigured applications retrying a decommissioned hostname (single name, high count: not DGA).
- WPAD (`wpad.<suffix>`) and ISATAP lookups.
- Chromium random probes (section 3).
- Printers/IoT with stale configuration.
- Typos in user browsing (low volume, diverse, human timing).
DGA differs: **many distinct** random registered domains, machine timing, single client process.

## 8. Fast-flux look-alikes
Large consumer services with GeoDNS and short TTLs (CDNs, video streaming, ad networks, gaming platforms)
show many IPs and ASNs. Distinguish by: IPs belong to the provider's own ASNs (not residential ISPs),
domain age is years, and the org's client count is high.

## Maintaining this list
- Every entry needs: pattern, rationale, expected issuing process/client role, owner, added date, review date.
- Prefer **apex + expected process** over apex alone; never allowlist a whole public suffix
  (`*.com.br`, `*.co.uk`) or a free-hosting apex without a process condition.
- Review quarterly; remove entries for products no longer deployed.
