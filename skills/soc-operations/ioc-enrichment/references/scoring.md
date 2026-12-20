# IOC scoring model

Transparent additive model, clamped to 0–100. Show every factor in the output so the analyst can disagree with
a specific line instead of with an opaque number. Tune weights to your TI sources; keep the structure.

## 1. Base factors

| Factor | Points |
|---|---|
| High-confidence malicious from a curated/commercial TI source (named family, C2, phishing kit) | +40 |
| Second independent source agrees (different vendor, not a re-publisher of the first) | +15 |
| Internal intel (`ti.reports`) links the IOC to an actor/campaign targeting your sector | +15 |
| Multi-engine detection ratio ≥ 10 engines for a hash | +30 (≥ 3 engines: +15) |
| Sandbox verdict malicious with behaviour (C2 beacon, injection, credential theft) | +25 |
| Domain registered < 30 days ago | +15 (< 7 days: +20) |
| Lookalike of an owned/protected brand | +20 |
| Allowed internal sighting (traffic or execution) | +20 (does not make benign things bad; it raises **priority**) |
| Indicator present in the original alert as the cause of the detection | +10 |

## 2. Reducing factors

| Factor | Points |
|---|---|
| Only low-quality/open feeds list it, no detail, last seen > 90 days | −15 |
| IP last malicious > 30 days ago and belongs to a cloud/VPS provider (re-assigned) | −20 |
| Signed by a trusted publisher and prevalent in fleet > 50 hosts for > 30 days (hashes) | −30 |
| Top-ranked popular domain (e.g. in a top-10k popularity list) and no URL-level evidence | −30 |
| Known sinkhole | set label `sinkholed`; score capped at 50 (a sighting means an **infected host**, so the sighting still matters) |
| Owned infrastructure | label `owned`; score 0; never sent to third parties |

Labels: `malicious` ≥ 75, `suspicious` 40–74, `unknown` 15–39, `benign` < 15.
Confidence: `high` if ≥ 2 independent sources + internal evidence agree; `medium` with one strong source;
`low` otherwise.

## 3. Shared infrastructure catalogue (flag, do not over-block)

| Category | Examples (non-exhaustive) | Handling |
|---|---|---|
| CDN / edge | Akamai, Cloudflare, Fastly, CloudFront ranges | IP reputation meaningless; pivot to host header / SNI / URL |
| Hyperscaler compute | AWS, Azure, GCP, Oracle, DigitalOcean, OVH, Hetzner, Linode | IP re-use is fast: short expiry, prefer domain/URL |
| SaaS / file sharing | Google Drive/Docs/Forms, OneDrive/SharePoint, Dropbox, Box, WeTransfer, Notion, GitHub raw, Pastebin, Discord CDN, Telegram | T1102 / T1567. Block or detect at URL/tenant level, never domain |
| Serverless/static hosting | `*.workers.dev`, `*.pages.dev`, `*.web.app`, `*.firebaseapp.com`, `*.netlify.app`, `*.vercel.app`, `*.azurewebsites.net`, `*.blob.core.windows.net`, `*.s3.amazonaws.com` | Score the full hostname, not the parent |
| URL shorteners / redirectors | bit.ly, t.co, tinyurl, `google.com/url`, ad/email trackers | Resolve in sandbox; score the final URL |
| Dynamic DNS | duckdns, no-ip, ddns.net and similar | Subdomain-level scoring; category itself is a +10 risk signal in enterprise traffic |
| Anonymizers | TOR exit nodes, commercial VPN egress, residential proxies | Context, not maliciousness: flag `anonymizer`; matters greatly for sign-ins |
| Internet scanners | Shodan, Censys, research scanners, Shadowserver | Inbound only: usually `benign`/noise unless exploitation succeeded |
| Core services | Public DNS resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9), NTP pools, OS update, CRL/OCSP endpoints | Never block; reputation hits are false positives |

## 4. TI conflicts

- **One vendor malicious, others clean:** check the tag and date. Old phishing on a now-parked domain is
  `unknown`, not malicious. Re-registered expired domains change hands.
- **Detection names generic** (`Trojan.Generic`, `ML.Attribute.HighConfidence`, `Suspicious`) count as half.
- **PUA/adware vs malware:** label `suspicious` and route to policy, not incident.
- **Hash present in software inventory with valid signature:** suspect TI false positive; check the signer
  certificate status (revoked/stolen certs are a known technique; T1553.002).

## 5. Expiry defaults for blocks and watchlists

| Type | Block expiry | Watchlist expiry |
|---|---|---|
| IPv4/IPv6 | 30 days | 30 days |
| Domain | 90 days | 90 days |
| URL | 30 days | 30 days |
| Hash | none | none |
| Email sender | 90 days | 90 days |
