# IOC lifecycle policy (defaults)

Override any value with your org's TI policy. Record overrides in the report.

## 1. Never-block list (block → detect-only or reject)

| Category | Examples / rule |
|---|---|
| Non-routable / special ranges | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 0.0.0.0/8, 224.0.0.0/4, ::1, fe80::/10, fc00::/7, documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) |
| Own infrastructure | Corporate egress IPs, VPN concentrators, own domains and subdomains, mail relays |
| Public resolvers | 8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9, 208.67.222.222 |
| Shared hosting / CDN / cloud | Any IP inside published CDN/cloud ranges (fetch the provider's published range files); block URL/host instead |
| High-popularity domains | Top-N popularity list (e.g. Tranco top 10k); root domains of SaaS/file-sharing (google.com, microsoft.com, dropbox.com, github.com, drive.google.com) |
| URL shorteners | bit.ly, t.co, tinyurl.com — block the full short URL only |
| Known-good hashes | Empty file sha256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, md5 `d41d8cd98f00b204e9800998ecf8427e`; OS/vendor-signed binaries in NSRL or your golden-image hash set |
| Sinkholes | Known sinkhole IPs/NS from security vendors and registries (hits are still worth investigating as infected-host signals) |

## 2. Merge rules

- Key = `type + normalized value`.
- `first_seen = min`, `last_seen = max`, `sources = union`, `tags = union`.
- Confidence: if ≥ 2 **independent** sources (different originating organization, not resellers of one
  upstream), `confidence = min(100, max(conf) + 10)`; otherwise keep the single highest value.
- Conflicting classifications (one source malicious, another benign): keep detect-only, flag `conflict`.
- Source independence: feeds that re-publish the same upstream (aggregators) count as one source.

## 3. Decay model

Simple linear decay (compatible with MISP decaying models in spirit):

```
age_ratio = (now - max(last_seen, last_hit_at, last_source_refresh)) / TTL
confidence_now = base_confidence * max(0, 1 - age_ratio ** delta)
delta = 0.5 for IP/URL (fast early decay), 1.0 for domains, 3.0 for hashes (slow)
```
Thresholds: block ≥ 60 (default), detect 20–59, retire < 20. Configure per org.

## 4. Feed scoring formula (0–100, 90-day window)

| Metric | Weight | Computation |
|---|---|---|
| Unique contribution | 20 | % of feed indicators not present in any other feed |
| Hit rate | 20 | % of feed indicators with ≥ 1 sighting in environment |
| TP contribution | 25 | min(1, TP-linked indicators / 10) |
| FP rate (inverse) | 15 | 1 − (FP-linked indicators / indicators with hits) |
| Timeliness | 10 | 1 if median ingest-to-first-public-report ≤ 24 h; 0.5 if ≤ 72 h; 0 otherwise |
| Context richness | 10 | % with actor/campaign/kill-chain/malware family tags |

Score = Σ(weight × metric). Report every metric; mark `unknown` (and drop its weight, rescaling the rest)
when the data is missing — say so explicitly.

## 5. Approval request template (tier C)

```
[APPROVAL REQUEST] IOC block change — <batch id>
Platform: <firewall EDL / EDR custom IOC / proxy / DNS RPZ / WAF>
Change: <expire n | renew n | downgrade n | promote n>
Values: <attached list, defanged in body, refanged in attachment>
Rationale: <TTL expiry with 0 hits in 30 d | FP cases CASE-… | new TP linkage …>
Impact: <expected: none / reduced coverage for low-confidence indicators>
Rollback: <re-add list; kept in TIP history>
Requested by: <agent/analyst> at <UTC>
Approver: ______  Decision: approve / reject / partial  Time: ______
```

## 6. Execution log entry

`<UTC> | <platform> | <change> | <n values> | approver=<name> | ref=<case#comment> | result=<success|failed|manual_pending> | verification=<object count before→after>`
