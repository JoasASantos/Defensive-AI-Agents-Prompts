# GNQL cookbook (GreyNoise Query Language)

GNQL is Lucene-like: `field:value`, quotes for phrases, `-field:value` to negate, implicit AND between terms,
wildcards on some fields. Time filter: `last_seen:1d|7d|30d|90d` (relative) or a date. Check field names against
https://docs.greynoise.io/docs/using-the-greynoise-query-language-gnql before production use; fields evolve with v3.

Run with MCP `gnql-query` / `gnql-stats`, or `scripts/greynoise_api.py gnql|stats '<query>'`.

| # | Question | GNQL |
|---|---|---|
| 1 | Who is exploiting a specific CVE this week? | `cve:CVE-2024-3400 last_seen:7d` |
| 2 | Malicious IPs seen today scanning a port we expose | `classification:malicious last_seen:1d raw_data.scan.port:3389` |
| 3 | IPs with a given exploit/scanner tag | `tags:"Citrix ADC Path Traversal Attempt" last_seen:7d` |
| 4 | Mass scanning from a country into our sector (sizing) | `metadata.source_country:"Russia" classification:malicious last_seen:7d` (use `gnql-stats`) |
| 5 | Activity from an ASN that appears in our alerts | `metadata.asn:AS14061 last_seen:7d` |
| 6 | Is this /24 noisy? | `ip:198.51.100.0/24` |
| 7 | Tor exit nodes scanning | `metadata.tor:true last_seen:7d` |
| 8 | VPN-attributed scanners (account-spraying context) | `vpn:true classification:malicious last_seen:7d` |
| 9 | Spoofable (no handshake) traffic only: ignore for blocking | `spoofable:true last_seen:1d` |
| 10 | Bots hitting a specific web path (WAF triage) | `raw_data.web.paths:"/remote/logincheck" last_seen:7d` |
| 11 | User agent seen in our WAF logs | `raw_data.web.useragents:"<UA string>" last_seen:30d` |
| 12 | Known actor (benign researcher) attribution | `actor:"Shodan.io"` |
| 13 | Exclude benign noise from a big query | `cve:CVE-2023-4966 -classification:benign last_seen:7d` |

Interpretation notes:
- Use `gnql-stats` (or `stats`) first for sizing; full `gnql` results are paged (`size` up to 10,000, `scroll`).
- `spoofable:true` means TCP handshakes were not completed: never block on that alone.
- Field names such as `metadata.source_country` vs `metadata.country` changed between API generations
  (TODO-verify against the current GNQL reference for your plan).

## Pairing with your SIEM
Export the GNQL IP list (`--quick`) and join it against perimeter logs in your SIEM dialect, for example KQL:
```kql
let gn = datatable(ip:string)[ /* paste IPs */ ];
CommonSecurityLog | where TimeGenerated > ago(7d) | where SourceIP in (gn)
| summarize hits=count(), allowed=countif(DeviceAction !in ("deny","drop","block")) by SourceIP, DestinationPort
```
