# Free OSINT intel query pack (urlscan.io, AbuseIPDB, abuse.ch)

urlscan.io search uses Elasticsearch query-string syntax over its scan index
(reference: https://docs.urlscan.io/pages/search-api-reference). Field availability differs between free and Pro;
test each query in the UI first. Script: `S=skills/vendors/urlscan-abuseipdb/scripts/urlscan_abuseipdb_api.py`.

## urlscan.io
1. **Was this exact URL already scanned?**
   `python3 $S urlscan-search 'task.url:"https://bad.example/login.php"'`
2. **All scans of a domain in the last 30 days** (page domain = the page that rendered):
   `page.domain:bad.example AND date:>now-30d`
3. **Any scan where the domain was contacted** (scripts, iframes, exfil endpoints), not only the landing page:
   `domain:bad.example AND date:>now-30d`
4. **Phishing pages imitating our brand** (titles/wordings; replace Contoso):
   `page.title:"Contoso" AND NOT page.domain:contoso.com AND date:>now-14d`
5. **Lookalike domains of ours that got scanned:** `page.domain:*contoso* AND NOT page.domain:contoso.com`
6. **Everything hosted on an attacker IP / ASN:** `page.ip:"203.0.113.10"` · `page.asn:AS64500 AND date:>now-7d`
7. **Same phishing kit elsewhere** (resource hash of a kit JS/CSS file from a result's `data.requests[].response.hash`):
   `hash:<sha256>`
8. **Scans flagged malicious recently for a TLD of interest:** `verdicts.malicious:true AND page.domain:*.zip AND date:>now-7d`
   (`verdicts.*` searchability on free accounts: TODO-verify)
9. **Fresh certificates on suspicious pages:** `page.tlsAgeDays:<7 AND page.domain:*contoso*` (field TODO-verify)

## AbuseIPDB
10. **Reputation of an IP (90 days, with reports):** `python3 $S abuseipdb-check 203.0.113.10 --days 90`
11. **Raw reports (comments, categories) for evidence:** `python3 $S abuseipdb-reports 203.0.113.10 --limit 100`
12. **Is any of our /24 reported?** `python3 $S abuseipdb-check-block 198.51.100.0/24 --days 30`
    (finds compromised hosts of ours that attack others; check-block is limited to /24 on the free tier: TODO-verify)

## abuse.ch
13. **URLhaus on a host/domain (all known malware URLs):** `python3 $S urlhaus-host bad.example`
14. **URLhaus payload by hash (which URLs delivered it):** `python3 $S urlhaus-payload <sha256>`
15. **MalwareBazaar sample metadata:** `python3 $S mb-hash <sha256|sha1|md5>`
16. **Recent samples of a family:** `python3 $S mb-signature AgentTesla --limit 50` · by tag: `python3 $S mb-tag Qakbot --limit 50`
17. **ThreatFox: is this IP:port / domain / URL a known C2?** `python3 $S threatfox-search '203.0.113.10:443'`
    (exact vs wildcard: add `--exact`)
18. **ThreatFox: current C2 IOCs of a family to seed a hunt:** `python3 $S threatfox-malware win.cobalt_strike --limit 500`
    then feed the IPs/domains to `c2-beacon-hunt` / your SIEM pack.
19. **ThreatFox: last N days of IOCs (max 7):** `python3 $S threatfox-recent --days 3`
