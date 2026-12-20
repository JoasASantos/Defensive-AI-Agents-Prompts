# DNS threat analysis query pack

Same logic in several dialects. Table and field names are **examples**:
- **KQL:** Microsoft Sentinel ASIM DNS parser `_Im_Dns` (fields `DnsQuery`, `SrcIpAddr`, `DnsQueryTypeName`,
  `DnsResponseCodeName`, `DnsResponseName`, `DstIpAddr`), Windows `DnsEvents`, Defender XDR `DeviceNetworkEvents`.
- **SPL:** CIM `Network_Resolution` datamodel (`DNS.query`, `DNS.src`, `DNS.record_type`, `DNS.reply_code`,
  `DNS.answer`), Zeek `bro:dns:json`, Sysmon `EventCode=22` (`QueryName`, `Image`). Entropy uses the free
  **URL Toolbox** app (`ut_shannon`, `ut_parse_extended`).
- **ES|QL:** ECS from Zeek/Elastic Defend/packetbeat (`dns.question.name`, `dns.question.registered_domain`,
  `dns.question.subdomain`, `dns.question.type`, `dns.response_code`, `dns.answers.data`, `dns.answers.ttl`).

**Validate every field and table name against your local schema before running.** Replace `<…>` placeholders.
Registered-domain extraction must use the Public Suffix List; the simple "last two labels" shortcut used in
some queries below breaks for `co.uk`, `com.br`, etc. Exclude internal zones (`<corp.example>`, `in-addr.arpa`,
`ip6.arpa`) and the false-positive list before ranking.

---

## 1. Tunneling: many long/unique subdomains under one registered domain

**KQL (ASIM)**
```kql
let lookback = 1h;
_Im_Dns(starttime = ago(lookback))
| where DnsQuery !endswith ".<corp.example>" and DnsQuery !endswith ".arpa"
| extend parts = split(DnsQuery, ".")
| extend reg = strcat(parts[-2], ".", parts[-1])          // replace with a PSL-aware function if available
| extend sub = trim_end(@"\.", substring(DnsQuery, 0, strlen(DnsQuery) - strlen(reg)))
| summarize uniq_sub = dcount(sub), avg_len = avg(strlen(sub)), max_len = max(strlen(sub)),
            txt_null = countif(DnsQueryTypeName in ("TXT", "NULL", "CNAME", "MX")), total = count()
            by SrcIpAddr, reg
| extend rr_share = round(todouble(txt_null) / total, 2)
| where uniq_sub >= 200 or (avg_len >= 40 and total >= 50) or (rr_share > 0.3 and total >= 50)
| order by uniq_sub desc
```

Optional entropy (KQL has no built-in; this computes Shannon entropy of the subdomain):
```kql
// place before the summarize above, once per row
| extend L = todouble(strlen(sub))
| where L > 0
| mv-apply c = extract_all(@"(.)", sub) to typeof(string) on (
    summarize n = count() by c, L
    | summarize entropy = -sum((n / L) * log2(n / L)))
```

**SPL (Zeek + URL Toolbox)**
```spl
index=zeek sourcetype IN (bro:dns:json, corelight_dns) earliest=-1h NOT query="*.arpa" NOT query="*.<corp.example>"
| eval list="mozilla" | `ut_parse_extended(query, list)`
| eval sub=ut_subdomain, reg=ut_domain
| `ut_shannon(sub)`
| stats dc(sub) AS uniq_sub avg(eval(len(sub))) AS avg_len avg(ut_shannon) AS avg_entropy
        count(eval(qtype_name IN ("TXT","NULL","CNAME","MX"))) AS odd_rr count AS total BY id.orig_h reg
| eval rr_share=round(odd_rr/total,2)
| where uniq_sub>=200 OR (avg_len>=40 AND avg_entropy>=3.5) OR (rr_share>0.3 AND total>=50)
| sort - uniq_sub
```

**ES|QL**
```esql
FROM logs-zeek.dns-*, logs-endpoint.events.network-*
| WHERE @timestamp > NOW() - 1 hour AND dns.question.registered_domain IS NOT NULL
| EVAL sub_len = LENGTH(dns.question.subdomain)
| STATS uniq_sub = COUNT_DISTINCT(dns.question.subdomain), avg_len = AVG(sub_len), max_len = MAX(sub_len),
        total = COUNT(*), types = VALUES(dns.question.type)
  BY source.ip, dns.question.registered_domain
| WHERE uniq_sub >= 200 OR (avg_len >= 40 AND total >= 50)
| SORT uniq_sub DESC
```
(ES|QL has no entropy function; compute entropy at ingest with a script processor, or use the Elastic DGA /
"DNS tunneling" ML integrations.)

## 2. DGA: NXDOMAIN bursts of distinct random-looking domains

**KQL (ASIM)**
```kql
_Im_Dns(starttime = ago(1h), responsecodename = "NXDOMAIN")
| extend parts = split(DnsQuery, "."), sld = tostring(split(DnsQuery, ".")[-2])
| extend sld_len = strlen(sld), vowels = countof(sld, "[aeiou]", "regex"), digits = countof(sld, "[0-9]", "regex")
| where sld_len between (12 .. 30)
| summarize nx = count(), distinct_sld = dcount(sld), avg_len = avg(sld_len),
            vowel_ratio = avg(todouble(vowels) / sld_len), samples = make_set(DnsQuery, 10) by SrcIpAddr
| where nx >= 50 and distinct_sld >= 30 and vowel_ratio < 0.3
| order by nx desc
```

**SPL**
```spl
| tstats count FROM datamodel=Network_Resolution WHERE DNS.reply_code IN ("NXDomain","NXDOMAIN") earliest=-1h BY DNS.src DNS.query
| rename DNS.* AS *
| eval list="mozilla" | `ut_parse_extended(query, list)` | `ut_shannon(ut_domain_without_tld)`
| where len(ut_domain_without_tld)>=12 AND ut_shannon>=3.8
| stats sum(count) AS nx dc(ut_domain) AS distinct_sld values(query) AS samples BY src
| where nx>=50 AND distinct_sld>=30 | sort - nx
```

**ES|QL**
```esql
FROM logs-zeek.dns-*
| WHERE @timestamp > NOW() - 1 hour AND dns.response_code == "NXDOMAIN"
| EVAL sld_len = LENGTH(dns.question.registered_domain)
| WHERE sld_len >= 14
| STATS nx = COUNT(*), distinct_reg = COUNT_DISTINCT(dns.question.registered_domain) BY source.ip
| WHERE nx >= 50 AND distinct_reg >= 30
| SORT nx DESC
```
Then find the **one that resolved**: same client, same SLD shape, `rcode = NOERROR`, within the burst window.

## 3. NXDOMAIN spike per client (vs 7-day baseline)

**KQL**
```kql
let baseline = _Im_Dns(starttime = ago(8d), endtime = ago(1d), responsecodename = "NXDOMAIN")
  | summarize hourly = count() by SrcIpAddr, bin(TimeGenerated, 1h)
  | summarize p95 = percentile(hourly, 95) by SrcIpAddr;
_Im_Dns(starttime = ago(1h), responsecodename = "NXDOMAIN")
| summarize nx = count() by SrcIpAddr
| join kind=leftouter baseline on SrcIpAddr
| where nx > 5 * coalesce(p95, 10.0)
```
**SPL:** `tstats` hourly counts for `-8d@h` to `-1d@h`, `eventstats perc95`, compare to last hour.
**ES|QL:** two `STATS` runs (baseline and current) joined in your notebook/workflow, or `LOOKUP JOIN` on a
precomputed baseline index.

## 4. Fast-flux: low TTL, many IPs, many ASNs

**SPL (Zeek)**
```spl
index=zeek sourcetype IN (bro:dns:json, corelight_dns) earliest=-24h qtype_name=A rcode_name=NOERROR
| mvexpand answers | where match(answers, "^\d+\.\d+\.\d+\.\d+$")
| mvexpand TTLs
| stats dc(answers) AS ips min(TTLs) AS min_ttl values(answers) AS ip_list BY query
| where ips>=10 AND min_ttl<300
```
Enrich `ip_list` with ASN (`| lookup asn_lookup ip AS answers` or `iplocation`) and keep ≥ 5 ASNs.

**KQL (ASIM)**
```kql
_Im_Dns(starttime = ago(24h))
| where DnsQueryTypeName == "A" and DnsResponseCodeName == "NOERROR"
| mv-expand ip = extract_all(@"(\d{1,3}(?:\.\d{1,3}){3})", DnsResponseName) to typeof(string)
| summarize ips = dcount(ip), ip_list = make_set(ip, 50) by DnsQuery
| where ips >= 10
```
(ASIM does not normalize TTL; add it from the source table if logged.)

**ES|QL**
```esql
FROM logs-zeek.dns-*
| WHERE @timestamp > NOW() - 24 hours AND dns.question.type == "A" AND dns.response_code == "NOERROR"
| MV_EXPAND dns.resolved_ip
| STATS ips = COUNT_DISTINCT(dns.resolved_ip), min_ttl = MIN(dns.answers.ttl) BY dns.question.name
| WHERE ips >= 10 AND min_ttl < 300
```

## 5. Newly observed domains (first seen in org in last 24 h)

**KQL**
```kql
let known = _Im_Dns(starttime = ago(30d), endtime = ago(1d)) | distinct DnsQuery;
_Im_Dns(starttime = ago(1d))
| where DnsResponseCodeName == "NOERROR"
| join kind=leftanti known on DnsQuery
| summarize clients = dcount(SrcIpAddr), first = min(TimeGenerated) by DnsQuery
| where clients <= 2
```
Work on the registered domain rather than the FQDN to keep cardinality manageable. Large orgs: maintain a
lookup/summary table of seen domains updated daily instead of scanning 30 d each run.

**SPL**
```spl
| tstats min(_time) AS first_seen dc(DNS.src) AS clients FROM datamodel=Network_Resolution WHERE earliest=-30d BY DNS.query
| where first_seen>=relative_time(now(),"-24h") AND clients<=2
```

**ES|QL**
```esql
FROM logs-zeek.dns-*
| WHERE @timestamp > NOW() - 30 days
| STATS first_seen = MIN(@timestamp), clients = COUNT_DISTINCT(source.ip) BY dns.question.registered_domain
| WHERE first_seen > NOW() - 24 hours AND clients <= 2
```
Registration age (NRD) comes from `ti.lookup` (RDAP) or an NRD feed, not from DNS logs.

## 6. Typosquats of org brands

Generate permutations offline (e.g. `dnstwist <brand-domain> --format csv`, or your TI provider's
lookalike monitoring) and load them as a lookup `brand_lookalikes` (column `domain`). Then:

**KQL**
```kql
let lookalikes = externaldata(domain:string)[@"<url-or-watchlist>"];   // or _GetWatchlist('BrandLookalikes')
_Im_Dns(starttime = ago(7d))
| extend reg = strcat(tostring(split(DnsQuery, ".")[-2]), ".", tostring(split(DnsQuery, ".")[-1]))
| where reg in (lookalikes) or DnsQuery matches regex @"(?i)(<brand>)[-.]?(login|sso|secure|verify|support|portal|mfa)"
     or DnsQuery startswith "xn--" or DnsQuery contains ".xn--"
| summarize clients = dcount(SrcIpAddr), first = min(TimeGenerated) by DnsQuery
```

**SPL**
```spl
| tstats count dc(DNS.src) AS clients FROM datamodel=Network_Resolution WHERE earliest=-7d BY DNS.query
| rename DNS.query AS query
| lookup brand_lookalikes domain AS query OUTPUT domain AS hit
| where isnotnull(hit) OR match(query, "(?i)<brand>[-.]?(login|sso|secure|verify|support|portal|mfa)") OR like(query, "%xn--%")
```

**ES|QL**
```esql
FROM logs-zeek.dns-*
| WHERE @timestamp > NOW() - 7 days
| WHERE dns.question.name RLIKE ".*<brand>[-.]?(login|sso|secure|verify|support|portal|mfa).*"
     OR dns.question.name LIKE "*xn--*"
| STATS clients = COUNT_DISTINCT(source.ip), first = MIN(@timestamp) BY dns.question.name
```
Exclude the org's own legitimate domains explicitly.

## 7. Resolver bypass (port 53/853 to non-approved resolvers) and DoH

**KQL (Defender XDR)**
```kql
let approved = dynamic(["<resolver-ip-1>", "<resolver-ip-2>"]);
let doh = dynamic(["dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net",
                   "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard-dns.com"]);
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where (RemotePort in (53, 853) and RemoteIP !in (approved) and RemoteIPType == "Public")
     or (RemoteUrl has_any (doh) and InitiatingProcessFileName !in~ ("chrome.exe", "msedge.exe", "firefox.exe"))
| summarize conns = count(), dsts = make_set(RemoteIP, 10) by DeviceName, InitiatingProcessFileName, RemotePort
```

**SPL (firewall CIM)**
```spl
| tstats count FROM datamodel=Network_Traffic WHERE All_Traffic.dest_port IN (53, 853) earliest=-24h
  NOT All_Traffic.dest IN ("<resolver-ip-1>","<resolver-ip-2>") BY All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.app
| rename All_Traffic.* AS *
| where NOT cidrmatch("10.0.0.0/8", dest) AND NOT cidrmatch("172.16.0.0/12", dest) AND NOT cidrmatch("192.168.0.0/16", dest)
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours AND destination.port IN (53, 853)
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
  AND destination.ip NOT IN ("<resolver-ip-1>", "<resolver-ip-2>")
| STATS conns = COUNT(*) BY source.ip, destination.ip, destination.port, process.name
```
Legitimate exceptions: the resolvers themselves (forwarding upstream), mail gateways doing their own
lookups, network appliances with hardcoded resolvers, and guest/BYOD segments.

## 8. Sinkhole hits

```spl
| tstats count FROM datamodel=Network_Resolution WHERE DNS.answer IN ("<sinkhole-ip-1>","<sinkhole-ip-2>") earliest=-24h BY DNS.src DNS.query
```
```kql
_Im_Dns(starttime = ago(1d)) | where DnsResponseName has_any ("<sinkhole-ip-1>", "<sinkhole-ip-2>")
| summarize hits = count(), domains = make_set(DnsQuery, 20) by SrcIpAddr
```
```esql
FROM logs-zeek.dns-* | WHERE @timestamp > NOW() - 24 hours AND dns.resolved_ip IN ("<sinkhole-ip-1>", "<sinkhole-ip-2>")
| STATS hits = COUNT(*), domains = VALUES(dns.question.name) BY source.ip
```
For RPZ/protective DNS, search for the block action field or block-page IP instead.

## 9. Process attribution (Sysmon EID 22 / EDR)

```spl
index=sysmon EventCode=22 QueryName="*<registered-domain>" | stats count values(Image) AS images BY host QueryName
```
```kql
DeviceEvents | where ActionType == "DnsQueryResponse"   // availability varies; alternatively DeviceNetworkEvents RemoteUrl
| where AdditionalFields has "<registered-domain>"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
```
```esql
FROM logs-endpoint.events.network-* | WHERE event.action == "lookup_requested" AND dns.question.name LIKE "*<registered-domain>"
| STATS n = COUNT(*) BY host.name, process.executable
```

## 10. Sigma

**Script host / LOLBin issuing DNS queries to tunneling-like names (Sysmon EID 22)**
```yaml
title: DNS Query With Very Long Subdomain From Script Host
id: 935a4921-85fb-4ba6-b325-d5790256d439
status: experimental
description: Long DNS query names from scripting engines or LOLBins, typical of DNS tunneling or data exfiltration via DNS.
logsource:
  category: dns_query
  product: windows
detection:
  selection_proc:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\cscript.exe'
      - '\wscript.exe'
      - '\rundll32.exe'
      - '\mshta.exe'
      - '\nslookup.exe'
  selection_len:
    QueryName|re: '^[A-Za-z0-9\-]{40,}\.'
  condition: selection_proc and selection_len
falsepositives:
  - Administrative scripts querying long internal names; AV/EDR cloud lookups invoked via scripts
level: medium
tags:
  - attack.command_and_control
  - attack.t1071.004
  - attack.exfiltration
  - attack.t1048
```

**DNS to public resolvers over DoT/53 from endpoints (firewall)**
```yaml
title: Endpoint DNS To Non-Approved Resolver
id: b6110f38-2ac6-4ad5-9893-172927e57041
status: experimental
logsource:
  category: firewall
detection:
  selection:
    dst_port:
      - 53
      - 853
  filter_approved:
    dst_ip:
      - '<resolver-ip-1>'
      - '<resolver-ip-2>'
  filter_private:
    dst_ip|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
  condition: selection and not 1 of filter_*
falsepositives:
  - DNS servers forwarding upstream, mail gateways, appliances with hardcoded resolvers
level: low
tags:
  - attack.command_and_control
  - attack.t1071.004
```
