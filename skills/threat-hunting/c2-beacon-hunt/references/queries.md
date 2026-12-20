# C2 beacon hunt query pack

Same logic in several dialects. Table and field names are **examples** from common default schemas
(Microsoft Defender XDR / Sentinel, Splunk CIM, Elastic ECS, Zeek). **Validate every field, index and
table name against your local schema before running.** Replace `<…>` placeholders. Large windows over raw
proxy data are expensive: start with 24 h and one subnet, then widen. Use `query-translator` for other dialects.

Neutral fields used: `src_endpoint.hostname/ip` (ECS `source.ip`, `host.name`), `dst_endpoint.hostname`
(ECS `destination.domain`, `url.domain`), `traffic.bytes_out` (ECS `source.bytes`/`http.request.bytes`),
`http_request.user_agent` (ECS `user_agent.original`), `tls.ja3/ja4` (ECS `tls.client.ja3`, Zeek `ja3`).

## 1. Inter-arrival statistics per src→dst pair (core beacon detector)

**KQL (Defender XDR `DeviceNetworkEvents`; adds process attribution for free)**
```kql
let window = 1d;
let min_conn = 20;
DeviceNetworkEvents
| where Timestamp > ago(window)
| where ActionType in ("ConnectionSuccess", "ConnectionAttempt") and RemoteIPType == "Public"
| extend dst = iff(isnotempty(RemoteUrl), tolower(RemoteUrl), RemoteIP)
| summarize conn = count(), ts = make_list(Timestamp, 20000),
            procs = make_set(InitiatingProcessFileName, 10), ports = make_set(RemotePort, 10),
            hours = dcount(bin(Timestamp, 1h))
            by DeviceName, dst
| where conn >= min_conn
| mv-apply t = ts to typeof(datetime) on (
    order by t asc
    | extend delta = datetime_diff('second', t, prev(t))
    | where isnotnull(delta) and delta >= 1
    | summarize mean_d = avg(delta), sd_d = stdev(delta),
                p = percentiles_array(delta, 25, 50, 75))
| extend med = todouble(p[1]), iqr_ratio = (todouble(p[2]) - todouble(p[0])) / todouble(p[1]),
         cv = sd_d / mean_d, hours_active_ratio = todouble(hours) / (window / 1h)
| where cv < 0.3 or iqr_ratio < 0.4
| join kind=leftouter (DeviceNetworkEvents | where Timestamp > ago(7d) | extend dst = iff(isnotempty(RemoteUrl), tolower(RemoteUrl), RemoteIP)
    | summarize hosts_contacting_dst = dcount(DeviceName) by dst) on dst
| where hosts_contacting_dst <= 3
| project DeviceName, dst, conn, med, cv, iqr_ratio, hours_active_ratio, hosts_contacting_dst, procs, ports
| order by cv asc
```
For Sentinel proxy/firewall data use `CommonSecurityLog` (`SourceIP`, `DestinationHostName`, `SentBytes`,
`RequestClientApplication`) with the same structure. Byte-size consistency: add
`bo = make_list(SentBytes)` and compute `stdev/avg` in a second `mv-apply`.

**SPL (Splunk CIM `Web` data model or raw proxy)**
```spl
index=<proxy_index> earliest=-24h
| eval dst=lower(coalesce(url_domain, dest_host, dest)), hr=strftime(_time, "%Y-%m-%d %H")
| sort 0 src dst _time
| streamstats current=f last(_time) AS prev_t BY src dst
| eval delta=_time-prev_t
| stats count AS conn dc(hr) AS hours avg(delta) AS mean_d stdev(delta) AS sd_d
        perc25(delta) AS p25 median(delta) AS med perc75(delta) AS p75
        avg(bytes_out) AS mean_out stdev(bytes_out) AS sd_out
        values(http_user_agent) AS ua values(app) AS app BY src dst
| where conn>=20
| eval cv=round(sd_d/mean_d,3), iqr_ratio=round((p75-p25)/med,3), size_cv=round(sd_out/mean_out,3),
       hours_active_ratio=round(hours/24,2)
| where cv<0.3 OR iqr_ratio<0.4
| join type=left dst [ search index=<proxy_index> earliest=-7d
    | eval dst=lower(coalesce(url_domain, dest_host, dest)) | stats dc(src) AS hosts_contacting_dst BY dst ]
| where hosts_contacting_dst<=3
| sort cv
```
`streamstats` on raw proxy data is heavy; for > 50 M events/day, pre-aggregate with `tstats` on the
`Web` data model into 1 s buckets per pair, or run the RITA-style analysis offline (section 8).

**ES|QL (Elastic; no window/lag functions, so measure regularity by hourly-count stability)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours AND destination.domain IS NOT NULL
| EVAL hr = DATE_TRUNC(1 hour, @timestamp)
| STATS per_hour = COUNT(*), out_avg = AVG(source.bytes) BY host.name, destination.domain, hr
| STATS hours = COUNT(*), conn = SUM(per_hour), med_per_hour = MEDIAN(per_hour),
        mad_per_hour = MEDIAN_ABSOLUTE_DEVIATION(per_hour), size_mad = MEDIAN_ABSOLUTE_DEVIATION(out_avg)
        BY host.name, destination.domain
| WHERE conn >= 20 AND hours >= 18
| EVAL count_stability = TO_DOUBLE(mad_per_hour) / med_per_hour
| WHERE count_stability < 0.15
| SORT count_stability ASC
| LIMIT 500
```
A real beacon at sleep S produces ≈ 3600/S connections every hour: a low MAD/median of hourly counts over
≥ 18 active hours is a good proxy. For exact inter-arrival statistics in Elastic, use the ML job
"suspicious beaconing" style detection if licensed, or export and run section 8.

## 2. Rarity: destinations contacted by few internal hosts (7 d)

**KQL**
```kql
DeviceNetworkEvents
| where Timestamp > ago(7d) and RemoteIPType == "Public" and isnotempty(RemoteUrl)
| summarize hosts = dcount(DeviceName), first_seen = min(Timestamp), conn = count(),
            procs = make_set(InitiatingProcessFileName, 10) by RemoteUrl
| where hosts <= 3 and conn >= 50
| order by conn desc
```
**SPL**
```spl
| tstats count dc(Web.src) AS hosts min(_time) AS first_seen FROM datamodel=Web WHERE earliest=-7d BY Web.url_domain
| where hosts<=3 AND count>=50 | convert ctime(first_seen) | sort - count
```
**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND destination.domain IS NOT NULL
| STATS hosts = COUNT_DISTINCT(host.name), conn = COUNT(*), first_seen = MIN(@timestamp) BY destination.domain
| WHERE hosts <= 3 AND conn >= 50
| SORT conn DESC
```

## 3. Long connections (tunnels, reverse shells, WebSocket C2)

**SPL (firewall / Zeek conn)**
```spl
index=<fw_or_zeek> earliest=-24h
| stats sum(duration) AS total_dur max(duration) AS max_dur sum(bytes_out) AS out sum(bytes_in) AS in count BY src dest dest_port
| where max_dur>3600 OR total_dur>28800
| eval hours=round(total_dur/3600,1) | sort - total_dur
```
**KQL (Sentinel `CommonSecurityLog`, if session end logs include duration; field name varies by vendor)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(1d) and DeviceAction !in ("deny", "drop")
| extend dur = toint(extract(@"duration=(\d+)", 1, AdditionalExtensions))
| summarize total_dur = sum(dur), max_dur = max(dur), out = sum(SentBytes) by SourceIP, DestinationIP, DestinationPort
| where max_dur > 3600 or total_dur > 28800
```
**ES|QL (Zeek via Elastic integration)**
```esql
FROM logs-zeek.connection-*
| WHERE @timestamp > NOW() - 24 hours
| STATS total_dur = SUM(event.duration) / 1000000000, max_dur = MAX(event.duration) / 1000000000
        BY source.ip, destination.ip, destination.port
| WHERE max_dur > 3600 OR total_dur > 28800
| SORT total_dur DESC
```

## 4. DNS tunneling and DGA

**KQL (Sentinel `DnsEvents` / Windows DNS analytic; or `ASimDnsActivityLogs` if ASIM is deployed)**
```kql
DnsEvents
| where TimeGenerated > ago(1d) and SubType == "LookupQuery"
| extend reg = extract(@"([^.]+\.[^.]+)$", 1, Name), left_label = tostring(split(Name, ".")[0])
| summarize uniq_sub = dcount(Name), avg_label_len = avg(strlen(left_label)), q = count(),
            types = make_set(QueryType, 10) by ClientIP, reg
| where uniq_sub > 200 or avg_label_len > 30
| order by uniq_sub desc
```
`extract` above takes the last two labels; it is wrong for multi-part suffixes (`co.uk`, `com.br`):
use a public-suffix lookup table where available.

**SPL (Zeek `dns.log` or Splunk Stream; entropy via URL Toolbox app `ut_shannon`, optional)**
```spl
index=<dns_index> earliest=-24h
| eval left_label=mvindex(split(query,"."),0), reg=replace(query,"^.*?([^.]+\.[^.]+)$","\1"), len=len(left_label)
| `ut_shannon(left_label)`
| stats dc(query) AS uniq_sub avg(len) AS avg_len avg(ut_shannon) AS avg_entropy
        count(eval(qtype_name="TXT" OR qtype_name="NULL")) AS txt_null count BY src reg
| where uniq_sub>200 OR (avg_len>30 AND avg_entropy>3.5)
| sort - uniq_sub
```
**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 24 hours AND dns.question.name IS NOT NULL
| EVAL sub_len = LENGTH(dns.question.subdomain)
| STATS uniq_sub = COUNT_DISTINCT(dns.question.name), avg_len = AVG(sub_len), q = COUNT(*)
        BY source.ip, dns.question.registered_domain
| WHERE uniq_sub > 200 OR avg_len > 30
| SORT uniq_sub DESC
```
**DGA / NXDOMAIN burst (SPL)**
```spl
index=<dns_index> earliest=-24h rcode_name=NXDOMAIN
| bin _time span=1h
| stats count dc(query) AS distinct_names BY _time src
| where count>50 AND distinct_names>40
```

## 5. DoH / DoT bypass

**KQL**
```kql
let doh = dynamic(["dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net",
                   "doh.opendns.com", "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard.com"]);
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteUrl in~ (doh) or RemotePort == 853
| summarize conn = count(), procs = make_set(InitiatingProcessFileName, 10) by DeviceName, RemoteUrl, RemotePort
| where not(procs has_any ("chrome.exe", "msedge.exe", "firefox.exe")) or RemotePort == 853
```
**SPL**
```spl
index=<proxy_or_fw> earliest=-7d (dest_port=853 OR url_domain IN ("dns.google","cloudflare-dns.com","dns.quad9.net","doh.opendns.com","dns.nextdns.io"))
| stats count values(app) AS app values(process) AS process BY src url_domain dest_port
```
Keep the resolver list current (public DoH lists are maintained in open-source projects). Also look for
`/dns-query` URI paths to unknown hosts in proxy logs where TLS is inspected.

## 6. SaaS / legitimate service C2 by unexpected process

**KQL**
```kql
let saas = dynamic(["api.telegram.org", "discord.com", "discordapp.com", "hooks.slack.com", "api.dropboxapi.com",
                    "content.dropboxapi.com", "graph.microsoft.com", "sheets.googleapis.com", "www.googleapis.com",
                    "raw.githubusercontent.com", "gist.githubusercontent.com", "pastebin.com", "api.notion.com",
                    "ngrok.io", "ngrok-free.app", "trycloudflare.com"]);
let script_hosts = dynamic(["powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
                            "regsvr32.exe", "python.exe", "pythonw.exe", "node.exe", "cmd.exe", "msbuild.exe"]);
DeviceNetworkEvents
| where Timestamp > ago(7d) and isnotempty(RemoteUrl)
| where RemoteUrl has_any (saas)
| where InitiatingProcessFileName in~ (script_hosts) or InitiatingProcessFolderPath has_any (@"\AppData\", @"\Temp\", @"\ProgramData\", @"\Users\Public\")
| summarize conn = count(), first = min(Timestamp), last = max(Timestamp)
            by DeviceName, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256
```
**Sigma (network_connection)**
```yaml
title: Script Host or LOLBin Connecting to SaaS API Commonly Abused for C2
id: aba1db45-bab9-44cf-af8a-ed47a4ec30bd
status: experimental
description: Detects script interpreters or LOLBins connecting to chat/paste/tunnel APIs abused for C2 (T1102).
references:
  - https://attack.mitre.org/techniques/T1102/
author: BlueTeamSkills
date: 2026-12-20
tags:
  - attack.command-and-control
  - attack.t1102
logsource:
  category: network_connection
  product: windows
detection:
  selection_dst:
    DestinationHostname|endswith:
      - 'api.telegram.org'
      - 'discord.com'
      - 'hooks.slack.com'
      - 'pastebin.com'
      - 'raw.githubusercontent.com'
      - 'ngrok-free.app'
      - 'trycloudflare.com'
  selection_proc:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\msbuild.exe'
  condition: selection_dst and selection_proc
falsepositives:
  - Admin automation scripts posting to chat webhooks (allowlist by script path and host)
level: medium
```

## 7. Rare user-agents and TLS fingerprints

**SPL**
```spl
index=<proxy_index> earliest=-7d
| stats dc(src) AS hosts count values(url_domain) AS domains BY http_user_agent
| where hosts<=2 OR isnull(http_user_agent) OR match(http_user_agent,"(?i)^(curl|wget|python-requests|go-http-client|powershell)")
| sort hosts
```
**KQL (Sentinel Zeek/ASIM or any table with JA3/JA4; column names vary)**
```kql
<ssl_table>
| where TimeGenerated > ago(7d)
| summarize hosts = dcount(SrcIpAddr), dsts = make_set(DstHostname, 20), conn = count() by ja3 = TlsClientJa3
| where hosts <= 2
| order by conn desc
```
**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND tls.client.ja3 IS NOT NULL
| STATS hosts = COUNT_DISTINCT(host.name), conn = COUNT(*), dsts = VALUES(destination.domain) BY tls.client.ja3
| WHERE hosts <= 2
| SORT conn DESC
```
A JA3/JA4 seen on one host and only to one rare destination is a strong pivot. A UA claiming Chrome with a
JA3/JA4 that does not match any Chrome fingerprint in your fleet is a mismatch signal.

## 8. Offline exact scoring (degraded mode: analyst exports CSV)

Ask for a CSV with columns `ts,src,dst,bytes_out` (UTC epoch or ISO), then run locally on the export
(Python 3, pandas). This never contacts the destinations.
```python
import pandas as pd, numpy as np, sys
df = pd.read_csv(sys.argv[1]); df["ts"] = pd.to_datetime(df["ts"], utc=True)
rows = []
for (src, dst), g in df.sort_values("ts").groupby(["src", "dst"]):
    if len(g) < 20: continue
    d = g["ts"].diff().dt.total_seconds().dropna(); d = d[d >= 1]
    if d.empty: continue
    med = d.median(); cv = d.std() / d.mean()
    jitter_share = ((d - med).abs() <= 0.2 * med).mean()
    b = g["bytes_out"]; size_cv = b.std() / b.mean() if b.mean() else np.nan
    hours = g["ts"].dt.floor("h").nunique()
    span_h = max(1, (g["ts"].max() - g["ts"].min()).total_seconds() / 3600)
    rows.append(dict(src=src, dst=dst, conn=len(g), median_s=med, cv=round(cv, 3),
                     jitter_share=round(jitter_share, 2), size_cv=round(size_cv, 3),
                     hours_active_ratio=round(min(1, hours / span_h), 2)))
print(pd.DataFrame(rows).sort_values(["jitter_share", "cv"], ascending=[False, True]).head(50).to_string())
```
Zeek users: RITA (Active Countermeasures, open source) implements beacon scoring over `conn.log` and
`dns.log` and is a good cross-check for this skill's scores.

## 9. Pivot: which process made the connection?

**KQL**
```kql
DeviceNetworkEvents
| where Timestamp between (datetime(<start>) .. datetime(<end>))
| where DeviceName =~ "<host>" and (RemoteUrl has "<dst>" or RemoteIP == "<dst_ip>")
| summarize conn = count() by InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256,
            InitiatingProcessParentFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
```
**SPL (Sysmon EID 3)**
```spl
index=<sysmon_index> EventCode=3 host="<host>" (DestinationHostname="*<dst>*" OR DestinationIp="<dst_ip>")
| stats count BY Image ProcessGuid User DestinationPort
```
**ES|QL (Elastic Defend)**
```esql
FROM logs-endpoint.events.network-*
| WHERE host.name == "<host>" AND (destination.domain == "<dst>" OR destination.ip == "<dst_ip>")
| STATS conn = COUNT(*) BY process.name, process.executable, process.hash.sha256, process.parent.name, user.name
```
**osquery (live, current sockets only)**
```sql
SELECT p.pid, p.name, p.path, p.cmdline, s.remote_address, s.remote_port
FROM process_open_sockets s JOIN processes p USING (pid)
WHERE s.remote_address = '<dst_ip>';
```
