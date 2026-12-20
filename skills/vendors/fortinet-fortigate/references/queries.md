# FortiAnalyzer / FortiOS log queries

## Syntax essentials
- **FortiAnalyzer Log View / JSON API filter** (`filter` in `/logview/.../logsearch`, the `query_logs` tool):
  `field==value`, `!=`, `<`, `>`, `<=`, `>=`, `like` with `%` wildcards (`hostname like "%evil%"`), combined with
  `and` / `or`, negation by wrapping: `!(service like "%DNS%")`. Do not use `contain`: it silently matches nothing
  (per the fortianalyzer-mcp source notes). Strings with spaces in double quotes.
- **Log types** (`logtype`): `traffic`, `event`, `attack` (IPS), `virus`, `webfilter`, `app-ctrl`, `dlp`,
  `emailfilter`, `dns`, `ssl`, `ssh`, `file-filter`, `waf`, `ztna`, ... (there is no `utm` logtype).
- **Device**: serial (`FG100F...`), name (`fw01[root]` with VDOM), or `All_FortiGate`.
- **FortiOS REST log API** (`/api/v2/log/<device>/<category>/<subtype>`): `filter=field==value`, several `filter=`
  parameters are ANDed, comma inside one filter is OR. Time filter: `filter=_metadata.timestamp>=<epoch ms>`.
- **FortiGate CLI**: `execute log filter category <n>`, `execute log filter field srcip 10.1.2.3`, `execute log display`;
  live sessions `diagnose sys session filter src 10.1.2.3` then `diagnose sys session list`.

## Ready queries (FAZ filter; logtype in brackets)
1. **Everything about an IP** [traffic, attack, webfilter, dns]
   `srcip==203.0.113.7 or dstip==203.0.113.7`
2. **IPS events not blocked** [attack]
   `action==detected or action==pass`  (combine with `severity==critical or severity==high`)
3. **IPS hits on a CVE against public services** [attack]
   `cve=="CVE-2024-21762"`  (field `cve`; TODO-verify spelling on your FAZ version)
4. **Botnet C&C matches** [dns, traffic]
   `botnetdomain!="" or botnetip!=""`  (TODO-verify empty-string comparison on your version)
5. **Malicious web categories** [webfilter]
   `catdesc=="Malicious Websites" or catdesc=="Phishing" or catdesc=="Newly Observed Domain"`
6. **Large outbound transfers** [traffic]
   `sentbyte>=100000000 and dstintfrole=="wan"`
7. **Lateral movement ports between internal segments** [traffic]
   `(dstport==445 or dstport==3389 or dstport==5985 or dstport==5986) and srcintfrole=="lan" and dstintfrole=="lan"`
8. **Denied traffic from one host (retrying malware)** [traffic]
   `srcip==10.1.2.3 and action==deny`
9. **SSL-VPN login failures** [event, subtype vpn]
   `subtype==vpn and action=="ssl-login-fail"`
10. **SSL-VPN successful logins of a user** [event]
    `subtype==vpn and user=="jdoe" and (action=="tunnel-up" or action=="ssl-login-success")`  (TODO-verify action values per version)
11. **Admin logins and failures on the FortiGate** [event, subtype system]
    `subtype==system and logdesc like "%Admin login%"`
12. **Configuration changes** [event]
    `subtype==system and logdesc like "%configured%"`  then read `user`, `cfgpath`, `cfgobj`, `cfgattr`
13. **Proxy / tunneling apps allowed** [app-ctrl, traffic]
    `appcat=="Proxy" and action!="block"`
14. **Traffic hitting a specific policy (rule audit)** [traffic]
    `policyid==12`

## FortiView (aggregations)
Use `get_fortiview_data` (MCP) for top sources, top destinations, top threats, top applications over a window;
good for dashboards and for "what changed today" baselines.

## SIEM copies
FortiGate syslog/CEF in SIEMs: Microsoft Sentinel `CommonSecurityLog | where DeviceVendor == "Fortinet"`;
Splunk `sourcetype=fortigate_traffic|fortigate_utm|fortigate_event`; Elastic `fortinet.firewall.*`.
Translate with `query-translator` and check the local schema.
