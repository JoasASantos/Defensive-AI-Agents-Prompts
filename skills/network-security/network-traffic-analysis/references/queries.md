# Network traffic analysis query pack

Same logic in several dialects. Table, index and field names are **examples** from common default schemas:
- **KQL:** Microsoft Defender XDR `DeviceNetworkEvents`, Sentinel `CommonSecurityLog` (firewall CEF), and a
  Zeek custom table `Zeek_Conn_CL` (column names vary by connector: check yours).
- **SPL:** Zeek via Splunk TA / Corelight (`sourcetype=bro:conn:json` or `corelight_conn`), CIM `Network_Traffic` datamodel.
- **ES|QL:** Elastic Zeek and Suricata integrations (`logs-zeek.connection-*`, `logs-zeek.ssl-*`, `logs-suricata.eve-*`), ECS fields.

**Validate every field and table name against your local schema before running.** Replace `<…>` placeholders.
Internal ranges below assume RFC 1918; replace with your CIDR list. If flows are sampled, byte/count
thresholds must be scaled and beacon math is unreliable.

---

## 1. Top talkers (baseline)

**KQL (Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where RemoteIPType == "Public"
| summarize conns = count(), dsts = dcount(RemoteIP), ports = make_set(RemotePort, 20) by DeviceName, InitiatingProcessFileName
| top 50 by conns desc
```
(Defender does not record bytes per connection; use Zeek/firewall/flow data for volume.)

**KQL (Zeek in Sentinel)**
```kql
Zeek_Conn_CL
| where TimeGenerated > ago(1d)
| summarize bytes_out = sum(orig_bytes_d), bytes_in = sum(resp_bytes_d), conns = count() by id_orig_h_s, id_resp_h_s
| top 50 by bytes_out desc
```

**SPL**
```spl
index=zeek sourcetype IN (bro:conn:json, corelight_conn) earliest=-24h
| stats sum(orig_bytes) AS bytes_out sum(resp_bytes) AS bytes_in count AS conns BY id.orig_h, id.resp_h
| sort - bytes_out | head 50
```

**ES|QL**
```esql
FROM logs-zeek.connection-*
| WHERE @timestamp > NOW() - 24 hours
| STATS bytes_out = SUM(source.bytes), bytes_in = SUM(destination.bytes), conns = COUNT(*) BY source.ip, destination.ip
| SORT bytes_out DESC | LIMIT 50
```

## 2. Beaconing (regular intervals to a rare destination)

Criteria: ≥ 50 connections in the window, interval CV < 0.2 (look up to 0.35 for rare destinations),
destination contacted by ≤ 2 internal hosts.

**KQL (Zeek)**
```kql
let window = 1d;
let rare = Zeek_Conn_CL | where TimeGenerated > ago(window)
  | summarize srcs = dcount(id_orig_h_s) by id_resp_h_s | where srcs <= 2;
Zeek_Conn_CL
| where TimeGenerated > ago(window)
| where not(ipv4_is_private(id_resp_h_s))
| join kind=inner rare on id_resp_h_s
| project TimeGenerated, src = id_orig_h_s, dst = id_resp_h_s, dport = id_resp_p_d, bytes = orig_bytes_d
| sort by src, dst, dport, TimeGenerated asc
| extend delta = iff(src == prev(src) and dst == prev(dst) and dport == prev(dport),
                     datetime_diff('second', TimeGenerated, prev(TimeGenerated)), long(null))
| where isnotnull(delta)
| summarize n = count(), mean_s = avg(delta), sd_s = stdev(delta), bytes_avg = avg(bytes), bytes_sd = stdev(bytes) by src, dst, dport
| extend cv = sd_s / mean_s, size_cv = bytes_sd / bytes_avg
| where n >= 50 and cv < 0.35
| order by cv asc
```

**SPL**
```spl
index=zeek sourcetype IN (bro:conn:json, corelight_conn) earliest=-24h
| where NOT cidrmatch("10.0.0.0/8", 'id.resp_h') AND NOT cidrmatch("172.16.0.0/12", 'id.resp_h') AND NOT cidrmatch("192.168.0.0/16", 'id.resp_h')
| eventstats dc(id.orig_h) AS srcs BY id.resp_h | where srcs<=2
| sort 0 id.orig_h id.resp_h id.resp_p _time
| streamstats current=f last(_time) AS prev_time BY id.orig_h id.resp_h id.resp_p
| eval delta=_time-prev_time | where isnotnull(delta)
| stats count AS n avg(delta) AS mean_s stdev(delta) AS sd_s avg(orig_bytes) AS bytes_avg stdev(orig_bytes) AS bytes_sd BY id.orig_h id.resp_h id.resp_p
| eval cv=sd_s/mean_s, size_cv=bytes_sd/bytes_avg | where n>=50 AND cv<0.35 | sort cv
```

**ES|QL** (ES|QL has no window functions; use interval buckets as a proxy: a beacon fills most buckets
with a near-constant count)
```esql
FROM logs-zeek.connection-*
| WHERE @timestamp > NOW() - 24 hours AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| EVAL bucket = DATE_TRUNC(5 minutes, @timestamp)
| STATS per_bucket = COUNT(*) BY source.ip, destination.ip, destination.port, bucket
| STATS buckets_active = COUNT(*), avg_per_bucket = AVG(per_bucket), max_per_bucket = MAX(per_bucket)
    BY source.ip, destination.ip, destination.port
| WHERE buckets_active >= 200          // ≥ 200 of 288 five-minute buckets in 24 h
| SORT buckets_active DESC
```
For exact interval CV in Elastic, export the pair's timestamps or use a transform/ML job.

## 3. Exfiltration candidates (outbound-heavy, large, new destination)

**KQL (firewall CEF)**
```kql
CommonSecurityLog
| where TimeGenerated > ago(1d)
| where ipv4_is_private(SourceIP) and not(ipv4_is_private(DestinationIP))
| summarize sent = sum(SentBytes), recv = sum(ReceivedBytes), sessions = count() by SourceIP, DestinationIP, DestinationPort, ApplicationProtocol
| where sent > 100000000 and sent > 10 * recv
| order by sent desc
```

**SPL (CIM)**
```spl
| tstats sum(All_Traffic.bytes_out) AS sent sum(All_Traffic.bytes_in) AS recv count FROM datamodel=Network_Traffic
  WHERE earliest=-24h BY All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| rename All_Traffic.* AS *
| where sent>100000000 AND sent>10*recv | sort - sent
```

**ES|QL**
```esql
FROM logs-zeek.connection-*
| WHERE @timestamp > NOW() - 24 hours AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS sent = SUM(source.bytes), recv = SUM(destination.bytes) BY source.ip, destination.ip, destination.port
| WHERE sent > 100000000 AND sent > 10 * recv
| SORT sent DESC
```
Then check "new destination": the same destination absent in the previous 30 days (run the same query with
`NOW() - 30 days` to `NOW() - 24 hours` and anti-join).

## 4. Protocol on unexpected port / unidentified service

**KQL (Zeek)**
```kql
Zeek_Conn_CL
| where TimeGenerated > ago(1d) and not(ipv4_is_private(id_resp_h_s))
| extend svc = tostring(service_s), port = toint(id_resp_p_d)
| where (svc == "ssl" and port !in (443, 8443, 993, 995, 465, 636, 853))
     or (svc == "http" and port !in (80, 8080, 8000, 3128))
     or (svc == "ssh" and port != 22)
     or (svc == "dns" and port != 53)
     or (isempty(svc) and orig_bytes_d > 10000)
| summarize conns = count(), bytes = sum(orig_bytes_d) by id_orig_h_s, id_resp_h_s, port, svc
```

**SPL**
```spl
index=zeek sourcetype IN (bro:conn:json, corelight_conn) earliest=-24h
| eval port='id.resp_p'
| where (service="ssl" AND NOT port IN (443,8443,993,995,465,636,853)) OR (service="http" AND NOT port IN (80,8080,8000,3128))
     OR (service="ssh" AND port!=22) OR (service="dns" AND port!=53) OR (isnull(service) AND orig_bytes>10000)
| stats count sum(orig_bytes) AS bytes BY id.orig_h id.resp_h port service
```

**ES|QL**
```esql
FROM logs-zeek.connection-*
| WHERE @timestamp > NOW() - 24 hours
| WHERE (network.protocol == "ssl" AND destination.port NOT IN (443, 8443, 993, 995, 465, 636, 853))
     OR (network.protocol == "http" AND destination.port NOT IN (80, 8080, 8000, 3128))
     OR (network.protocol == "ssh" AND destination.port != 22)
| STATS conns = COUNT(*), bytes = SUM(source.bytes) BY source.ip, destination.ip, destination.port, network.protocol
```

## 5. TLS anomalies (Zeek ssl.log + x509.log)

**SPL**
```spl
index=zeek sourcetype IN (bro:ssl:json, corelight_ssl) earliest=-7d
| eval no_sni=if(isnull(server_name) OR server_name="-",1,0)
| where validation_status!="ok" OR no_sni=1
| stats count dc(id.orig_h) AS clients values(validation_status) AS validation values(subject) AS subject values(ja3) AS ja3
        BY id.resp_h server_name
| where clients<=3 | sort - count
```

**KQL (Zeek)**
```kql
Zeek_SSL_CL
| where TimeGenerated > ago(7d) and not(ipv4_is_private(id_resp_h_s))
| where validation_status_s != "ok" or isempty(server_name_s)
| summarize n = count(), clients = dcount(id_orig_h_s), ja3 = make_set(ja3_s, 10), subj = make_set(subject_s, 5)
  by id_resp_h_s, server_name_s, validation_status_s
| where clients <= 3
```

**ES|QL**
```esql
FROM logs-zeek.ssl-*
| WHERE @timestamp > NOW() - 7 days
| WHERE zeek.ssl.validation.status != "ok" OR tls.client.server_name IS NULL
| STATS n = COUNT(*), clients = COUNT_DISTINCT(source.ip), ja3 = VALUES(tls.client.ja3)
  BY destination.ip, tls.client.server_name, tls.server.x509.subject.common_name
| WHERE clients <= 3
```

**Rare JA3/JA4 (fleet prevalence):** group by `ja3`/`ja4` and count distinct internal clients over 30 days;
review fingerprints seen on ≤ 2 hosts that also reach external destinations.
```spl
index=zeek sourcetype IN (bro:ssl:json, corelight_ssl) earliest=-30d
| stats dc(id.orig_h) AS hosts values(server_name) AS sni BY ja3 | where hosts<=2
```
Zeek does not compute JA3/JA4 by default: requires the `ja3` package or FoxIO `ja4` package (or Suricata
`ja3.hash` / `ja4.hash` in EVE when enabled).

## 6. Cleartext credentials exposure

**SPL**
```spl
(index=zeek sourcetype IN (bro:http:json, corelight_http) username=* NOT username="-")
OR (index=zeek sourcetype IN (bro:ftp:json, corelight_ftp) command="PASS")
OR (index=zeek sourcetype IN (bro:conn:json, corelight_conn) id.resp_p IN (21,23,110,143,389,161) conn_state="SF")
| stats count BY sourcetype id.orig_h id.resp_h id.resp_p username
```
Zeek's `http.log` records Basic-auth `username` (and `password` only if `HTTP::default_capture_password`
is enabled; leave it off). Report the exposure; never copy passwords into tickets.

**KQL / ES|QL:** filter the equivalent Zeek tables on `username` present, or on connections that completed
(`SF`) to ports 21, 23, 110, 143, 389, 161 (UDP), 1433 without TLS.

## 7. Lateral movement (internal → internal admin protocols)

**KQL (Defender XDR)**
```kql
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where RemoteIPType == "Private" and RemotePort in (445, 3389, 5985, 5986, 135, 22)
| where ActionType in ("ConnectionSuccess", "ConnectionAttempt")
| summarize targets = dcount(RemoteIP), ports = make_set(RemotePort) by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, bin(Timestamp, 1h)
| where targets >= 10
```

**SPL (Zeek DCE-RPC remote service/task creation)**
```spl
index=zeek sourcetype IN (bro:dce_rpc:json, corelight_dce_rpc) earliest=-24h
  endpoint IN ("svcctl","atsvc","ITaskSchedulerService","winreg")
  operation IN ("CreateServiceW","CreateServiceA","StartServiceW","SchRpcRegisterTask","NetrJobAdd","BaseRegSetValue","RegSetValue")
| stats count values(operation) AS ops BY id.orig_h id.resp_h endpoint
```

**ES|QL**
```esql
FROM logs-zeek.connection-*
| WHERE @timestamp > NOW() - 24 hours
  AND CIDR_MATCH(source.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
  AND CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
  AND destination.port IN (445, 3389, 5985, 5986, 135, 22)
| STATS targets = COUNT_DISTINCT(destination.ip) BY source.ip, destination.port
| WHERE targets >= 10
```
Exclude known admin jump hosts, SCCM/Intune distribution points, vulnerability scanners and backup servers
by asset role, not by blanket IP ranges.

## 8. Horizontal / vertical scanning

**SPL**
```spl
index=zeek sourcetype IN (bro:conn:json, corelight_conn) earliest=-1h conn_state IN (S0, REJ, RSTOS0, OTH)
| stats dc(id.resp_h) AS hosts dc(id.resp_p) AS ports count BY id.orig_h
| where hosts>=50 OR ports>=100
```
**KQL:** same on `Zeek_Conn_CL` with `conn_state_s in ("S0","REJ","RSTOS0")`. **ES|QL:** `zeek.connection.state`.

## 9. Suricata alert pivot (validate a SID)

**ES|QL**
```esql
FROM logs-suricata.eve-*
| WHERE @timestamp > NOW() - 7 days AND rule.id == "<sid>"
| STATS hits = COUNT(*), srcs = COUNT_DISTINCT(source.ip), dsts = COUNT_DISTINCT(destination.ip),
        statuses = VALUES(http.response.status_code) BY rule.name, network.direction
```

**SPL**
```spl
index=suricata event_type=alert alert.signature_id=<sid> earliest=-7d
| stats count dc(src_ip) AS srcs dc(dest_ip) AS dsts values(http.status) AS status values(app_proto) AS app BY alert.signature
```
Then pull all `event_type IN (flow, http, tls, fileinfo)` with the same `flow_id` to see bytes, status and
files for the alerted session.

## 10. Sigma (network connection, workstation-to-workstation RDP/WinRM)

```yaml
title: Workstation Initiating RDP or WinRM to Another Internal Host
id: 959d21a1-dd63-4fa6-a624-9b8902db3179
status: experimental
description: Detects non-admin endpoints opening RDP/WinRM to internal hosts. Tune with jump-host allowlist.
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Initiated: 'true'
    DestinationPort:
      - 3389
      - 5985
      - 5986
    DestinationIp|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
  filter_admin:
    Image|endswith:
      - '\mstsc.exe'
    User|contains: 'adm-'     # replace with your admin naming/jump-host filter
  condition: selection and not filter_admin
falsepositives:
  - IT helpdesk, jump hosts, remote management tools
level: medium
tags:
  - attack.lateral_movement
  - attack.t1021.001
  - attack.t1021.006
```

## 11. Suricata (local rule examples for hunting, alert-only)

```
# Expired certificate presented by an external TLS server (visibility, tune heavily).
# Self-signed detection is easier in Zeek (validation_status "self signed certificate").
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"LOCAL TLS expired server certificate"; flow:established,to_client; tls_cert_expired; classtype:policy-violation; sid:9000101; rev:1;)

# Cleartext HTTP Basic auth leaving the network
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LOCAL HTTP Basic auth to external"; flow:established,to_server; http.header; content:"Authorization|3a 20|Basic "; nocase; classtype:policy-violation; sid:9000102; rev:1;)

# SSH banner on non-22 port outbound
alert tcp $HOME_NET any -> $EXTERNAL_NET !22 (msg:"LOCAL SSH protocol on non-standard port"; flow:established,to_server; content:"SSH-2.0-"; depth:8; classtype:policy-violation; sid:9000103; rev:1;)
```
Test with `suricata -T` and against a pcap offline before deploying. Deploying rules is `siem.deploy_rule`-class
change (tier C): needs approval and a change record.
