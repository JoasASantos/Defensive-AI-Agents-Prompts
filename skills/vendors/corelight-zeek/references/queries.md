# Corelight / Zeek / Suricata query cookbook

Zeek fields are stable across deployments, but each SIEM parses them differently:
- **Splunk** (Corelight App / TA): `sourcetype=corelight_conn`, `corelight_dns`, ... with Zeek field names
  (`id.orig_h`, `query`); older TA uses `bro_*` sourcetypes.
- **Elastic** (Zeek integration): ECS fields (`source.ip`, `dns.question.name`) plus `zeek.*` originals.
- **Sentinel**: depends on the connector or custom table (`Corelight_CL`, `Corelight_v2_conn_CL`, ...; `TODO-verify`).
- **Investigator / LogScale**: `#path=<log>` then Zeek field names.
**Check sourcetypes, indices and table names against your environment.** Set the time range in the tool.

## Z1. Everything one host talked to (SPL)
```
sourcetype=corelight_conn id.orig_h="10.1.2.3"
| stats count sum(orig_bytes) as out sum(resp_bytes) as in values(service) as svc by id.resp_h id.resp_p
| sort -out
```

## Z2. Large outbound transfers to external hosts (exfil, T1048) (ES|QL, Elastic Zeek)
```
FROM logs-zeek.connection*
| WHERE NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
| STATS out_bytes = SUM(source.bytes), conns = COUNT(*) BY source.ip, destination.ip
| WHERE out_bytes > 500000000
| SORT out_bytes DESC
```

## Z3. Beaconing candidates: regular connections to one destination (T1071) (SPL)
```
sourcetype=corelight_conn id.orig_h=10.* NOT id.resp_h IN (10.*, 172.16.*, 192.168.*)
| sort 0 _time | streamstats current=f last(_time) as prev by id.orig_h id.resp_h id.resp_p
| eval delta=_time-prev | where isnotnull(delta)
| stats count avg(delta) as mean stdev(delta) as sd by id.orig_h id.resp_h id.resp_p
| eval cv=sd/mean | where count>=20 AND cv<0.2 | sort cv
```

## Z4. Who resolved a suspicious domain (Investigator CQL)
```
#path=dns | query=*evil-example.com
| groupBy([id.orig_h, query], function=count(as=lookups))
```

## Z5. DNS tunneling indicators: long labels, many unique subdomains (T1071.004, T1572) (KQL, Sentinel custom table)
```
Corelight_v2_dns_CL
| extend parent = strcat(tostring(split(query_s, ".")[-2]), ".", tostring(split(query_s, ".")[-1]))
| summarize uniq = dcount(query_s), maxlen = max(strlen(query_s)) by id_orig_h_s, parent
| where uniq > 200 or maxlen > 60
| order by uniq desc
```
(Table and column names are `TODO-verify` for your connector.)

## Z6. TLS to rare SNI / self-signed or no SNI (SPL)
```
sourcetype=corelight_ssl (NOT server_name=* OR validation_status!="ok")
| stats count values(server_name) as sni values(ja3) as ja3 by id.orig_h id.resp_h id.resp_p
| sort -count
```

## Z7. Executable downloads over HTTP and their hashes (T1105) (SPL)
```
sourcetype=corelight_files mime_type IN ("application/x-dosexec","application/x-executable","application/x-msdownload")
| table _time tx_hosts{} rx_hosts{} filename mime_type sha256 md5 source
```

## Z8. Hash prevalence: which internal hosts received a file (Investigator CQL)
```
#path=files | sha256="<sha256>"
| groupBy([rx_hosts], function=[count(as=copies)])
```

## Z9. SMB admin-share and remote service creation (lateral movement, T1021.002, T1569.002) (SPL)
```
(sourcetype=corelight_smb_mapping path IN ("*\\ADMIN$","*\\C$","*\\IPC$"))
OR (sourcetype=corelight_dce_rpc endpoint=svcctl operation IN ("CreateServiceW","StartServiceW"))
| stats count values(path) as shares values(operation) as ops by id.orig_h id.resp_h
```

## Z10. DCSync from a non-DC (T1003.006) (ES|QL)
```
FROM logs-zeek.dce_rpc*
| WHERE zeek.dce_rpc.endpoint == "drsuapi" AND zeek.dce_rpc.operation == "DRSGetNCChanges"
| STATS calls = COUNT(*) BY source.ip, destination.ip
```
(Exclude known domain controller IPs from `source.ip`.)

## Z11. Internal RDP fan-out from one host (T1021.001) (Investigator CQL)
```
#path=rdp | id.orig_h=10.1.2.3
| groupBy([id.resp_h, cookie, result], function=count(as=sessions))
```

## Z12. Suricata alerts joined to Zeek by community_id (SPL)
```
sourcetype=suricata event_type=alert src_ip="10.1.2.3"
| join type=left community_id [ search sourcetype=corelight_conn | fields community_id uid service orig_bytes resp_bytes conn_state ]
| table _time alert.signature alert.signature_id alert.severity src_ip dest_ip dest_port uid service conn_state
```

## Local / CLI equivalents
```bash
zeek-cut -d ts uid id.orig_h id.resp_h id.resp_p service orig_bytes resp_bytes < conn.log
python3 corelight_zeek_api.py top dns.log --by query --limit 50
python3 corelight_zeek_api.py logs conn.log --where id.orig_h=10.1.2.3 --where conn_state=S0
```
Investigator API log jobs reject `sort`, `top`, `table`, `join`, `bucket` (see api.md); the UI accepts them.
Never paste attacker-controlled strings into a regex or query unescaped.
