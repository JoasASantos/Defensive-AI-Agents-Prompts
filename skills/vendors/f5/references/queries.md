# F5 query cookbook (ASM / AWAF, AFM, Distributed Cloud)

Two places hold F5 security data:
- **On box**: the ASM request log (`/mgmt/tm/asm/events/requests`, OData) — recent, size-limited.
- **In the SIEM**: ASM/AFM remote logging (key="value" syslog, CEF or ArcSight formats, or Splunk format) and XC
  security events via the Global Log Receiver (JSON). Field names below follow the ASM key=value / Splunk format
  (`ip_client`, `support_id`, `violations`, `request_status`, `attack_type`, `sig_ids`, `policy_name`) and XC
  JSON (`src_ip`, `req_id`, `sec_event_type`, `action`, `vh_name`, `signatures`). **Check them against your
  parser** (Splunk add-on, Elastic integration `f5_bigip`, Sentinel connector) before use.
Set the time range in the tool, not in the query, where possible.

## iControl REST OData (f5_api.py / curl)

| # | Question | Request |
|---|---|---|
| O1 | Requests since a time | `/mgmt/tm/asm/events/requests?$filter=requestDatetime gt '2026-12-19T00:00:00Z'&$top=100` |
| O2 | Requests for one policy | `$filter=requestPolicy/name eq '/Common/app_waf'` |
| O3 | One support ID | `/mgmt/tm/asm/events/requests/<support_id>` |
| O4 | Slim projection | `$select=id,requestDatetime,clientIp,enforcementState,url,method,responseCode` |
| O5 | Policies not in blocking mode | `/mgmt/tm/asm/policies?$select=fullPath,enforcementMode,virtualServers` then filter `enforcementMode != blocking` |

## SIEM hunts

### F1. All WAF events for one client IP (SPL)
```
index=f5 sourcetype=f5:bigip:asm:syslog ip_client="203.0.113.7"
| table _time policy_name request_status violations attack_type sig_ids uri support_id
```

### F2. Same, KQL (Sentinel, CommonSecurityLog via CEF)
```
CommonSecurityLog
| where DeviceVendor == "F5" and DeviceProduct has "ASM"
| where SourceIP == "203.0.113.7"
| project TimeGenerated, DeviceAction, Activity, RequestURL, SourceIP, AdditionalExtensions
```

### F3. Top blocked attack types per virtual server, 24 h (SPL)
```
index=f5 sourcetype=f5:bigip:asm:syslog request_status=blocked
| stats count by vs_name attack_type | sort -count
```

### F4. Exploit attempts that were NOT blocked (transparent policy or alarm-only) (SPL)
```
index=f5 sourcetype=f5:bigip:asm:syslog request_status!=blocked severity IN ("Error","Critical")
| stats count values(attack_type) as attacks values(uri) as uris by ip_client policy_name
```

### F5. Scanner / brute-force pattern: many violations, many URLs from one IP (SPL, T1595/T1110)
```
index=f5 sourcetype=f5:bigip:asm:syslog
| bin _time span=5m
| stats dc(uri) as uris count as reqs by _time ip_client
| where uris > 50 OR reqs > 300
```

### F6. Specific signature or CVE-related signature ID fleet-wide (ES|QL, Elastic f5_bigip)
```
FROM logs-f5_bigip*
| WHERE f5_bigip.asm.sig_ids LIKE "*200004*"
| STATS hits = COUNT(*) BY source.ip, f5_bigip.asm.policy_name
| SORT hits DESC
```
(`TODO-verify` field names in your Elastic integration version.)

### F7. AFM drops for an address-list block (SPL, verifies a tier C block)
```
index=f5 sourcetype=f5:bigip:afm* ip_client="203.0.113.7" action IN ("Drop","Reject")
| stats count min(_time) as first max(_time) as last by dest_ip dest_port acl_rule_name
```

### F8. Back-end response codes after attacks (possible success) (SPL)
```
index=f5 sourcetype=f5:bigip:asm:syslog attack_type="*SQL*" response_code IN (200,500)
| table _time ip_client uri response_code request_status support_id
```

### F9. XC: WAF security events by source IP (SPL over Global Log Receiver JSON)
```
index=f5xc sec_event_type=waf_sec_event src_ip="203.0.113.7"
| table _time vh_name action req_id method req_path signatures{}.name violations{}.name
```

### F10. XC: top attacking sources across load balancers, 24 h (KQL, custom table)
```
F5XC_SecurityEvents_CL
| where sec_event_type_s == "waf_sec_event"
| summarize events=count(), lbs=make_set(vh_name_s) by src_ip_s, action_s
| top 25 by events
```
(Table and column names depend on your ingestion; `TODO-verify`.)

Never paste attacker-controlled strings into a regex or query unescaped.
