# Akamai query pack

Akamai has no query language of its own for security events: you either pull the SIEM API (and filter the JSON)
or query the events after ingestion into a SIEM (Splunk add-on, Sentinel connector, Chronicle parser, Elastic
integration). Field names below follow the SIEM API JSON (`attackData.*`, `httpMessage.*`, `geo.*`); connectors
may rename them (`TODO-verify` against one sample event).

## Direct (SIEM API JSON + jq)

**1. Pull the last hour and decode rules**
```bash
python3 scripts/akamai_api.py siem-events "$CONFIG_ID" --since 1h --limit 50000 --decode > ev.json
```

**2. Top attacking client IPs and their actions**
```bash
jq -r '.events[] | [.attackData.clientIP, (.attackData.ruleActionsDecoded|join(","))] | @tsv' ev.json | sort | uniq -c | sort -rn | head -20
```

**3. Everything one IP did**
```bash
jq '.events[] | select(.attackData.clientIP=="203.0.113.7") | {t:.httpMessage.start, host:.httpMessage.host, path:.httpMessage.path, q:.httpMessage.query, msg:.attackData.ruleMessagesDecoded, act:.attackData.ruleActionsDecoded}' ev.json
```

**4. Which rules fire most (tuning view)**
```bash
jq -r '.events[].attackData.rulesDecoded[]' ev.json | sort | uniq -c | sort -rn | head -25
```

**5. Requests that matched rules but were only alerted (not denied)**
```bash
jq '.events[] | select((.attackData.ruleActionsDecoded|index("deny"))|not) | {ip:.attackData.clientIP, path:.httpMessage.path, rules:.attackData.rulesDecoded}' ev.json
```

## In the SIEM

**6. SPL: credential stuffing / account takeover on login paths**
```spl
index=akamai sourcetype=akamai:siem earliest=-1h httpMessage.path="*login*" httpMessage.method=POST
| stats count dc(attackData.clientIP) as ips by httpMessage.host, bin(_time, 5m) span=5m
| where count > 300
```

**7. SPL: exploitation attempts by rule tag (e.g. OWASP CRS tags)**
```spl
index=akamai sourcetype=akamai:siem earliest=-24h
| eval tags=mvappend('attackData.ruleTags') | search tags="*ATTACK/SQLI*" OR tags="*ATTACK/RCE*" OR tags="*ATTACK/LFI*"
| stats count values(httpMessage.path) as paths by attackData.clientIP geo.country geo.asn
```
(`ruleTags` must be decoded by the add-on; `TODO-verify`.)

**8. KQL (Sentinel): top hosts under attack with deny ratio**
```kql
AkamaiSIEMEvent  // table/fields depend on connector version: TODO-verify
| where TimeGenerated > ago(24h)
| summarize total=count(), denied=countif(RuleActions has "deny") by RequestHost = HttpMessageHost
| extend deny_ratio = round(denied * 1.0 / total, 2) | order by total desc
```

**9. KQL: single IP hitting many hosts (scanner across properties)**
```kql
AkamaiSIEMEvent | where TimeGenerated > ago(24h)
| summarize hosts=dcount(HttpMessageHost), paths=dcount(HttpMessagePath) by ClientIP
| where hosts > 5 or paths > 200
```

**10. SPL: rate-control or bot detections spike vs baseline**
```spl
index=akamai sourcetype=akamai:siem earliest=-7d
| timechart span=1h count by attackData.policyId
```

**11. Was a blocked IP seen again after the network list activation?**
```spl
index=akamai attackData.clientIP="203.0.113.7" earliest=-6h
| table _time httpMessage.host httpMessage.path attackData.ruleActions
```

**12. Config drift**: export the current and previous config version
(`export-config <id> <v>`), diff `ipGeoFirewall`, `exceptions`/`advancedExceptions`, `ratePolicies`, `customRules`.
