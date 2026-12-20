# Zscaler ZIA log queries (NSS feeds in the SIEM)

ZIA web, firewall and DNS logs reach the SIEM through NSS / Cloud NSS. Field names below follow the
common NSS web feed variables as parsed by the Splunk Add-on for Zscaler (`sourcetype=zscalernss-web`,
`zscalernss-fw`, `zscalernss-dns`) and the Microsoft Sentinel Zscaler connector (`CommonSecurityLog`,
`DeviceVendor == "Zscaler"`). **Your feed format decides the names**: compare with the NSS feed definition
before running. Sentinel CEF mapping: `RequestURL`, `SourceUserName`, `DeviceAction`, `DeviceCustomString*`
(labels in `DeviceCustomString*Label`). Index/table names are placeholders.

## Q1. Who accessed a URL or domain (7 d), allowed vs blocked
```spl
index=zscaler sourcetype=zscalernss-web earliest=-7d (url="*evil.example*" OR host="*evil.example")
| stats count min(_time) as first max(_time) as last values(action) as action values(urlcategory) as cat by user, src
| convert ctime(first) ctime(last)
```
```kql
CommonSecurityLog
| where TimeGenerated > ago(7d) and DeviceVendor == "Zscaler"
| where RequestURL has "evil.example" or DestinationHostName has "evil.example"
| summarize count(), first=min(TimeGenerated), last=max(TimeGenerated), actions=make_set(DeviceAction)
    by SourceUserName, SourceIP
```

## Q2. Allowed traffic to security-risk categories (24 h)
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h action=Allowed
  (urlsupercategory="Security" OR threatname!="None")
| stats count values(url) as urls by user, urlcategory, threatname
```

## Q3. Malware / threat hits by user (24 h)
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h threatname!="None"
| stats count values(action) as action values(url) as url by user, threatname, malwareclass
| sort - count
```

## Q4. Downloads of executables or scripts from uncategorized / new domains
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h
  (filetype IN ("Windows Executables","Windows Library","Script") OR filename IN ("*.exe","*.dll","*.js","*.hta","*.iso","*.lnk"))
  (urlcategory IN ("Miscellaneous or Unknown","Newly Registered Domains","Newly Revived Domains"))
| table _time user src url filename filetype bamd5 action
```
Feed `bamd5` hashes to `sandbox-report`.

## Q5. Large uploads (possible exfiltration, T1567)
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h requestmethod=POST
| stats sum(requestsize) as up sum(responsesize) as down count by user, host, urlcategory
| where up > 50000000 AND up > 10*down | sort - up
```
```kql
CommonSecurityLog
| where TimeGenerated > ago(24h) and DeviceVendor == "Zscaler" and RequestMethod == "POST"
| summarize up=sum(SentBytes), down=sum(ReceivedBytes) by SourceUserName, DestinationHostName
| where up > 50000000 and up > 10*down | order by up desc
```

## Q6. Beaconing candidates (regular intervals to one host)
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h
| bin _time span=1m | stats count by user, host, _time
| streamstats current=f last(_time) as prev by user, host | eval delta=_time-prev
| stats count avg(delta) as avg stdev(delta) as sd by user, host | where count>50 AND sd < avg*0.2
```

## Q7. DNS: long or high-entropy labels, many unique subdomains (tunnelling, T1071.004)
```spl
index=zscaler sourcetype=zscalernss-dns earliest=-24h
| eval label=mvindex(split(req,"."),0), len=len(label)
| rex field=req "(?<parent>[^.]+\.[^.]+)$"
| stats dc(req) as uniq max(len) as maxlen count by user, parent | where uniq > 200 OR maxlen > 50
```

## Q8. Firewall: non-web egress from users (C2 on odd ports)
```spl
index=zscaler sourcetype=zscalernss-fw earliest=-24h action=Allow NOT destport IN (80,443,53)
| stats count dc(cdip) as dsts values(destport) as ports by csip, user, nwapp | sort - count
```

## Q9. SSL inspection bypassed for risky traffic
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h ssldecrypted="No" threatname="None"
  urlcategory IN ("Miscellaneous or Unknown","Newly Registered Domains")
| stats count by user, host, urlcategory
```

## Q10. Policy that allowed a given request
```spl
index=zscaler sourcetype=zscalernss-web url="*evil.example*"
| table _time user url action reason urlfilterrulelabel ruletype urlclass
```

## Q11. Shadow IT / unsanctioned cloud apps per user (7 d)
```spl
index=zscaler sourcetype=zscalernss-web earliest=-7d appclass!="General Browsing"
| stats sum(requestsize) as up count by user, appname, appclass | sort - up | head 50
```

## Q12. Blocked-then-allowed (policy gap or bypass attempt)
```spl
index=zscaler sourcetype=zscalernss-web earliest=-24h
| stats values(action) as actions dc(action) as n by user, host | where n > 1
```

## Dashboards (Z-Insights MCP tools)
- Threat overview: `zins_get_threat_super_categories`, `zins_get_threat_class`, `zins_get_cyber_incidents_daily`.
- Firewall: `zins_get_firewall_by_action`, `zins_get_firewall_by_location`.
- Shadow IT: `zins_get_shadow_it_summary`, `zins_get_shadow_it_apps`.
