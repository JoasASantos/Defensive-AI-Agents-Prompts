# IOC block: prevalence and verification queries

> **Validate field names** against your schema before running; proxy, DNS and firewall sources normalize
> differently. Placeholders: `<IP>`, `<DOMAIN>`, `<URL_HOST>`, `<URL_PATH>`, `<T0>` (block time, UTC).

## 1. Prevalence: internal clients talking to the indicator (30 days)

**KQL (Sentinel: CommonSecurityLog for NGFW/SWG, DnsEvents/ASimDnsActivityLogs, Defender DeviceNetworkEvents)**
```kql
let ind_ip = "<IP>"; let ind_dom = "<DOMAIN>";
union isfuzzy=true
 (CommonSecurityLog | where TimeGenerated > ago(30d) and (DestinationIP == ind_ip or RequestURL has ind_dom)
   | project TimeGenerated, Client=SourceIP, User=SourceUserName, Source="fw/proxy"),
 (_Im_Dns(starttime=ago(30d)) | where DnsQuery =~ ind_dom or DnsQuery endswith strcat(".", ind_dom)
   | project TimeGenerated, Client=SrcIpAddr, User="", Source="dns"),
 (DeviceNetworkEvents | where Timestamp > ago(30d) and (RemoteIP == ind_ip or RemoteUrl has ind_dom)
   | project TimeGenerated=Timestamp, Client=DeviceName, User=InitiatingProcessAccountName, Source="edr")
| summarize Clients=dcount(Client), Users=dcount(User), Days=dcount(bin(TimeGenerated, 1d)),
            First=min(TimeGenerated), Last=max(TimeGenerated) by Source
```

**SPL (CIM Web, Network_Resolution, Network_Traffic)**
```spl
| tstats dc(Web.src) as clients dc(Web.user) as users min(_time) as first max(_time) as last
  from datamodel=Web where (Web.url="*<DOMAIN>*" OR Web.dest="<IP>") earliest=-30d
| eval source="proxy"
| append [| tstats dc(DNS.src) as clients min(_time) as first max(_time) as last
  from datamodel=Network_Resolution where DNS.query="*<DOMAIN>" earliest=-30d | eval source="dns"]
| append [| tstats dc(All_Traffic.src) as clients min(_time) as first max(_time) as last
  from datamodel=Network_Traffic where All_Traffic.dest="<IP>" earliest=-30d | eval source="fw"]
```

**ES|QL (ECS)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
| WHERE destination.ip == "<IP>" OR dns.question.name == "<DOMAIN>" OR ENDS_WITH(dns.question.name, ".<DOMAIN>")
     OR url.domain == "<DOMAIN>"
| STATS clients = COUNT_DISTINCT(source.ip), users = COUNT_DISTINCT(user.name),
        first = MIN(@timestamp), last = MAX(@timestamp) BY event.dataset
```
(Use `TO_IP("<IP>")` if `destination.ip` is typed `ip` and your version requires an explicit cast.)

## 2. Daily pattern (business-use signal)
Run the prevalence query with `by bin(TimeGenerated, 1d)` / `| timechart span=1d dc(src)` /
`BY BUCKET(@timestamp, 1 day)`. Steady weekday traffic across many users for weeks = likely business use.

## 3. Verification after T0: allowed vs blocked

**KQL**
```kql
CommonSecurityLog
| where TimeGenerated > datetime(<T0>)
| where DestinationIP == "<IP>" or RequestURL has "<DOMAIN>"
| summarize count() by DeviceVendor, DeviceAction, SourceIP
```
Expected `DeviceAction` values: deny/drop/block/reset; any allow = failed.

**SPL**
```spl
(index=proxy OR index=firewall OR index=dns) ("<IP>" OR "<DOMAIN>") earliest="<T0>"
| stats count by sourcetype, action, src
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > TO_DATETIME("<T0>")
| WHERE destination.ip == "<IP>" OR url.domain == "<DOMAIN>" OR dns.question.name == "<DOMAIN>"
| STATS events = COUNT(*) BY event.dataset, event.action, event.outcome, source.ip
```

## 4. Sinkhole hits (infected clients)
Query DNS logs for answers equal to the sinkhole IP, or the sinkhole server's own HTTP logs; each client is a
potential victim → `alert-triage`.
