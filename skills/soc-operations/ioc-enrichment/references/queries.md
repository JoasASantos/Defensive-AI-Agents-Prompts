# IOC sighting query pack (bulk)

Load the indicator list as a watchlist/lookup and join, instead of building giant `OR` chains. Field and table
names are **examples** (Microsoft Sentinel/Defender XDR, Splunk CIM, Elastic ECS). **Validate against your
local schema and retention before running.** Report the effective lookback (retention may be shorter).

## KQL (Microsoft Sentinel / Defender XDR)

```kql
// Option A: inline list. Option B: _GetWatchlist('ioc_list') | project Value = SearchKey, Type
let iocs = datatable(Value:string, Type:string) [
  "198.51.100.23","ipv4",
  "bad-domain.example","domain",
  "<sha256>","sha256"
];
let ips = iocs | where Type in ("ipv4","ipv6") | project Value;
let doms = iocs | where Type == "domain" | project Value;
let hashes = iocs | where Type == "sha256" | project Value;
let lookback = 30d;
union
 (DeviceNetworkEvents | where Timestamp > ago(lookback) and RemoteIP in (ips)
   | project Timestamp, Indicator = RemoteIP, Source = "edr_net", Host = DeviceName, User = InitiatingProcessAccountName, Action = ActionType),
 (DeviceNetworkEvents | where Timestamp > ago(lookback) | extend d = tostring(parse_url(strcat("https://", RemoteUrl)).Host)
   | where isnotempty(RemoteUrl) and (RemoteUrl in (doms) or d in (doms))
   | project Timestamp, Indicator = RemoteUrl, Source = "edr_net", Host = DeviceName, User = InitiatingProcessAccountName, Action = ActionType),
 (DeviceProcessEvents | where Timestamp > ago(lookback) and SHA256 in (hashes)
   | project Timestamp, Indicator = SHA256, Source = "edr_proc", Host = DeviceName, User = AccountName, Action = ActionType),
 (DnsEvents | where TimeGenerated > ago(lookback) and Name in (doms)
   | project Timestamp = TimeGenerated, Indicator = Name, Source = "dns", Host = Computer, User = "", Action = "query"),
 (CommonSecurityLog | where TimeGenerated > ago(lookback) and (DestinationIP in (ips) or SourceIP in (ips))
   | project Timestamp = TimeGenerated, Indicator = iff(DestinationIP in (ips), DestinationIP, SourceIP), Source = "firewall",
             Host = SourceHostName, User = SourceUserName, Action = DeviceAction)
| summarize events = count(), hosts = dcount(Host), host_list = make_set(Host, 50), users = make_set(User, 50),
            first = min(Timestamp), last = max(Timestamp), actions = make_set(Action, 10), sources = make_set(Source)
  by Indicator
```
Subdomain matching for domains: use `RemoteUrl endswith strcat(".", Value)` via `mv-apply` when needed.

## SPL (Splunk)

```spl
| inputlookup ioc_list.csv   ``` columns: value, type ```
| where type IN ("ipv4","ipv6") | rename value AS dest_ip | fields dest_ip
| join type=inner dest_ip [
    | tstats summariesonly=true count min(_time) AS first max(_time) AS last values(All_Traffic.action) AS actions
      dc(All_Traffic.src) AS hosts values(All_Traffic.src) AS host_list
      FROM datamodel=Network_Traffic WHERE earliest=-30d BY All_Traffic.dest_ip
    | rename All_Traffic.dest_ip AS dest_ip ]
| convert ctime(first) ctime(last)
```
Domains via DNS/Web data models (lookup-driven filter, faster than join):
```spl
| tstats summariesonly=true count min(_time) AS first max(_time) AS last dc(DNS.src) AS hosts values(DNS.src) AS host_list
  FROM datamodel=Network_Resolution WHERE earliest=-30d
  [| inputlookup ioc_list.csv | where type="domain" | rename value AS DNS.query | fields DNS.query]
  BY DNS.query
| convert ctime(first) ctime(last)
```
Hashes via Endpoint data model:
```spl
| tstats summariesonly=true count dc(Processes.dest) AS hosts values(Processes.dest) AS host_list min(_time) AS first
  FROM datamodel=Endpoint.Processes WHERE earliest=-30d
  [| inputlookup ioc_list.csv | where type="sha256" | rename value AS Processes.process_hash | fields Processes.process_hash]
  BY Processes.process_hash Processes.process_name
```
(Many TAs store hashes as `SHA256=<h>,MD5=<h>` strings; use `"*<h>*"` matching or extract first.)

## ES|QL (Elastic)

Elastic supports enrich policies / `LOOKUP JOIN` (recent versions) for list matching; the portable form is:
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
  AND (destination.ip IN ("198.51.100.23", "203.0.113.9")
       OR dns.question.name IN ("bad-domain.example")
       OR url.domain IN ("bad-domain.example")
       OR process.hash.sha256 IN ("<sha256>") OR file.hash.sha256 IN ("<sha256>"))
| EVAL indicator = COALESCE(process.hash.sha256, file.hash.sha256, dns.question.name, url.domain, TO_STRING(destination.ip))
| STATS events = COUNT(*), hosts = COUNT_DISTINCT(host.name), host_list = VALUES(host.name),
        users = VALUES(user.name), first = MIN(@timestamp), last = MAX(@timestamp),
        outcomes = VALUES(event.outcome), datasets = VALUES(event.dataset)
  BY indicator
```

## Email sightings

**KQL**
```kql
EmailEvents
| where Timestamp > ago(30d) and (SenderFromAddress in~ (<emails>) or SenderFromDomain in~ (<domains>) or SenderIPv4 in (<ips>))
| summarize msgs = count(), recipients = dcount(RecipientEmailAddress), actions = make_set(DeliveryAction) by SenderFromAddress
```
**SPL**
```spl
| tstats count dc(All_Email.recipient) AS recipients values(All_Email.action) AS actions FROM datamodel=Email
  WHERE earliest=-30d [| inputlookup ioc_list.csv | where type="email" | rename value AS All_Email.src_user | fields All_Email.src_user]
  BY All_Email.src_user
```

## osquery (live check on a host, hash present on disk/running)
```sql
SELECT p.pid, p.name, p.path, h.sha256 FROM processes p
JOIN hash h ON h.path = p.path
WHERE h.sha256 IN ('<sha256_1>', '<sha256_2>');
```

## Interpretation notes
- `actions` containing only `blocked/denied/dropped` → exposure prevented; still report the source host
  (something on it tried to reach the indicator).
- DNS-only sighting without connection may be prefetch, email security scanning, or a sinkholed resolution.
- Sightings from mail gateways and URL scanners themselves are not user exposure; filter scanner hosts.
