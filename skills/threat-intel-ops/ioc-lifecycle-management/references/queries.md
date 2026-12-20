# IOC lifecycle query pack

Table, index and field names are **examples** from common default schemas (Microsoft Sentinel / Defender XDR,
Splunk CIM, Elastic ECS). **Validate every field name, table and index against your local schema before
running.** Replace `<…>` placeholders. Default window: 30 days for sightings, 90 days for FP feedback.

## 1. Sightings per indicator (hit counts, last 30 days)

Load the indicator list as a watchlist / lookup / enrich policy named `ioc_review` with columns
`indicator, type, action`.

**KQL (Sentinel)**
```kql
let ioc = _GetWatchlist('ioc_review') | project indicator = tolower(tostring(SearchKey)), type, action;
let net = union isfuzzy=true
    (CommonSecurityLog | where TimeGenerated > ago(30d) | project TimeGenerated, v = DestinationIP, act = DeviceAction),
    (DeviceNetworkEvents | where Timestamp > ago(30d) | project TimeGenerated = Timestamp, v = RemoteIP, act = ActionType),
    (DnsEvents | where TimeGenerated > ago(30d) | project TimeGenerated, v = tolower(Name), act = "dns_query"),
    (DeviceFileEvents | where Timestamp > ago(30d) | project TimeGenerated = Timestamp, v = SHA256, act = ActionType);
net
| join kind=inner ioc on $left.v == $right.indicator
| summarize hits = count(), first_hit = min(TimeGenerated), last_hit = max(TimeGenerated),
            actions = make_set(act, 10) by indicator, type, action
```

**SPL (Splunk)**
```spl
| tstats summariesonly=t count min(_time) AS first_hit max(_time) AS last_hit values(All_Traffic.action) AS actions
  FROM datamodel=Network_Traffic WHERE earliest=-30d BY All_Traffic.dest
| rename All_Traffic.dest AS indicator
| lookup ioc_review indicator OUTPUT type action
| where isnotnull(type)
| append [| tstats summariesonly=t count FROM datamodel=Network_Resolution WHERE earliest=-30d BY DNS.query
          | rename DNS.query AS indicator | lookup ioc_review indicator OUTPUT type action | where isnotnull(type)]
```

**ES|QL (Elastic)**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days
| EVAL indicator = COALESCE(destination.ip::keyword, dns.question.name, file.hash.sha256, url.domain)
| ENRICH ioc_review_policy ON indicator WITH type, action
| WHERE type IS NOT NULL
| STATS hits = COUNT(*), first_hit = MIN(@timestamp), last_hit = MAX(@timestamp),
        actions = VALUES(event.outcome) BY indicator, type, action
```

## 2. Deployment gaps: block-listed indicator seen on ALLOWED traffic

**KQL**
```kql
let blocked = _GetWatchlist('ioc_review') | where action == "block" | project indicator = tostring(SearchKey);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where DestinationIP in (blocked) or RequestURL has_any (blocked)
| where DeviceAction !in~ ("deny", "drop", "block", "reset-both")
| summarize allowed_hits = count(), hosts = dcount(SourceIP), last = max(TimeGenerated) by DestinationIP, DeviceVendor, DeviceProduct
```

**SPL**
```spl
| tstats summariesonly=t count AS allowed_hits dc(All_Traffic.src) AS hosts max(_time) AS last
  FROM datamodel=Network_Traffic WHERE earliest=-30d All_Traffic.action=allowed BY All_Traffic.dest All_Traffic.dvc
| rename All_Traffic.dest AS indicator
| lookup ioc_review indicator OUTPUT action | where action="block"
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 30 days AND event.outcome == "success"
| ENRICH ioc_review_policy ON destination.ip WITH action
| WHERE action == "block"
| STATS allowed_hits = COUNT(*), hosts = COUNT_DISTINCT(source.ip), last = MAX(@timestamp) BY destination.ip, observer.name
```

## 3. FP feedback: closed cases citing an indicator (90 days)

**KQL (Sentinel incidents)**
```kql
SecurityIncident
| where TimeGenerated > ago(90d) and Status == "Closed"
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | where TimeGenerated > ago(90d) | project AlertId = SystemAlertId, Entities) on AlertId
| mv-expand e = todynamic(Entities)
| extend indicator = tolower(coalesce(tostring(e.Address), tostring(e.DomainName), tostring(e.Url), tostring(e.Value)))
| where isnotempty(indicator)
| summarize fp = dcountif(IncidentNumber, Classification in ("FalsePositive","BenignPositive")),
            tp = dcountif(IncidentNumber, Classification == "TruePositive"),
            cases = make_set(IncidentNumber, 20) by indicator
| where fp >= 1
```

**SPL (Splunk ES notables)**
```spl
| `notable` | search earliest=-90d status_label="Closed"
| eval indicator=lower(coalesce(threat_match_value, dest, url, file_hash))
| stats dc(eval(if(match(disposition_label,"(?i)false|benign"),rule_id,null()))) AS fp
        dc(eval(if(match(disposition_label,"(?i)true"),rule_id,null()))) AS tp
        values(rule_id) AS cases BY indicator
| where fp>=1
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 90 days AND kibana.alert.workflow_status == "closed"
| EVAL indicator = COALESCE(threat.indicator.matched.atomic, destination.ip::keyword, url.domain)
| STATS closed = COUNT(*), fp = COUNT(CASE(kibana.alert.workflow_reason == "false_positive", 1, null)) BY indicator
| WHERE fp >= 1
```
(Elastic stores the close reason in `kibana.alert.workflow_reason` only in recent versions; otherwise use tags or case notes.)

## 4. Platform capacity (manual)
- Firewall EDL / external dynamic list: count entries per list vs vendor limit for your model/version.
- EDR custom IOC: count by type vs tenant limit.
- SIEM watchlist/lookup size vs ingestion/lookup limits.
Record `used/limit` in `details.platform_capacity`; the limit must come from the operator or vendor doc, never estimated.
