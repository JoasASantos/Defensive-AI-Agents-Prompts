# Threat Detection Dashboard: Query Pack

> **Validate field names against your schema before use.** Rule metadata locations differ: Sentinel analytic
> rules expose tactics/techniques in `SecurityAlert` and via the rules API (`siem.list_rules`); Splunk ES
> keeps ATT&CK in `annotations.mitre_attack` of correlation searches; Elastic stores
> `kibana.alert.rule.threat.*` on alerts. All queries are read-only.

## §0 ATT&CK tag coverage of alerts
**KQL**
```kql
SecurityAlert
| where TimeGenerated > ago(30d)
| summarize alerts = count(), tagged = countif(Techniques != "[]" and isnotempty(Techniques)) by AlertName
| summarize rules = count(), tagged_rules = countif(tagged > 0)
| extend tagged_pct = round(100.0 * tagged_rules / rules, 1)
```
**SPL** (ES correlation searches)
```spl
| rest /servicesNS/-/-/saved/searches splunk_server=local count=0
| search action.correlationsearch.enabled=1 disabled=0
| eval tagged=if(match('action.correlationsearch.annotations',"mitre_attack"),1,0)
| stats count AS rules sum(tagged) AS tagged_rules | eval tagged_pct=round(100*tagged_rules/rules,1)
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days
| STATS alerts = COUNT(*), tagged = COUNT(kibana.alert.rule.threat.technique.id) BY kibana.alert.rule.name
| STATS rules = COUNT(*), tagged_rules = SUM(CASE(tagged > 0, 1, 0))
| EVAL tagged_pct = ROUND(100.0 * tagged_rules / rules, 1)
```
Note: alert-based checks miss silent rules; use the rule export (`siem.list_rules`) for the true denominator.

## §1 Alerts by tactic
**KQL**
```kql
SecurityAlert
| where TimeGenerated > ago(30d)
| mv-expand Tactic = split(Tactics, ",") to typeof(string)
| extend Tactic = trim(" ", Tactic)
| where isnotempty(Tactic)
| summarize alerts = count(), rules = dcount(AlertName) by Tactic
```
(Sentinel stores tactic names, e.g. `InitialAccess`; map to TA IDs with a datatable.)

**SPL**
```spl
`notable` earliest=-30d | eval tactic=mvdedup(annotations.mitre_attack.mitre_tactic_id)
| mvexpand tactic | stats count AS alerts dc(rule_name) AS rules BY tactic
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days
| MV_EXPAND kibana.alert.rule.threat.tactic.id
| STATS alerts = COUNT(*), rules = COUNT_DISTINCT(kibana.alert.rule.name) BY kibana.alert.rule.threat.tactic.id
```

## §2 Top firing rules with TP yield
**KQL**
```kql
SecurityIncident
| where CreatedTime > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| where Status == "Closed"
| summarize n = count(), tp = countif(Classification in ("TruePositive","BenignPositive")) by Title
| extend yield_pct = round(100.0 * tp / n, 1) | top 15 by n desc
```
**SPL**
```spl
`notable` earliest=-30d | stats count AS alerts count(eval(status_end="true")) AS n
  count(eval(disposition IN ("disposition:1","disposition:3"))) AS tp BY rule_name
| eval yield_pct=if(n>=20, round(100*tp/n,1), null()) | sort - alerts | head 15
```
(Verify disposition IDs: default ES uses 1 = True Positive, 2 = False Positive, 3 = Benign Positive.)

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days
| STATS alerts = COUNT(*),
        n = SUM(CASE(kibana.alert.workflow_status == "closed", 1, 0)),
        fp = SUM(CASE(kibana.alert.workflow_reason == "false_positive", 1, 0)) BY kibana.alert.rule.name
| EVAL yield_pct = CASE(n >= 20, ROUND(100.0 * (n - fp) / n, 1), NULL)
| SORT alerts DESC | LIMIT 15
```

## §3 Silent rules and rule health
Join the full rule inventory (from `siem.list_rules`, loaded as watchlist/lookup/index `rule_inventory`
with `rule_name`, `enabled`, `log_source`) to 30-day alert counts.

**KQL**
```kql
let fired = SecurityAlert | where TimeGenerated > ago(30d) | summarize hits = count() by AlertName;
let health = SentinelHealth | where TimeGenerated > ago(24h) and SentinelResourceType == "Analytics Rule"
  | summarize failures = countif(Status != "Success") by SentinelResourceName;
_GetWatchlist('rule_inventory') | where enabled == "true"
| join kind=leftouter fired on $left.rule_name == $right.AlertName
| join kind=leftouter health on $left.rule_name == $right.SentinelResourceName
| where coalesce(hits, 0) == 0
| project rule_name, log_source, failures = coalesce(failures, 0)
```
Log-source freshness: `Usage | where TimeGenerated > ago(2d) | summarize last=max(TimeGenerated), gb=sum(Quantity)/1024 by DataType`.

**SPL**
```spl
| rest /servicesNS/-/-/saved/searches count=0 | search action.correlationsearch.enabled=1 disabled=0
| fields title | rename title AS rule_name
| join type=left rule_name [search `notable` earliest=-30d | stats count AS hits BY rule_name]
| join type=left rule_name [search index=_internal sourcetype=scheduler earliest=-24h status!=success | stats count AS failures BY savedsearch_name | rename savedsearch_name AS rule_name]
| fillnull value=0 hits failures | where hits=0
```
Source freshness: `| tstats latest(_time) AS last count WHERE index=* earliest=-2d BY index sourcetype`.

**ES|QL** (rule inventory exported to index `rule-inventory`; execution log in `.kibana-event-log-*`)
```esql
FROM .kibana-event-log-*
| WHERE @timestamp > NOW() - 24 hours AND event.provider == "alerting" AND event.action == "execute"
| STATS runs = COUNT(*), failures = SUM(CASE(event.outcome == "failure", 1, 0)) BY rule.name
| WHERE failures > 0
```
Combine with §1 rule hit counts (rules missing from the alert result set are silent).

## §4 New and changed detections
**KQL** (rule inventory with `created`, `modified`) `_GetWatchlist('rule_inventory') | where todatetime(modified) > ago(30d) | project rule_name, created, modified, technique, author`
**SPL** `| rest /servicesNS/-/-/saved/searches count=0 | search action.correlationsearch.enabled=1 | eval modified=strptime(updated,"%Y-%m-%dT%H:%M:%S%z") | where modified>relative_time(now(),"-30d") | table title updated eai:acl.owner`
**ES|QL** `FROM rule-inventory | WHERE updated_at > NOW() - 30 days | KEEP name, created_at, updated_at, threat_technique_id, updated_by | SORT updated_at DESC`

## §5 Hunts
Hunt log as a lookup/watchlist/index `hunt_log` (`date`, `hypothesis`, `techniques`, `outcome`, `hours`).
**KQL** `_GetWatchlist('hunt_log') | summarize hunts = count() by month = startofmonth(todatetime(date)), outcome`
**SPL** `| inputlookup hunt_log.csv | eval month=strftime(strptime(date,"%Y-%m-%d"),"%Y-%m") | chart count OVER month BY outcome`
**ES|QL** `FROM hunt-log | EVAL month = DATE_TRUNC(1 month, date) | STATS hunts = COUNT(*) BY month, outcome | SORT month`

## Cost notes
Rule-level 30-day stats change slowly: refresh hourly from a summary (Sentinel summary rule, Splunk
summary index, Elastic transform). `| rest` calls are cheap but need the role to read saved searches.
