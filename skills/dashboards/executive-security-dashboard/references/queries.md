# Executive Security Dashboard: Query Pack

> **Validate field names against your schema before use.** Table and field names below are common defaults
> (Sentinel/Defender tables, Splunk CIM data models, Elastic ECS indices). Executive KPIs often come from
> exports (risk register, backup reports); load them as lookups/watchlists/indices and record the source.
> All queries are read-only.

## §0 Denominator checks
**KQL**: in-scope asset count from a CMDB watchlist vs devices seen by EDR
```kql
let cmdb = _GetWatchlist('cmdb_assets') | where InScope == "true" | project Hostname = tolower(Hostname), BusinessUnit, CrownJewel;
let edr = DeviceInfo | where Timestamp > ago(7d) | summarize arg_max(Timestamp, *) by DeviceName
          | project Hostname = tolower(tostring(split(DeviceName, ".")[0])), SensorHealthState;
cmdb | join kind=leftouter edr on Hostname
| summarize in_scope = count(), covered = countif(SensorHealthState == "Active") by BusinessUnit
| extend coverage_pct = round(100.0 * covered / in_scope, 1)
```
**SPL** (CMDB as lookup `cmdb_assets.csv`; EDR inventory via CIM `Endpoint` or vendor index)
```spl
| inputlookup cmdb_assets.csv where in_scope="true" | eval host=lower(hostname)
| join type=left host [| tstats latest(_time) AS last_seen FROM datamodel=Endpoint.Processes WHERE earliest=-7d BY Processes.dest | rename Processes.dest AS host | eval host=lower(host)]
| stats count AS in_scope count(last_seen) AS covered BY business_unit
| eval coverage_pct=round(100*covered/in_scope,1)
```
**ES|QL** (CMDB loaded to index `cmdb-assets`; ENRICH policy `edr-last-seen` keyed on host name)
```esql
FROM cmdb-assets
| WHERE in_scope == true
| ENRICH edr-last-seen ON host.name WITH last_seen
| STATS in_scope = COUNT(*), covered = SUM(CASE(last_seen > NOW() - 7 days, 1, 0)) BY business_unit
| EVAL coverage_pct = ROUND(100.0 * covered / in_scope, 1)
```

## §1 MFA coverage (workforce and privileged)
**KQL** (Entra sign-ins; approximation by successful sign-ins satisfied by MFA)
```kql
SigninLogs
| where TimeGenerated > ago(30d) and ResultType == 0
| summarize mfa = countif(AuthenticationRequirement == "multiFactorAuthentication") by UserPrincipalName
| summarize users = count(), with_mfa = countif(mfa > 0)
| extend mfa_pct = round(100.0 * with_mfa / users, 1)
```
Prefer the IdP registration report (Entra `UserRegistrationDetails`, Okta factors API export) over sign-in
inference; note which in the annotation.

**SPL** (CIM Authentication)
```spl
| tstats count FROM datamodel=Authentication WHERE Authentication.action=success earliest=-30d BY Authentication.user Authentication.authentication_method
| eval mfa=if(match('Authentication.authentication_method',"(?i)mfa|otp|push|fido|webauthn"),1,0)
| stats max(mfa) AS mfa BY Authentication.user | stats count AS users sum(mfa) AS with_mfa
| eval mfa_pct=round(100*with_mfa/users,1)
```
**ES|QL**
```esql
FROM logs-*
| WHERE event.category == "authentication" AND event.outcome == "success" AND @timestamp > NOW() - 30 days
| EVAL mfa = CASE(user_mfa_used == true, 1, 0)   // map to your IdP integration field
| STATS m = MAX(mfa) BY user.name
| STATS users = COUNT(*), with_mfa = SUM(m) | EVAL mfa_pct = ROUND(100.0 * with_mfa / users, 1)
```

## §2 Incidents by business impact per month
**KQL** (impact stored as incident label/tag `impact:*`)
```kql
SecurityIncident
| where CreatedTime > ago(365d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand Labels | extend label = tostring(Labels.labelName)
| where label startswith "impact:"
| summarize incidents = dcount(IncidentNumber) by month = startofmonth(CreatedTime), impact = label
```
**SPL**
```spl
`notable` earliest=-12mon@mon | search tag="impact:*"
| eval month=strftime(_time,"%Y-%m") | chart dc(event_id) OVER month BY tag
```
**ES|QL** (cases exported to `soc-case-lifecycle` with `impact`)
```esql
FROM soc-case-lifecycle
| WHERE created > NOW() - 365 days AND impact IN ("material", "significant", "limited")
| EVAL month = DATE_TRUNC(1 month, created)
| STATS incidents = COUNT(*) BY month, impact | SORT month
```

## §3 Time to contain (P1/P2)
Requires a `contained` timestamp in the case tool (custom field). If absent, mark the panel
`needs_field_mapping`; do not substitute time-to-close silently.
**KQL**
```kql
SecurityIncident
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| extend contained = todatetime(AdditionalData.containedTime)   // custom field: adjust
| where Severity == "High" and isnotnull(contained)
| summarize n = count(), p50_h = percentile(datetime_diff('minute', contained, CreatedTime)/60.0, 50),
            p90_h = percentile(datetime_diff('minute', contained, CreatedTime)/60.0, 90) by month = startofmonth(CreatedTime)
```
**SPL** `| inputlookup case_lifecycle.csv | where priority IN ("P1","P2") | eval h=(contained-created)/3600 | stats count AS n median(h) AS p50_h perc90(h) AS p90_h`
**ES|QL**
```esql
FROM soc-case-lifecycle
| WHERE priority IN ("P1", "P2") AND contained IS NOT NULL
| EVAL h = DATE_DIFF("minute", created, contained) / 60.0
| STATS n = COUNT(*), p50_h = MEDIAN(h), p90_h = PERCENTILE(h, 90)
```

## §4 KEV on internet-facing past due
See `vulnerability-dashboard` for full queries. Minimal form (scanner data joined to KEV list as lookup):
**KQL** `DeviceTvmSoftwareVulnerabilities | join kind=inner (_GetWatchlist('cisa_kev') | project CveId=cveID, dueDate) on CveId | join kind=inner (DeviceInfo | where IsInternetFacing == true | distinct DeviceName) on DeviceName | where todatetime(dueDate) < now() | summarize assets=dcount(DeviceName)`
**SPL** `` index=vuln sourcetype=scanner | lookup cisa_kev cve OUTPUT dueDate | where isnotnull(dueDate) AND internet_facing="true" AND strptime(dueDate,"%Y-%m-%d")<now() | stats dc(dest) AS assets ``
**ES|QL** `FROM vuln-findings | ENRICH cisa-kev ON vulnerability.id WITH due_date | WHERE due_date IS NOT NULL AND due_date < NOW() AND host.internet_facing == true | STATS assets = COUNT_DISTINCT(host.name)`

## Cost notes
Executive views refresh daily or on demand. Build monthly summary tables (Sentinel summary rules, Splunk
summary index, Elastic transforms) and point the dashboard at them.
