# Endpoint Health Dashboard: Query Pack

> **Validate field names against your schema before use.** These queries use common table and field names:
> Microsoft Defender XDR / Sentinel (`DeviceInfo`, `DeviceEvents`), a generic Splunk EDR inventory
> (`index=edr sourcetype=*:inventory` or a lookup `cmdb_assets.csv`), and Elastic Defend
> (`metrics-endpoint.metadata_current_default`, `logs-endpoint.events.*`). Run §0 first and map your own
> names. Replace `<...>` placeholders. Times are UTC.

The inventory side (CMDB/AD/cloud) is assumed to be a watchlist or lookup named `cmdb_assets`, with columns
`hostname, serial, bu, owner, criticality, os, in_scope, status`.

## §0 Field validation (run first)

**KQL**
```kql
DeviceInfo | where Timestamp > ago(1d) | getschema | project ColumnName, ColumnType
// check: DeviceName, DeviceId, OSPlatform, OSVersion, ClientVersion, SensorHealthState, OnboardingStatus
_GetWatchlist('cmdb_assets') | take 5
```
**SPL**
```spl
index=edr sourcetype=*inventory* earliest=-1d | fieldsummary | table field count distinct_count
| inputlookup cmdb_assets.csv | head 5
```
**ES|QL**
```esql
FROM metrics-endpoint.metadata_current_default | LIMIT 5
// check: host.hostname, agent.version, host.os.name, Endpoint.status, Endpoint.policy.applied.name, @timestamp
```

## §1 Coverage % and unmanaged assets (P1, P2, P9)

**KQL**
```kql
let edr = DeviceInfo
  | where Timestamp > ago(30d)
  | summarize arg_max(Timestamp, *) by DeviceId
  | extend host = tolower(tostring(split(DeviceName, ".")[0]))
  | extend healthy = SensorHealthState == "Active" and Timestamp > ago(24h)
  | summarize healthy = max(toint(healthy)) by host;
_GetWatchlist('cmdb_assets')
| where in_scope == "true" and status == "active"
| extend host = tolower(tostring(split(hostname, ".")[0]))
| join kind=leftouter edr on host
| summarize in_scope = count(), covered = countif(healthy == 1), unmanaged = countif(isempty(host1))
| extend coverage_pct = round(100.0 * covered / in_scope, 1)
```
For P9, replace the final `summarize` with `| where isempty(host1) | project hostname, bu, owner, os, criticality`.

**SPL**
```spl
| inputlookup cmdb_assets.csv where in_scope="true" status="active"
| eval host=lower(mvindex(split(hostname,"."),0))
| join type=left host [ search index=edr sourcetype=*inventory* earliest=-30d
    | eval host=lower(mvindex(split(hostname,"."),0))
    | stats latest(_time) as last_seen latest(sensor_status) as state by host
    | eval healthy=if(state IN ("online","healthy","active") AND last_seen>relative_time(now(),"-24h"),1,0) ]
| stats count as in_scope sum(healthy) as covered count(eval(isnull(last_seen))) as unmanaged
| eval coverage_pct=round(100*covered/in_scope,1)
```
`join` has subsearch limits (50k rows by default). For large fleets, write the EDR side to a lookup on a schedule
and use `lookup`.

**ES|QL** (8.18+/9.x `LOOKUP JOIN`; on older stacks use an `ENRICH` policy on `cmdb_assets`)
```esql
FROM cmdb_assets
| WHERE in_scope == true AND status == "active"
| EVAL host.hostname = TO_LOWER(hostname)
| LOOKUP JOIN edr_inventory_latest ON host.hostname
| EVAL healthy = CASE(Endpoint.status == "enrolled" AND last_seen > NOW() - 24 hours, 1, 0)
| STATS in_scope = COUNT(*), covered = SUM(healthy), unmanaged = COUNT(*) - COUNT(agent.version)
| EVAL coverage_pct = ROUND(100.0 * covered / in_scope, 1)
```
`edr_inventory_latest` is a lookup-mode index built by a transform from `metrics-endpoint.metadata_current_default`.

## §2 Silent sensors > 7 d (P3, P10)

**KQL**
```kql
DeviceInfo | where Timestamp > ago(90d)
| summarize last_seen = max(Timestamp) by DeviceId, DeviceName
| extend silent = last_seen < ago(7d)
| summarize sensors = count(), silent = countif(silent) | extend silent_pct = round(100.0*silent/sensors,1)
```
P10 "still online": join silent hosts to `SigninLogs`/`DeviceLogonEvents`/DHCP or proxy logs where activity > `last_seen`.

**SPL**
```spl
index=edr sourcetype=*inventory* earliest=-90d | stats max(_time) as last_seen by hostname
| eval silent=if(last_seen<relative_time(now(),"-7d"),1,0)
| stats count as sensors sum(silent) as silent | eval silent_pct=round(100*silent/sensors,1)
```

**ES|QL**
```esql
FROM metrics-endpoint.metadata_current_default
| EVAL silent = CASE(@timestamp < NOW() - 7 days, 1, 0)
| STATS sensors = COUNT(*), silent = SUM(silent) | EVAL silent_pct = ROUND(100.0 * silent / sensors, 1)
```

## §3 Outdated agents (P7)

**KQL**
```kql
DeviceInfo | where Timestamp > ago(7d) | summarize arg_max(Timestamp, ClientVersion) by DeviceId
| summarize hosts = count() by ClientVersion | order by ClientVersion desc
// Mark builds older than N-2 with a datatable of supported builds: datatable(ClientVersion:string)["<N>","<N-1>","<N-2>"]
```
**SPL**
```spl
index=edr sourcetype=*inventory* earliest=-7d | stats latest(agent_version) as v by hostname
| lookup edr_supported_versions.csv version as v OUTPUT supported
| stats count by v supported | sort - v
```
**ES|QL**
```esql
FROM metrics-endpoint.metadata_current_default | STATS hosts = COUNT(*) BY agent.version | SORT agent.version DESC
```

## §4 Tamper and sensor-disable events (P4)

**KQL**
```kql
DeviceEvents | where Timestamp > ago(7d)
| where ActionType in ("TamperingAttempt", "AntivirusDisabled") or
        (ActionType == "ServiceInstalled" and AdditionalFields has "Sense")
| summarize events = count() by bin(Timestamp, 1d), ActionType
```
**SPL**
```spl
index=edr earliest=-7d (event_type IN ("sensor_tamper","sensor_stopped","agent_uninstall","protection_disabled"))
| timechart span=1d count by event_type
```
**ES|QL**
```esql
FROM logs-endpoint.events.*, logs-endpoint.alerts-*
| WHERE @timestamp > NOW() - 7 days AND event.action IN ("tamper", "uninstall", "service-stopped")
| STATS events = COUNT(*) BY day = DATE_TRUNC(1 day, @timestamp), event.action
```
Mark events "explained" by joining to change tickets or to the sanctioned admin accounts list.

## §5 Isolated hosts and isolation age (P5)
Isolation state usually lives in the EDR API or action log, not in raw telemetry.
- **KQL** (Defender XDR action log forwarded to Sentinel, table name varies):
  `<IsolationActions> | summarize arg_max(TimeGenerated, *) by DeviceId | where Action == "Isolate" | extend age_h = datetime_diff('hour', now(), TimeGenerated) | summarize median=percentile(age_h,50), p90=percentile(age_h,90), n=count()`
- **SPL**: `index=edr sourcetype=*actions* action IN (isolate,release) | stats latest(action) as a latest(_time) as t by hostname | where a="isolate" | eval age_h=round((now()-t)/3600,1) | stats median(age_h) perc90(age_h) count`
- **ES|QL**: `FROM <response-actions-index> | STATS t = MAX(@timestamp) BY host.hostname, action | WHERE action == "isolate" | EVAL age_h = DATE_DIFF("hour", t, NOW())`.
  Releases must be excluded first: keep the latest action per host.
- Degraded mode: ask for the console's "contained/isolated devices" export.

## §6 Policy drift (P6)
Compare the effective policy per host with a baseline lookup `edr_policy_baseline(group, expected_mode, tamper_protection)`.
- **KQL**: `DeviceTvmSecureConfigurationAssessment | where ConfigurationId in ("scid-2003","scid-91") and IsCompliant == 0 | summarize hosts=dcount(DeviceId) by ConfigurationId`.
  Tamper protection and real-time protection are the usual SCIDs; validate the IDs in your tenant.
- **SPL**: `index=edr sourcetype=*inventory* | stats latest(policy_mode) as mode latest(tamper_protection) as tp by hostname group | lookup edr_policy_baseline.csv group OUTPUT expected_mode | where mode!=expected_mode OR tp!="on"`
- **ES|QL**: `FROM metrics-endpoint.metadata_current_default | WHERE Endpoint.policy.applied.status != "success" OR Endpoint.policy.applied.name != "<baseline>" | STATS hosts = COUNT(*) BY Endpoint.policy.applied.name`

## §7 End-of-life OS (P11)
Maintain a lookup `os_eol(os_name, os_version, eol_date)` from vendor lifecycle pages. Do not hard-code dates in panels.
- **KQL**: `DeviceInfo | summarize arg_max(Timestamp, OSPlatform, OSVersion, OSBuild) by DeviceId | lookup kind=inner (_GetWatchlist('os_eol')) on $left.OSPlatform == $right.os_name | where todatetime(eol_date) < now() | summarize hosts=count() by OSPlatform, OSVersion`
- **SPL**: `... | lookup os_eol.csv os_name os_version OUTPUT eol_date | where strptime(eol_date,"%Y-%m-%d")<now() | stats count by os_name os_version`
- **ES|QL**: `FROM metrics-endpoint.metadata_current_default | ENRICH os_eol_policy ON host.os.version WITH eol_date | WHERE eol_date < NOW() | STATS hosts = COUNT(*) BY host.os.name, host.os.version`
