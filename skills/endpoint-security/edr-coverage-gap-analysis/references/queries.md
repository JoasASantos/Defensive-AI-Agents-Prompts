# EDR coverage query pack

Table, index and field names are **examples** from common default schemas (Microsoft Defender XDR /
Sentinel, Splunk CIM, Elastic ECS / Elastic Defend). **Validate every field name, table and index against
your local schema before running.** Replace `<…>` placeholders. Default lookbacks: 30 d for inventory,
14 d for "seen in telemetry", 7 d for sensor events.

## 1. Sensor health snapshot (state classification, step 4)

**KQL (Defender XDR advanced hunting)**
```kql
DeviceInfo
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, *) by DeviceId
| extend days_since_seen = datetime_diff('day', now(), Timestamp)
| project DeviceName, DeviceId, OSPlatform, OSVersion, ClientVersion, SensorHealthState,
          OnboardingStatus, DeviceType, MachineGroup, IsInternetFacing, ExposureLevel, days_since_seen
| extend state = case(OnboardingStatus != "Onboarded", "unmanaged_or_onboardable",
                      SensorHealthState != "Active", "covered_degraded_or_stale",
                      "covered")
| order by days_since_seen desc
```
(`OnboardingStatus == "Can be onboarded"` lists devices discovered by Defender device discovery with no
sensor: a ready-made shadow-host list.)

**SPL (Splunk, EDR inventory lookup or sourcetype)**
```spl
| inputlookup edr_sensors.csv
| eval last_seen_epoch=strptime(last_seen,"%Y-%m-%dT%H:%M:%SZ"), days_since_seen=round((now()-last_seen_epoch)/86400,1)
| eval host_key=lower(mvindex(split(hostname,"."),0))
| eval stale=if((role=="server" AND days_since_seen>1) OR days_since_seen>7,1,0)
| eval state=case(stale==1,"stale", mode!="prevent","covered_detect_only", tamper_protection!="on","covered_degraded", true(),"covered_healthy")
| stats count BY state, policy_group, os
```

**ES|QL (Elastic Defend / Fleet agents index)**
```esql
FROM metrics-endpoint.metadata_current_default
| EVAL days_since_seen = DATE_DIFF("day", @timestamp, NOW())
| KEEP host.hostname, host.os.name, agent.version, Endpoint.policy.applied.name,
       Endpoint.policy.applied.status, Endpoint.state.isolation, days_since_seen
| WHERE days_since_seen > 7 OR Endpoint.policy.applied.status != "success"
| SORT days_since_seen DESC
```

## 2. Shadow hosts: active in other telemetry, no sensor (step 5)

**KQL (Sentinel: Windows auth vs Defender inventory)**
```kql
let edr = DeviceInfo | where Timestamp > ago(30d) | distinct dev = tolower(tostring(split(DeviceName, ".")[0]));
SecurityEvent
| where TimeGenerated > ago(14d) and EventID == 4624 and LogonType in (3, 10)
| extend dev = tolower(trim_end(@"\$", WorkstationName))
| where isnotempty(dev) and dev != "-"
| summarize logons = count(), last = max(TimeGenerated), ips = make_set(IpAddress, 5) by dev
| join kind=leftanti edr on dev
| order by logons desc
```

**SPL (DHCP leases and AD auth vs sensor list)**
```spl
(index=dhcp earliest=-14d) OR (index=wineventlog EventCode=4624 earliest=-14d)
| eval host_key=lower(coalesce(dest_nt_host, src_nt_host, Workstation_Name))
| eval host_key=mvindex(split(host_key,"."),0)
| stats latest(_time) AS last_seen values(src_ip) AS ips BY host_key
| lookup edr_sensors.csv host_key OUTPUT sensor_id
| where isnull(sensor_id)
```

**ES|QL**
```esql
FROM logs-system.security-*, logs-windows.*
| WHERE @timestamp > NOW() - 14 days AND event.code == "4624"
| EVAL host_key = TO_LOWER(source.domain)
| STATS last_seen = MAX(@timestamp), logons = COUNT(*) BY host_key
| LOOKUP JOIN edr_sensors_lookup ON host_key
| WHERE sensor_id IS NULL
```
(`LOOKUP JOIN` requires a lookup-mode index and a recent Elastic version; otherwise export both lists and
diff them offline.)

## 3. Suspicious sensor loss (step 6, T1562.001)

**KQL (Windows service/driver events + Defender tamper)**
```kql
union
 (SecurityEvent | where TimeGenerated > ago(7d) and EventID in (7036, 7040, 7045) // service state/start type/new service (System log if collected)
   | where EventData has_any ("<sensor service name>", "<sensor driver name>")),
 (DeviceEvents | where Timestamp > ago(7d) and ActionType in ("TamperingAttempt", "AntivirusDisabled"))
| project TimeGenerated = coalesce(TimeGenerated, Timestamp), Computer = coalesce(Computer, DeviceName),
          EventID, ActionType, Account, InitiatingProcessCommandLine
```

**SPL**
```spl
index=wineventlog (EventCode=7036 OR EventCode=7040 OR EventCode=1102 OR EventCode=4719)
    ("<sensor service name>" OR "<sensor driver name>") earliest=-7d
| append [ search index=edr (event_type="sensor_uninstall" OR event_type="tamper*") earliest=-7d ]
| table _time host user EventCode Message event_type
| sort - _time
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
  AND ((event.code IN ("7036", "7040") AND message LIKE "*<sensor service name>*")
       OR process.command_line RLIKE ".*(sc(\\.exe)? (stop|config|delete)|fltmc(\\.exe)? unload|[Uu]ninstall).*")
| KEEP @timestamp, host.name, user.name, event.code, process.command_line
| SORT @timestamp DESC
```
Correlate hits with the host's `last_seen`: if the sensor went silent within 1 h after one of these events,
treat it as a potential defense-evasion incident.

## 4. Policy mode by group

**KQL (Defender: AV mode from TVM secure config, where available)**
```kql
DeviceTvmSecureConfigurationAssessment
| where ConfigurationId in ("scid-2010", "scid-2011", "scid-91")   // validate IDs in DeviceTvmSecureConfigurationAssessmentKB
| summarize compliant = countif(IsCompliant == 1), total = count() by ConfigurationId
```

**SPL / ES|QL:** most EDR consoles expose policy mode only in the sensor export or API. Ask for the export
with columns `policy_group, prevention_mode, tamper_protection` and summarize with
`stats count BY policy_group, prevention_mode` (SPL) or `STATS COUNT(*) BY policy_group, prevention_mode` (ES|QL).
