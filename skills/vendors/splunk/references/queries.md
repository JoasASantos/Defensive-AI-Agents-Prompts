# Splunk SPL cookbook

Dialect: **SPL**. Prefer `tstats` over CIM-accelerated data models (fast, normalized); fall back to raw
`index=... sourcetype=...` searches when the data model is not populated. Check field names with
`| fieldsummary` or `| tstats count from datamodel=<DM> by <field>` before relying on them.
Replace `<...>` placeholders. Always pass `earliest`/`latest`.

## SPL essentials

| Need | SPL |
|---|---|
| Time range | `earliest=-24h latest=now` (or the API/MCP time arguments) |
| Fast aggregate on data model | `| tstats summariesonly=t count from datamodel=Authentication where Authentication.action=failure by Authentication.src` |
| Strip data model prefix | `| rename "Authentication.*" as *` or `` `drop_dm_object_name(Authentication)` `` (ES macro) |
| Stats | `stats count dc(dest) as hosts values(user) as users min(_time) as first max(_time) as last by src` |
| Time buckets | `timechart span=1h count by action` / `bin _time span=1h` |
| Rare | `rare limit=20 process_name` |
| Lookup | `| lookup asset_lookup_by_str asset as dest OUTPUT priority bunit` |
| Subsearch (keep small) | `[ search ... | fields src ]` |
| Human time | `| convert ctime(first) ctime(last)` or `eval t=strftime(_time,"%FT%TZ")` |
| Limit | end with `| head 100` or a `stats` |

## Ready queries

1. **ES notables / findings, last 24 h by rule and urgency**
```spl
`notable` | search NOT status_label IN ("Closed","Resolved")
| stats count values(urgency) as urgency latest(_time) as last by rule_name security_domain
| sort - count
```

2. **Risk-based alerting: top risk objects (7 d)**
```spl
index=risk earliest=-7d
| stats sum(risk_score) as risk dc(source) as detections values(annotations.mitre_attack.mitre_technique_id) as techniques by risk_object risk_object_type
| where detections >= 3 OR risk >= 100
| sort - risk
```

3. **Password spray (many users from one source)**
```spl
| tstats summariesonly=t count dc(Authentication.user) as users values(Authentication.user) as sample
  from datamodel=Authentication where Authentication.action=failure by Authentication.src Authentication.app
| rename "Authentication.*" as *
| where users >= 10 | sort - users
```

4. **Brute force followed by success**
```spl
| tstats summariesonly=t count(eval('Authentication.action'="failure")) as fails count(eval('Authentication.action'="success")) as ok
  from datamodel=Authentication by Authentication.user Authentication.src _time span=1h
| rename "Authentication.*" as * | where fails >= 10 AND ok > 0
```

5. **Process tree around a host/time (Endpoint data model)**
```spl
| tstats summariesonly=t values(Processes.process) as cmd values(Processes.parent_process) as parent_cmd
  from datamodel=Endpoint.Processes where Processes.dest="<host>" earliest=<epoch-3600> latest=<epoch+14400>
  by _time Processes.parent_process_name Processes.process_name Processes.process_id Processes.parent_process_id Processes.user
| rename "Processes.*" as * | sort _time
```

6. **Encoded PowerShell across the fleet**
```spl
| tstats summariesonly=t count dc(Processes.dest) as hosts values(Processes.dest) as dests
  from datamodel=Endpoint.Processes where Processes.process_name IN ("powershell.exe","pwsh.exe")
  (Processes.process="* -enc*" OR Processes.process="* -e *" OR Processes.process="*-EncodedCommand*")
  by Processes.parent_process_name Processes.user
| rename "Processes.*" as * | sort - hosts
```

7. **Office or browser spawning a shell**
```spl
| tstats summariesonly=t count values(Processes.process) as cmd from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","chrome.exe","msedge.exe")
  Processes.process_name IN ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe","regsvr32.exe")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name
| rename "Processes.*" as *
```

8. **IOC sweep (IP / domain) across network, web and DNS**
```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last from datamodel=Network_Traffic
  where All_Traffic.dest IN ("<ioc1>","<ioc2>") by All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| rename "All_Traffic.*" as * | eval source_dm="Network_Traffic"
| append [| tstats summariesonly=t count min(_time) as first max(_time) as last from datamodel=Web
  where Web.url IN ("*<ioc1>*","*<ioc2>*") by Web.src Web.url | rename "Web.*" as * | eval source_dm="Web"]
| append [| tstats summariesonly=t count min(_time) as first max(_time) as last from datamodel=Network_Resolution
  where DNS.query IN ("<ioc1>","*.<ioc1>") by DNS.src DNS.query | rename "DNS.*" as * | eval source_dm="DNS"]
| convert ctime(first) ctime(last)
```

9. **Beaconing candidates (regular intervals)**
```spl
| tstats summariesonly=t count from datamodel=Network_Traffic where All_Traffic.dest_port IN (80,443)
  by All_Traffic.src All_Traffic.dest _time span=1m
| rename "All_Traffic.*" as *
| streamstats current=f last(_time) as prev by src dest | eval delta=prev-_time
| stats count avg(delta) as avg_delta stdev(delta) as sd by src dest
| where count > 50 AND sd < (avg_delta * 0.1)
```

10. **Rare destinations contacted by few hosts (30 d)**
```spl
| tstats summariesonly=t dc(All_Traffic.src) as hosts values(All_Traffic.src) as srcs from datamodel=Network_Traffic
  where earliest=-30d All_Traffic.action=allowed by All_Traffic.dest
| rename "All_Traffic.*" as * | where hosts <= 2
```

11. **New local admin / group membership changes (Windows)**
```spl
index=wineventlog EventCode IN (4728,4732,4756) earliest=-7d
| stats count values(MemberName) as members by Group_Name src_user dest | sort - count
```

12. **Log source health: silent sourcetypes**
```spl
| tstats latest(_time) as last where index=* earliest=-3d by index sourcetype
| eval lag_h=round((now()-last)/3600,1) | where lag_h > 6 | sort - lag_h
```

13. **Correlation search inventory (detection coverage)**
```spl
| rest /servicesNS/-/-/saved/searches splunk_server=local count=0
| search action.correlationsearch.enabled=1
| table title disabled cron_schedule action.correlationsearch.annotations eai:acl.app
```

14. **SOC metrics: notable volume and MTTR by urgency (dashboard tile)**
```spl
`notable` earliest=-30d
| eval closed=if(status_label IN ("Closed","Resolved"),1,0)
| stats count sum(closed) as closed avg(eval(if(closed=1, status_end - _time, null()))) as mttr_s by urgency
| eval mttr_h=round(mttr_s/3600,1)
```
(`status_end` availability depends on ES version: `TODO-verify` in your instance; incident review audit
`index=_audit` or `` `incident_review` `` macro gives status-change times.)

15. **Cloud: risky AWS API calls (CloudTrail)**
```spl
index=aws sourcetype=aws:cloudtrail earliest=-24h
  eventName IN (CreateAccessKey, AttachUserPolicy, PutUserPolicy, CreateLoginProfile, UpdateAssumeRolePolicy, StopLogging, DeleteTrail, PutBucketPolicy)
| stats count values(eventName) as actions values(sourceIPAddress) as ips by userIdentity.arn
```

Dashboards: Dashboard Studio JSON (`dashboards/dashboard-as-code` owns layout); each panel is one of these
searches with `| timechart` or `| stats`.
