# Sumo Logic query cookbook

Replace `_sourceCategory` values with your own (check with `listPartitions` / `listCustomFields` or
`* | count by _sourceCategory` over 15 min). Field names assume JSON logs or FERs; adjust `parse`/`json` lines.

1. **What sources exist (inventory, last hour)**
```
* | count by _sourceCategory, _index | sort by _count desc
```

2. **Ingestion health for a source (silence check)**
```
_sourceCategory=<cat> | timeslice 15m | count by _timeslice, _sourceHost | transpose row _timeslice column _sourceHost
```

3. **Windows encoded PowerShell (Sysmon EID 1 / 4688)**
```
_sourceCategory=*windows* ("EventID\":1" OR "4688") powershell
| json field=_raw "EventData.CommandLine" as cmd nodrop
| where cmd matches /(?i)\s-(e|en|enc|encodedcommand)\s/
| count by _sourceHost, cmd
```

4. **Office spawning a shell**
```
_sourceCategory=*sysmon* "EventID\":1"
| json field=_raw "EventData.ParentImage" as parent, "EventData.Image" as image, "EventData.CommandLine" as cmd
| where parent matches /(?i)\\(winword|excel|powerpnt|outlook)\.exe$/ and image matches /(?i)\\(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe$/
| fields _messageTime, _sourceHost, parent, image, cmd
```

5. **Brute force: failed logons by source and user**
```
_sourceCategory=*windows* "4625"
| json field=_raw "EventData.TargetUserName" as user, "EventData.IpAddress" as src
| count by src, user | where _count > 20 | sort by _count desc
```

6. **Password spray: one source, many users**
```
_sourceCategory=*windows* "4625"
| json field=_raw "EventData.TargetUserName" as user, "EventData.IpAddress" as src
| count_distinct(user) as users by src | where users > 10 | sort by users desc
```

7. **Okta / IdP: sign-ins from new countries for a user**
```
_sourceCategory=*okta* "user.session.start"
| json field=_raw "actor.alternateId" as user, "client.ipAddress" as ip, "outcome.result" as result
| where user = "<user@domain>" | geoip ip | count by country_name, ip, result
```

8. **AWS CloudTrail: console logins without MFA**
```
_sourceCategory=*cloudtrail* ConsoleLogin
| json field=_raw "userIdentity.arn" as arn, "additionalEventData.MFAUsed" as mfa, "sourceIPAddress" as ip
| where mfa = "No" | count by arn, ip
```

9. **CloudTrail: access key created or IAM policy changed**
```
_sourceCategory=*cloudtrail* (CreateAccessKey OR AttachUserPolicy OR PutUserPolicy OR CreateLoginProfile)
| json field=_raw "eventName", "userIdentity.arn" as actor, "requestParameters.userName" as target
| count by eventName, actor, target
```

10. **Traffic to an IOC (firewall/proxy)**
```
_sourceCategory=*firewall* OR _sourceCategory=*proxy* "<ioc>"
| count by _sourceCategory, _sourceHost
```

11. **Beaconing candidates (regular hourly connections)**
```
_sourceCategory=*firewall*
| parse "src=* " as src | parse "dst=* " as dst
| timeslice 1h | count by _timeslice, src, dst
| count as active_hours by src, dst | where active_hours >= 20 | sort by active_hours desc
```

12. **Large outbound transfers**
```
_sourceCategory=*firewall* | parse "src=* " as src | parse "dst=* " as dst | parse "sentbyte=* " as bytes
| sum(bytes) as bytes_out by src, dst | where bytes_out > 1000000000 | sort by bytes_out desc
```

13. **Cloud SIEM records for an entity** (record index name `TODO-verify` in your org; commonly `sec_record_*`)
```
_index=sec_record_* device_hostname="<host>" | count by metadata_deviceEventId, _sourceCategory
```

14. **Dashboard panel: Insights created per day by severity** (via API data, or Cloud SIEM audit index if enabled `TODO-verify`)

## Cloud SIEM Insight / Signal search DSL (API `q=` and MCP filters)
- Open Insights: `status:in("new","inprogress")`
- High severity on an entity: `severity:"HIGH" entity.value:"ws-0142"`
- Created in a window: `created:2026-12-19T00:00:00+00:00..2026-12-20T00:00:00+00:00`
- Signals of a rule: `ruleId:"MATCH-S00123"`
Terms separated by spaces (or `+` in the URL) are ANDed; `OR` must be uppercase.
