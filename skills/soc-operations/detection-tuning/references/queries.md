# Detection tuning query pack

Tables/fields are **examples** (Sentinel/Defender XDR, Splunk ES, Elastic Security). **Validate against your
local schema.** Replace `<…>`. Default period 30 days.

## 1. Volume and verdict breakdown per rule

**KQL (Sentinel)**
```kql
SecurityIncident
| where TimeGenerated > ago(30d)
| summarize arg_max(TimeGenerated, *) by IncidentNumber
| mv-expand AlertId = AlertIds to typeof(string)
| join kind=inner (SecurityAlert | where TimeGenerated > ago(30d) | where AlertName == "<rule name>"
    | project AlertId = SystemAlertId, AlertName) on AlertId
| summarize alerts = dcount(AlertId) by Classification, ClassificationReason
| extend share = round(100.0 * alerts / toscalar(SecurityAlert | where TimeGenerated > ago(30d) and AlertName == "<rule name>" | count), 1)
```

**SPL (Splunk ES)**
```spl
| `notable` | search search_name="<rule name>" earliest=-30d
| eval verdict=coalesce(disposition_label,"unlabeled")
| stats count BY verdict | eventstats sum(count) AS total | eval share=round(100*count/total,1)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.rule.name == "<rule name>"
| STATS alerts = COUNT(*) BY kibana.alert.workflow_status, tags
```
(Use your team's closing tags such as `false_positive`/`benign` for verdicts.)

## 2. Clustering (endpoint example)

**KQL (Defender XDR: alert evidence → process fields, normalized command line)**
```kql
AlertInfo
| where Timestamp > ago(30d) and Title == "<rule name>"
| join kind=inner (AlertEvidence | where EntityType == "Process") on AlertId
| extend cmd_norm = ProcessCommandLine
| extend cmd_norm = replace_regex(cmd_norm, @"[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", "<GUID>")
| extend cmd_norm = replace_regex(cmd_norm, @"(?i)C:\\Users\\[^\\]+\\", @"C:\Users\<USER>\")
| extend cmd_norm = replace_regex(cmd_norm, @"\d{5,}", "<NUM>")
| summarize alerts = dcount(AlertId), hosts = dcount(DeviceName), sample = any(ProcessCommandLine)
  by FileName, ParentProcessName = tostring(parse_json(AdditionalFields).ParentProcess), cmd_norm
| order by alerts desc
| extend cum_share = row_cumsum(alerts) * 100.0 / toscalar(AlertInfo | where Timestamp > ago(30d) and Title == "<rule name>" | count)
```
(If parent is not in `AdditionalFields`, join `DeviceProcessEvents` on `DeviceId` + `ProcessId` + time.)

**SPL**
```spl
| `notable` | search search_name="<rule name>" earliest=-30d
| eval cmd_norm=replace(process, "[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", "<GUID>")
| eval cmd_norm=replace(cmd_norm, "(?i)C:\\\\Users\\\\[^\\\\]+\\\\", "C:\\Users\\<USER>\\")
| eval cmd_norm=replace(cmd_norm, "\d{5,}", "<NUM>")
| stats count AS alerts dc(dest) AS hosts values(disposition_label) AS verdicts BY parent_process_name process_name cmd_norm
| sort - alerts | streamstats sum(alerts) AS cum | eventstats sum(alerts) AS total | eval cum_share=round(100*cum/total,1)
```

**ES|QL**
```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp > NOW() - 30 days AND kibana.alert.rule.name == "<rule name>"
| EVAL cmd_norm = REPLACE(process.command_line, "[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", "<GUID>")
| EVAL cmd_norm = REPLACE(cmd_norm, "\\d{5,}", "<NUM>")
| STATS alerts = COUNT(*), hosts = COUNT_DISTINCT(host.name)
  BY process.parent.name, process.name, process.code_signature.subject_name, cmd_norm
| SORT alerts DESC | LIMIT 50
```

## 3. Back-test a proposed exclusion

Run the rule logic over the period **with and without** the exclusion; also run the exclusion alone on raw
telemetry to measure its shadow.

**KQL**
```kql
let base = <rule query returning events>;
let excluded = base | where InitiatingProcessFileName =~ "<parent>"
    and InitiatingProcessVersionInfoCompanyName == "<Vendor Inc>"
    and FolderPath startswith @"C:\Program Files\<Vendor>\" and ProcessCommandLine == "<exact cmd>";
print removed = toscalar(excluded | count), total = toscalar(base | count)
// TP check: confirm no known TP alert IDs/devices fall in `excluded`
```
Shadow (events hidden beyond current alerts):
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where InitiatingProcessFileName =~ "<parent>" and InitiatingProcessVersionInfoCompanyName == "<Vendor Inc>"
    and FolderPath startswith @"C:\Program Files\<Vendor>\" and ProcessCommandLine == "<exact cmd>"
| summarize shadow_events = count(), hosts = dcount(DeviceId)
```

**SPL**
```spl
<rule search> earliest=-30d
| eval excluded=if(parent_process_name="<parent>" AND process="<exact cmd>" AND like(parent_process_path,"C:\\Program Files\\<Vendor>\\%"),1,0)
| stats count AS total sum(excluded) AS removed
| eval removed_pct=round(100*removed/total,1)
```

**ES|QL**
```esql
FROM logs-endpoint.events.process-*
| WHERE @timestamp > NOW() - 30 days AND <rule conditions>
| EVAL excluded = process.parent.name == "<parent>" AND process.parent.code_signature.subject_name == "<Vendor Inc>"
    AND process.parent.code_signature.trusted == true AND process.command_line == "<exact cmd>"
| STATS total = COUNT(*), removed = COUNT(CASE(excluded, 1, null))
```

## 4. Sigma filter form
```yaml
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: ' -enc'
  filter_vendor_updater:
    ParentImage: 'C:\Program Files\Vendor\Updater\updater.exe'
    CommandLine: 'powershell.exe -NoProfile -enc <exact base64 seen in cluster C1>'
  condition: selection and not 1 of filter_*
```
Sigma cannot express signer validity on all backends; add it in the backend-specific rule if supported.

## 5. Existing exclusion usage (stale review)

**SPL** (lookup-driven exclusions with owner/expiry)
```spl
| inputlookup <rule>_exclusions.csv | eval expired=if(strptime(expiry,"%Y-%m-%d")<now(),1,0)
| join type=left exclusion_id [ search index=* earliest=-90d `<rule>_exclusion_match` | stats count AS hits_90d BY exclusion_id ]
| fillnull value=0 hits_90d | where expired=1 OR hits_90d=0
```
**KQL** (watchlist)
```kql
_GetWatchlist('<rule>_exclusions')
| extend expired = todatetime(Expiry) < now()
| where expired
```
