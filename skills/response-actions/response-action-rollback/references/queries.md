# Response-action rollback: inventory, hit-count and re-detection queries

> **Validate field names** against your schema. The audit index name (`response_actions` below) and fields
> follow `references/action-record.md` §4; if records live only as case comments, use `case.search` with
> the text `"record_type": "response_action"` instead. Replace `<INDICATOR>`, `<HOST>`, `<USER>`, `<T_RB>`
> (rollback time, UTC).

## 1. Active temporary actions and their expiry

**KQL (custom table, e.g., `ResponseActions_CL`)**
```kql
ResponseActions_CL
| summarize arg_max(TimeGenerated, *) by request_id_s
| where status_s == "active"
| extend expires_at = todatetime(expires_at_t)
| extend state = case(isnull(expires_at), "no_expiry", expires_at < now(), "expired", expires_at < now() + 3d, "expiring_soon", "active")
| project request_id_s, capability_s, target_value_s, incident_ref_s, executed_at_t, expires_at, state, approver_s
| order by expires_at asc
```

**SPL**
```spl
index=response_actions record_type=response_action
| stats latest(status) as status latest(expires_at) as expires_at latest(capability) as capability
        latest(target.value) as target latest(incident_ref) as incident by request_id
| where status="active"
| eval exp=strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ")
| eval state=case(isnull(exp),"no_expiry", exp<now(),"expired", exp<now()+259200,"expiring_soon", true(),"active")
| sort exp
```

**ES|QL** (query a "latest record per request_id" index, e.g., built with an Elastic latest transform
`response_actions_latest`, unique key `request_id`, sort `@timestamp`)
```esql
FROM response_actions_latest
| WHERE record_type == "response_action" AND status == "active"
| EVAL state = CASE(expires_at IS NULL, "no_expiry", expires_at < NOW(), "expired", expires_at < NOW() + 3 days, "expiring_soon", "active")
| KEEP request_id, capability, target.value, incident_ref, executed_at, expires_at, state, approval.approver
| SORT expires_at ASC
```

## 2. Block hit counts, last 7 days (still being hit = threat still active)

**KQL**
```kql
union isfuzzy=true CommonSecurityLog, DeviceNetworkEvents, DnsEvents
| where TimeGenerated > ago(7d)
| where DestinationIP == "<INDICATOR>" or RemoteIP == "<INDICATOR>" or RemoteUrl has "<INDICATOR>" or Name =~ "<INDICATOR>"
| summarize Hits=count(), Sources=dcount(coalesce(SourceIP, DeviceName, ClientIP)) by Type, bin(TimeGenerated, 1d)
```

**SPL**
```spl
index=* ("<INDICATOR>") earliest=-7d (sourcetype=*firewall* OR sourcetype=*proxy* OR sourcetype=*dns* OR sourcetype=*edr*)
| stats count as hits dc(src) as sources by sourcetype, action
```

**ES|QL**
```esql
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
| WHERE destination.ip == "<INDICATOR>" OR destination.domain == "<INDICATOR>" OR dns.question.name == "<INDICATOR>" OR url.domain == "<INDICATOR>"
| STATS hits = COUNT(*), sources = COUNT_DISTINCT(source.ip) BY data_stream.dataset, event.action
```
For IP fields, an ES|QL comparison with a string literal may need `TO_IP("<INDICATOR>")`.

## 3. Re-detection on the target after rollback (1 h)

**KQL**
```kql
SecurityAlert
| where TimeGenerated > datetime(<T_RB>)
| where Entities has "<HOST>" or Entities has "<USER>"
| project TimeGenerated, AlertName, AlertSeverity, ProviderName
```

**SPL**
```spl
index=notable (dest="<HOST>" OR user="<USER>") earliest="<T_RB>"
| table _time, rule_name, urgency, dest, user
```

**ES|QL**
```esql
FROM .alerts-security.alerts-*
| WHERE @timestamp > TO_DATETIME("<T_RB>")
| WHERE host.name == "<HOST>" OR user.name == "<USER>"
| KEEP @timestamp, kibana.alert.rule.name, kibana.alert.severity, host.name, user.name
```
