# Cisco Secure Firewall + Umbrella query cookbook

Three places to ask questions:
- **FMC REST / MCP** for configuration: which rule matches, what an object contains, what is pending deployment.
  The FMC has no query language; you filter with REST parameters (`filter=`, `expanded=true`) or the MCP tools'
  indicator arguments.
- **The SIEM** for FTD connection, intrusion (Snort), file and malware events (eStreamer, syslog or Security
  Analytics and Logging). FTD syslog uses message IDs `430002`/`430003` (connection start/end), `430001` (intrusion),
  `430004`/`430005` (file/malware). Field names depend on the SIEM parser; examples below give KQL and SPL.
- **Umbrella Reporting API** for DNS, proxy and cloud-firewall activity (REST parameters, no query language).

Check field names against your parser and tenant before use. Set the time range on the search, not in the query
where the platform allows it.

## A. FMC configuration (MCP / API)

| # | Question | MCP tool | API / script |
|---|---|---|---|
| A1 | Which access rules match this IP or FQDN (any policy)? | `search_access_rules` (indicator, optional policy filter) | `fmc-find-rules 203.0.113.10` (literal match only) |
| A2 | Which rules apply to this firewall (device / HA / cluster)? | `find_rules_for_target` | `fmc-devices` → `accessPolicy`, then `fmc-rules <policy_id>` |
| A3 | Which rules reference a user, realm group or SGT? | `search_access_rules` (identity indicator) | `fmc-rules <policy_id>` and filter `users` / `sourceSecurityGroupTags` |
| A4 | Which object already contains this address (CIDR containment)? | `search_objects` (fmc-rest) | `fmc-objects networks --filter nameOrValue:10.1.2.0` (`TODO-verify`) |
| A5 | Where is this object used (safe to change?) | `find_object_usage` (fmc-rest) | manual: FMC UI → Object → "Find usage" |
| A6 | What is in the SOC block dynamic object? | — | `GET .../object/dynamicobjects/{id}/mappings` |
| A7 | Which devices have undeployed changes? | `get_deployment_status` (fmc-rest) | `fmc-pending` |
| A8 | Is logging enabled on the rule that allowed the flow? | `search_access_rules` → rule detail | `fmc-rules` → `logBegin`, `logEnd`, `sendEventsToFMC` |

## B. FTD events in the SIEM

### B1. All connections to/from an IP, last 24 h (KQL, Sentinel CommonSecurityLog)
```kql
CommonSecurityLog
| where TimeGenerated > ago(24h) and DeviceVendor == "Cisco" and DeviceProduct has_any ("Firepower", "FTD")
| where SourceIP == "203.0.113.10" or DestinationIP == "203.0.113.10"
| project TimeGenerated, DeviceName, SourceIP, SourcePort, DestinationIP, DestinationPort, Protocol,
          DeviceAction, Activity, SourceUserName, ApplicationProtocol
```

### B2. Same in SPL (Splunk, Cisco Security Cloud / eStreamer add-on)
```spl
index=firewall sourcetype IN ("cisco:ftd:syslog","cisco:estreamer:data") (src_ip="203.0.113.10" OR dest_ip="203.0.113.10")
| table _time host src_ip src_port dest_ip dest_port transport action rule_name user app
```

### B3. Which rule allowed outbound traffic to a suspicious destination (SPL)
```spl
index=firewall sourcetype="cisco:ftd:syslog" dest_ip="198.51.100.7" action=allowed
| stats count min(_time) as first max(_time) as last values(src_ip) as sources by rule_name, access_control_policy
```

### B4. Intrusion events by signature and target, last 7 days (SPL)
```spl
index=firewall sourcetype IN ("cisco:ftd:syslog","cisco:estreamer:data") (message_id=430001 OR event_type="IntrusionEvent")
| stats count values(src_ip) as attackers by signature, dest_ip, priority | sort - count
```

### B5. Blocked-then-allowed pattern (policy gap) from one source (KQL)
```kql
CommonSecurityLog
| where TimeGenerated > ago(24h) and DeviceProduct has "Firepower" and SourceIP == "10.20.30.40"
| summarize actions=make_set(DeviceAction), dests=dcount(DestinationIP) by bin(TimeGenerated, 10m)
| where actions has "Block" and actions has "Allow"
```

### B6. Large outbound transfers (exfiltration candidates, T1048)
```spl
index=firewall sourcetype="cisco:estreamer:data" event_type="ConnectionEvent" NOT dest_ip IN ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")
| stats sum(bytes_out) as out by src_ip, dest_ip | where out > 500000000 | sort - out
```

### B7. File / malware events with SHA-256 (T1105)
```spl
index=firewall sourcetype="cisco:estreamer:data" event_type IN ("FileEvent","MalwareEvent")
| table _time src_ip dest_ip file_name file_sha256 disposition action
```
(`TODO-verify` field names for your add-on version.)

## C. Umbrella Reporting (API / script)

| # | Question | Script | Notes |
|---|---|---|---|
| C1 | Who resolved this domain in the last 7 days, and was it blocked? | `umbrella-dns --domains evil.example --since -7days` | Group by `identities[].label`, `verdict` |
| C2 | All blocked DNS for one identity | `umbrella-dns --identityids <id> --verdict blocked` | Identity ID from a previous result |
| C3 | Which URLs on this domain did users reach through SWG? | `umbrella-proxy --domains evil.example` | SIG/SWG only |
| C4 | Cloud firewall hits from one identity | `umbrella-firewall --identityids <id>` | |
| C5 | Is this domain already in a destination list? | `umbrella-lists`, then `umbrella-list <id>` | Secure Access MCP: `search_domain_across_lists` |
| C6 | Umbrella categorization / security category of a domain | `umbrella-domain evil.example` | Tier E: public domains only |
| C7 | Security-threat DNS events, last 24 h | `umbrella-dns --threats <name>` or `umbrella-activity --verdict blocked` | `TODO-verify` threat filter values |

Never paste attacker-controlled strings into SIEM regexes unescaped. Defang indicators in human-readable output.
