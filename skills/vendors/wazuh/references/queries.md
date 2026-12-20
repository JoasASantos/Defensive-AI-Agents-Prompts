# Wazuh query cookbook (DQL, OpenSearch Query DSL, manager API)

Targets Wazuh **4.x** (`wazuh-alerts-4.x-*`, time field `timestamp`). On 5.x, check index names and WCS field
names with `GET _cat/indices/wazuh*` and `GET <index>/_mapping` first. Replace `<…>`. Times are UTC.
DQL runs in the dashboard (*Threat Hunting* / *Discover*); Query DSL runs against the indexer `_search` API
(or `scripts/wazuh_api.py search --dsl`).

### Q1. High-severity alerts in the last 24 h, stacked by rule (Query DSL)
```json
POST wazuh-alerts-4.x-*/_search
{ "size": 0,
  "query": { "bool": { "filter": [
    { "range": { "timestamp": { "gte": "now-24h" } } },
    { "range": { "rule.level": { "gte": 12 } } } ] } },
  "aggs": { "rules": { "terms": { "field": "rule.id", "size": 50 },
    "aggs": { "desc": { "terms": { "field": "rule.description", "size": 1 } },
              "agents": { "cardinality": { "field": "agent.id" } } } } } }
```

### Q2. Everything on one agent around an alert (DQL)
```
agent.name : "<agent>" and rule.level >= 5
```
Time picker: alert time −24 h / +4 h. Add `and not rule.groups : "syscheck"` to remove FIM noise.

### Q3. SSH / Windows brute force by source IP (Query DSL)
```json
POST wazuh-alerts-4.x-*/_search
{ "size": 0,
  "query": { "bool": { "filter": [
    { "range": { "timestamp": { "gte": "now-24h" } } },
    { "terms": { "rule.groups": ["authentication_failed", "authentication_failures"] } } ] } },
  "aggs": { "src": { "terms": { "field": "data.srcip", "size": 50, "min_doc_count": 20 },
    "aggs": { "users": { "cardinality": { "field": "data.dstuser" } },
              "agents": { "terms": { "field": "agent.name", "size": 10 } } } } } }
```
Windows failed logons (4625) carry the source in `data.win.eventdata.ipAddress` and the user in `data.win.eventdata.targetUserName`.

### Q4. Success after failures from the same IP (DQL, run per suspicious IP)
```
data.srcip : "<ip>" and rule.groups : "authentication_success"
```
Windows: `data.win.system.eventID : "4624" and data.win.eventdata.ipAddress : "<ip>"`.

### Q5. Sysmon process creation chain on a host (Query DSL)
```json
POST wazuh-alerts-4.x-*,wazuh-archives-4.x-*/_search
{ "size": 200, "sort": [{ "timestamp": "asc" }],
  "query": { "bool": { "filter": [
    { "term": { "agent.name": "<agent>" } },
    { "term": { "data.win.system.eventID": "1" } },
    { "terms": { "data.win.eventdata.parentProcessGuid": ["<processGuid>"] } } ] } },
  "_source": ["timestamp", "data.win.eventdata.image", "data.win.eventdata.commandLine",
              "data.win.eventdata.processGuid", "data.win.eventdata.parentImage", "data.win.eventdata.user",
              "data.win.eventdata.hashes"] }
```
Iterate with the child `processGuid` values (descendants) or query `processGuid == <parentProcessGuid>` (ancestors).
Sysmon EID 1 events only reach the index if a rule alerts on them or archives are enabled.

### Q6. Encoded PowerShell / LOLBins (DQL)
```
data.win.system.eventID : "1" and data.win.eventdata.commandLine : (*-enc* or *-EncodedCommand* or *FromBase64String* or *DownloadString*)
```
```
data.win.eventdata.originalFileName : ("certutil.exe" or "mshta.exe" or "regsvr32.exe" or "rundll32.exe" or "bitsadmin.exe")
```

### Q7. FIM changes on sensitive paths (DQL)
```
rule.groups : "syscheck" and syscheck.path : (/etc/passwd or /etc/shadow or /etc/sudoers* or /root/.ssh/* or *\\System32\\drivers\\etc\\hosts)
```
Fields: `syscheck.event` (added, modified, deleted), `syscheck.sha256_after`, `syscheck.uname_after`, `syscheck.audit.process.name` (who-data).

### Q8. File hash prevalence across agents (Query DSL)
```json
POST wazuh-alerts-4.x-*/_search
{ "size": 0,
  "query": { "bool": { "filter": [ { "range": { "timestamp": { "gte": "now-30d" } } } ],
    "should": [ { "term": { "syscheck.sha256_after": "<sha256>" } },
                { "wildcard": { "data.win.eventdata.hashes": "*SHA256=<SHA256_UPPER>*" } } ],
    "minimum_should_match": 1 } },
  "aggs": { "agents": { "terms": { "field": "agent.name", "size": 100 } } } }
```

### Q9. New local users or admin group changes (DQL)
```
rule.groups : ("adduser" or "addgroup") or data.win.system.eventID : ("4720" or "4732" or "4728")
```

### Q10. Web attacks then 200 responses (DQL)
```
rule.groups : ("web" and "attack") and data.id : "200"
```
`data.id` holds the HTTP status for web access-log decoders (TODO-verify for your decoders).

### Q11. Critical and high vulnerabilities on an agent (Query DSL)
```json
POST wazuh-states-vulnerabilities-*/_search
{ "size": 100,
  "query": { "bool": { "filter": [
    { "term": { "agent.id": "<agent_id>" } },
    { "terms": { "vulnerability.severity": ["Critical", "High"] } } ] } },
  "_source": ["agent.name", "package.name", "package.version", "vulnerability.id",
              "vulnerability.severity", "vulnerability.score.base", "vulnerability.detected_at"] }
```

### Q12. Active agents that stopped reporting (manager API)
```
GET /agents?status=disconnected&select=id,name,ip,lastKeepAlive,os.name,group&sort=-lastKeepAlive&limit=500
```

### Q13. Listening ports and processes on an agent (manager API)
```
GET /syscollector/<agent_id>/ports?state=listening&select=local.ip,local.port,process,pid,protocol
GET /syscollector/<agent_id>/processes?select=pid,ppid,name,cmd,euser,start_time&limit=500
```
Inventory is a snapshot from the last syscollector scan (default interval 1 h), not live.

### Q14. Rules mapped to an ATT&CK technique (manager API)
```
GET /rules?mitre=T1110&select=id,level,description,groups&limit=500
```
Use with `attack-coverage-mapper`: list techniques with no rule of level ≥ 10.
