# ExtraHop RevealX query cookbook

Three ways to ask questions:
- **Detection search** (`search_detections` / `POST /detections/search`): JSON filters on `types`, `categories`,
  `status`, `risk_score_min`, `assignee`, `ticket_id`, time `from`/`until`.
- **Record search** (`search_records` / `POST /records/search`): `types` (`~flow`, `~http`, `~ssl_open`,
  `~dns_request`, `~rdp_open`, `~ldap_request`, `~cifs`, `~wsman`...), JSON `filter`
  (`{field, operator, operand}` or `{operator: and|or|not, rules: [...]}`), optional `aggregations.fields`.
- **EQL** (ExtraHop Query Language; *not* Elastic EQL) in the Records UI or `POST /search/eql/records`: field
  predicates such as `userAgent ~ "curl"`, `serverPort in (3389, 5985)`, pipes like `| limit 100`. Get the syntax
  and schema from the MCP (`get_eql_syntax`, `get_eql_schema`, `get_eql_fieldvalues`) before writing queries.

Rules (from ExtraHop's tested guidance): `operand` is always a string; use an `or` of `=` rules for value lists;
filter every record query (subject IP, port, host) and keep windows short; record queries are limited to about one
per 10 s; field names are record-type specific (check `get_eql_schema`). Records need RevealX 360 Premium
Investigation or an Enterprise recordstore. Times are ms since epoch or negative relative (`-24h`).

## Detections

| # | Question | Body (`POST /detections/search` / `search_detections`) |
|---|---|---|
| D1 | Open high-risk detections, last 24 h | `{"from": -86400000, "until": 0, "filter": {"risk_score_min": 60, "status": [".none", "new", "in_progress"]}, "limit": 200}` |
| D2 | Detections recommended for triage (console) | `{"from": -604800000, "filter": {"recommended": true}}` |
| D3 | Unassigned detections | `{"from": -86400000, "filter": {"assignee": [".none"]}}` |
| D4 | Everything about one device (as participant) | `get_device` → then `search_detections` and filter client-side on `participants[].object_id` (`TODO-verify` server-side participant filter) |
| D5 | Detections linked to a ticket | `{"filter": {"ticket_id": ["INC-1234"]}}` |
| D6 | One detection with activity timeline and related | `get_detection` (`include_activity_log`), `GET /detections/{id}/related` |

## Records (JSON filter)

### R1. All flows between two hosts, last 24 h (`ndr.flows`)
```json
{"types": ["~flow"], "from": -86400000, "until": 0, "limit": 1000,
 "filter": {"operator": "and", "rules": [
   {"field": "senderAddr", "operator": "=", "operand": "10.1.2.3"},
   {"field": "receiverAddr", "operator": "=", "operand": "198.51.100.7"}]}}
```

### R2. Who talked to a suspicious external IP (scope), grouped by internal sender
```json
{"types": ["~flow"], "from": -604800000, "limit": 1000,
 "filter": {"field": "receiverAddr", "operator": "=", "operand": "198.51.100.7"},
 "aggregations": {"fields": ["senderAddr", "receiverPort"]}}
```

### R3. Inbound remote-management sessions to a host (lateral movement, T1021)
```json
{"types": ["~flow"], "from": -604800000, "limit": 1000,
 "filter": {"operator": "and", "rules": [
   {"field": "receiverAddr", "operator": "=", "operand": "10.1.2.3"},
   {"operator": "or", "rules": [
     {"field": "receiverPort", "operator": "=", "operand": "22"},
     {"field": "receiverPort", "operator": "=", "operand": "3389"},
     {"field": "receiverPort", "operator": "=", "operand": "5985"},
     {"field": "receiverPort", "operator": "=", "operand": "5986"}]}]},
 "aggregations": {"fields": ["senderAddr", "receiverPort"]}}
```

### R4. TLS sessions to a domain by SNI, grouped by client (C2 / exfil destination)
```json
{"types": ["~ssl_open"], "from": -604800000, "limit": 1000,
 "filter": {"field": "host", "operator": "=", "operand": "evil.example"},
 "aggregations": {"fields": ["clientAddr"]}}
```

### R5. HTTP from scripting / attack tool user agents (T1059, T1071.001)
```json
{"types": ["~http"], "from": -86400000, "limit": 500,
 "filter": {"operator": "or", "rules": [
   {"field": "userAgent", "operator": "=", "operand": "python-requests/2.31.0"},
   {"field": "userAgent", "operator": "=", "operand": "Go-http-client/1.1"}]}}
```
(Exact-match rules; use EQL `~` for substring matches.)

### R6. Flows the sensor marked suspicious
```json
{"types": ["~flow"], "from": -86400000, "limit": 500,
 "filter": {"field": "ex.isSuspicious", "operator": "=", "operand": "true"}}
```

## EQL (UI Records search or `POST /search/eql/records`)

| # | Question | EQL |
|---|---|---|
| E1 | Cleartext passwords / basic auth over HTTP (T1552) | `hasUnencryptedPasswordField = true` and separately `hasUnencryptedBasicAuth = true` |
| E2 | Self-signed certificates on outbound TLS | `certificateIsSelfSigned = true` |
| E3 | Tool user agents, substring | `userAgent ~ "curl"` (repeat for `wget`, `python`, `Nmap`) |
| E4 | WinRM / RDP to sensitive servers | `serverPort in (3389, 5985, 5986)` (then narrow by `serverAddr`) |
| E5 | Known-bad JA4 fingerprint | `ja4Fingerprint = "<ja4>"` |
| E6 | Uncommon external destinations from one host | `senderAddr = "10.1.2.3" and ex.isUncommonDest = true` (`TODO-verify` boolean syntax) |

## Metrics and packets

- **Metric query** (`execute_metric_query`, `POST /metrics/total`): byte/packet volume per device for exfiltration
  baselines; look up metric names with `search_metric_catalog` first.
- **PCAP** (`download_pcap` / `GET /packets/search`): always scope with `ip1`/`ip2`/`port1` or `bpf` and a short
  window (`from=-10m`), `limit_bytes` ≤ 100MB. Treat the file as sensitive evidence.

Never paste attacker-controlled strings into EQL or filters without escaping quotes. Defang indicators in
human-readable output.
