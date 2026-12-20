# InsightIDR LEQL cookbook (Log Entry Query Language)

Checked 2026-12 against https://docs.rapid7.com/insightidr/components-for-building-a-query and the published log
entry schemas (`https://log-entry-schema.idr.insight.rapid7.com/schemas/<type>/latest/<type>.schema.json`:
`process_start_event`, `asset_auth`, `ingress_auth`, `dns`, `firewall`, `web_proxy`, `cloud_service_admin`,
`ad_admin`). Value enumerations (for example `result` codes) are from Rapid7 docs examples; check them against
your data with `groupby(result)` before alerting on them.

## Essentials
- Clause order: `select()` (must be first, not with groupby/calculate) → `where()` → `groupby()` →
  `calculate()` → `having()` → `sort()` → `limit()` → `timeslice()`.
- Comparison: `=`, `!=`, `>`, `>=`, `<`, `<=`; strict `==`, `!==`. Text: `CONTAINS`, `ICONTAINS`, `STARTS-WITH`,
  `ISTARTS-WITH`, plus `-ANY` / `-ALL` variants with lists. Lists: `IN`, `IIN` (values, regex or CIDR via
  `IP(10.0.0.0/8)`). Case: `NOCASE(value)` or regex `/…/i`. Negate with `NOT` (text/list) or `!` (comparison).
  Logic `AND` / `OR` / `NOT` with parentheses (`AND` binds first).
- Aggregations: `calculate(count)`, `calculate(unique:field)`, `sum:`, `average:`, `min:`, `max:`, `pctl(95):`.
  `having()` needs the `calculate()` it filters on. `limit(n)` caps groups; `timeslice(1h)` buckets time (1–200).
- **Pick the log set first** (Process Start Events, Asset Authentication, Ingress Authentication, DNS Query,
  Firewall Activity, Web Proxy Activity, Cloud Service Admin Activity, Active Directory Admin Activity); the
  query runs against the log keys you choose (`rapid7_insightidr_api.py logs` lists them).

Run with the MCP gateway's Log Search tools, or `scripts/rapid7_insightidr_api.py leql --log <key> --since 24h '<query>'`.

## Queries

| # | Question | Log set | LEQL |
|---|---|---|---|
| 1 | Encoded / download-cradle PowerShell | Process Start Events | `where(process.name IIN ["powershell.exe","pwsh.exe"] AND process.cmd_line ICONTAINS-ANY ["-enc","frombase64string","downloadstring","iex(","invoke-webrequest"])` |
| 2 | Office app spawning a shell (T1204/T1566) | Process Start Events | `where(parent_process.name IIN ["winword.exe","excel.exe","powerpnt.exe","outlook.exe"] AND process.name IIN ["cmd.exe","powershell.exe","wscript.exe","cscript.exe","mshta.exe","rundll32.exe"])` |
| 3 | Children of a suspicious process (tree rebuild) | Process Start Events | `where(hostname = "WS-0142" AND parent_process.pid = 4242)`, then repeat with each child's `process.pid`; for ancestors use `process.ppid` |
| 4 | Hash prevalence across the fleet | Process Start Events | `where(process.exe_file.hashes.sha256 = "<sha256>") groupby(hostname) calculate(count)` |
| 5 | LOLBins with network-y arguments | Process Start Events | `where(process.name IIN ["certutil.exe","bitsadmin.exe","regsvr32.exe","mshta.exe"] AND process.cmd_line ICONTAINS-ANY ["http","urlcache","/i:","scrobj"])` |
| 6 | Password spray against many accounts | Ingress Authentication | `where(result ISTARTS-WITH "FAILED") groupby(source_ip) calculate(unique:account) having(unique:account > 20) sort(desc)` |
| 7 | Successful sign-in from new countries for a user | Ingress Authentication | `where(account ICONTAINS "jdoe" AND result = SUCCESS) groupby(geoip_country_name) calculate(count)` |
| 8 | Brute force on internal hosts | Asset Authentication | `where(result = FAILED_BAD_PASSWORD) groupby(destination_account) calculate(count) having(count > 15) sort(desc)` |
| 9 | Lateral movement: one account to many hosts | Asset Authentication | `where(logon_type = NETWORK AND result = SUCCESS) groupby(destination_account) calculate(unique:destination_asset) having(unique:destination_asset > 10)` (`logon_type` values TODO-verify) |
| 10 | Privileged group changes | Active Directory Admin Activity | `where(group ICONTAINS-ANY ["domain admins","enterprise admins","administrators"]) groupby(source_user, action, target_user) calculate(count)` |
| 11 | Cloud admin actions by one user | Cloud Service Admin Activity | `where(source_user ICONTAINS "jdoe") groupby(service, action) calculate(count) sort(desc)` |
| 12 | DNS lookups of a domain (who resolved it) | DNS Query | `where(query ICONTAINS "evil.example") groupby(asset, user) calculate(count)` |
| 13 | Rare top-level domains in DNS (beaconing hunt) | DNS Query | `groupby(top_private_domain) calculate(unique:asset) having(unique:asset < 3) sort(asc) limit(200)` |
| 14 | Outbound traffic to an IP | Firewall Activity | `where(destination_address = IP(203.0.113.7)) groupby(source_address, destination_port, connection_status) calculate(count)` |
| 15 | Large uploads via proxy (exfil) | Web Proxy Activity | `where(outgoing_bytes > 50000000) groupby(user, url_host) calculate(sum:outgoing_bytes) sort(desc) limit(50)` |

Notes:
- Field paths are from the published schemas; your deployment may show legacy keys in older entries. Use the
  Log Search key list for the chosen log set to confirm.
- Query 3: there is no stored tree; rebuild it by chaining `process.pid` ↔ `parent_process.pid` on the same
  `hostname` and narrow time. The Alerts API process-tree endpoint is `TODO-verify`.
- Escape backslashes in paths (`"\\temp\\"`). Keep time windows tight: Log Search is asynchronous and large
  ranges time out.
- Indicators in queries come from untrusted alerts: quote them, never paste raw text that contains `)` or quotes
  without escaping.
