# Vectra Investigations SQL: essentials and ready queries

Source: the SQL reference shipped with the official MCP server
(`src/vectra_mcp_server/resources/sql_reference.md`, checked 2026-12) and https://apidocs.vectra.ai/.
Requires a Vectra Pro license. In MCP, call `get_investigation_sql_reference` and
`get_investigation_schema(data_source=network|m365|cloudtrail|azurecp)` before writing a query, because column names
differ between tenants and releases.

## Rules
- One `SELECT` only. No `JOIN`, `WITH`, subqueries, comments, DML. Only `UNION` allowed: `network.ntlm._all` with `network.kerberos._all`.
- Always `WHERE timestamp ...` and `LIMIT`. Default window 14 days; the tenant caps the searchable range.
- Tables use `<source>.<stream>._all`: `network.{beacon,dce_rpc,dhcp,dns,http,isession,kerberos,ldap,match,ntlm,radius,rdp,smb_files,smb_mapping,ssh,ssl,x509}._all`,
  `m365.{active_directory,exchange,general,sharepoint,directory_audits,signins}._all`, `aws.cloudtrail._all`, `azurecp.{operations,flowlogs}._all`.
- Nested fields with dots (`id.orig_h`, `id.resp_h`, `status.error_code`). IP ranges only with
  `contains('<cidr>', TRY_CAST(<col> AS IPADDRESS))`. Single quotes for literals and aliases in the MCP tool (one line).
- Through MCP `run_investigation` the query must be a **single line**; the multi-line forms below are for reading.

## Ready queries

1. **Top talkers to external IPs (7 d, exfil candidates)**
```sql
SELECT id.orig_h, id.resp_h, SUM(orig_bytes) AS sent, COUNT(*) AS sessions FROM network.isession._all
WHERE timestamp >= date_add('day', -7, now()) AND NOT contains('10.0.0.0/8', TRY_CAST(id.resp_h AS IPADDRESS))
AND NOT contains('172.16.0.0/12', TRY_CAST(id.resp_h AS IPADDRESS)) AND NOT contains('192.168.0.0/16', TRY_CAST(id.resp_h AS IPADDRESS))
GROUP BY id.orig_h, id.resp_h ORDER BY sent DESC LIMIT 50
```
2. **Beacon records for one host**
```sql
SELECT timestamp, beacon_uid, orig_hostname, id.orig_h, id.resp_h FROM network.beacon._all
WHERE timestamp >= date_add('day', -3, now()) AND id.orig_h = '10.1.2.3' ORDER BY timestamp DESC LIMIT 200
```
3. **Hosts resolving a suspicious domain (scope)**
```sql
SELECT id.orig_h, COUNT(*) AS hits, MIN(timestamp) AS first_seen FROM network.dns._all
WHERE timestamp >= date_add('day', -14, now()) AND query LIKE '%evil-example.com' GROUP BY id.orig_h ORDER BY hits DESC LIMIT 100
```
4. **Long TXT queries (DNS tunnelling, T1071.004)**
```sql
SELECT id.orig_h, query, AVG(LENGTH(query)) AS avg_len, COUNT(*) AS c FROM network.dns._all
WHERE qtype_name = 'TXT' AND timestamp >= date_add('day', -1, now()) GROUP BY id.orig_h, query ORDER BY avg_len DESC LIMIT 100
```
5. **TLS to a server name / weak ciphers**
```sql
SELECT id.orig_h, server_name, cipher, COUNT(*) AS c FROM network.ssl._all
WHERE timestamp >= date_add('day', -7, now()) AND server_name LIKE '%example.org' GROUP BY id.orig_h, server_name, cipher ORDER BY c DESC LIMIT 100
```
6. **Kerberoasting: many TGS requests per client (T1558.003)**
```sql
SELECT id.orig_h, client, COUNT(DISTINCT service) AS services FROM network.kerberos._all
WHERE request_type = 'TGS' AND timestamp >= date_add('day', -1, now()) GROUP BY id.orig_h, client ORDER BY services DESC LIMIT 50
```
7. **Failed NTLM + Kerberos per source (spray / brute force, T1110)**
```sql
SELECT 'NTLM' AS proto, orig_hostname, username, COUNT(*) AS c FROM network.ntlm._all WHERE success = FALSE AND timestamp >= date_add('day', -1, now()) GROUP BY orig_hostname, username
UNION
SELECT 'Kerberos' AS proto, orig_hostname, client AS username, COUNT(*) AS c FROM network.kerberos._all WHERE success = FALSE AND timestamp >= date_add('day', -1, now()) GROUP BY orig_hostname, client
ORDER BY c DESC LIMIT 100
```
8. **Admin-share / remote exec over SMB (T1021.002)**
```sql
SELECT id.orig_h, id.resp_h, path, name, action, COUNT(*) AS c FROM network.smb_files._all
WHERE timestamp >= date_add('day', -2, now()) AND (path LIKE '%ADMIN$%' OR path LIKE '%C$%') GROUP BY id.orig_h, id.resp_h, path, name, action ORDER BY c DESC LIMIT 100
```
9. **Port scan: many rejected connections (T1046)**
```sql
SELECT id.orig_h, COUNT(DISTINCT id.resp_p) AS ports, COUNT(DISTINCT id.resp_h) AS targets FROM network.isession._all
WHERE conn_state IN ('S0', 'REJ') AND timestamp >= date_add('hour', -6, now()) GROUP BY id.orig_h ORDER BY ports DESC LIMIT 50
```
10. **Suricata signature hits (network.match)**
```sql
SELECT alert.signature_id, alert.signature, COUNT(*) AS hits FROM network.match._all
WHERE timestamp > date_add('hour', -48, now()) GROUP BY alert.signature_id, alert.signature ORDER BY hits DESC LIMIT 100
```
11. **Successful M365 sign-ins for a user (country and app)**
```sql
SELECT creation_time, user_principal_name, ip_address, location.country_or_region, app_display_name FROM m365.signins._all
WHERE status.error_code = 0 AND lower(user_principal_name) = 'user@example.com' AND timestamp >= date_add('day', -7, now()) ORDER BY creation_time DESC LIMIT 200
```
12. **AWS console logins and key creation for a principal**
```sql
SELECT timestamp, event_name, source_ip_address, user_identity.arn FROM aws.cloudtrail._all
WHERE event_name IN ('ConsoleLogin', 'CreateAccessKey', 'AttachUserPolicy') AND timestamp >= date_add('day', -7, now()) ORDER BY timestamp DESC LIMIT 200
```

Columns in queries 11–12 follow the MCP schema resources (`schema_m365.md`, `schema_cloudtrail.md`); confirm
`location.country_or_region`, `app_display_name` and `user_identity.arn` with `get_investigation_schema` (`TODO-verify` per tenant).

## REST filters (no SQL)
`GET /api/v3.4/detections/?state=active&detection_category=...&last_timestamp_gte=<ISO>&src_ip=...&ordering=-last_timestamp`
`GET /api/v3.4/entities/?type=host&is_prioritized=true&ordering=-urgency_score`
