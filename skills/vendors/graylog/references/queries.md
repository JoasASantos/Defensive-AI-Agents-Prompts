# Graylog query pack (Graylog search syntax)

Field names assume the **Graylog Information Model (GIM)** as produced by Illuminate content packs
(`event_code`, `user_name`, `source_ip`, …). Raw Winlogbeat/Sidecar inputs may use `winlogbeat_*` or
`event_id` instead: check with `list_fields` first. Time range is set outside the query.

## Windows / Active Directory
1. **Failed logons for one user**
   ```
   event_code:4625 AND user_name:jdoe
   ```
2. **Password spray: failures from one IP** (then aggregate by `user_name`, count distinct ≥ 10)
   ```
   event_code:4625 AND source_ip:203.0.113.7
   ```
3. **Successful logon after failures (RDP / network)**
   ```
   event_code:4624 AND (vendor_logon_type:10 OR vendor_logon_type:3) AND user_name:jdoe
   ```
4. **Privileged group membership changes**
   ```
   event_code:(4728 OR 4732 OR 4756) AND (group_name:"Domain Admins" OR group_name:"Enterprise Admins" OR group_name:Administrators)
   ```
5. **Security log cleared / audit policy changed**
   ```
   event_code:(1102 OR 4719)
   ```
6. **New service or scheduled task**
   ```
   event_code:(7045 OR 4697 OR 4698)
   ```
7. **Encoded PowerShell (Sysmon EID 1 / 4688)**
   ```
   (event_code:1 OR event_code:4688) AND process_command_line:/.*-[eE][nN][cC].*/
   ```
   Regex on long fields is slow: narrow the stream and time range first.

## Linux / network / web
8. **SSH brute force**
   ```
   application_name:sshd AND message:"Failed password"
   ```
9. **Outbound traffic to a suspicious IP (firewall stream)**
   ```
   destination_ip:198.51.100.23 AND event_outcome:success
   ```
10. **Web errors and scanners from one client**
    ```
    source_ip:203.0.113.7 AND http_response_code:[400 TO 599]
    ```
11. **Scanner user agents**
    ```
    user_agent:(*sqlmap* OR *nikto* OR *nuclei* OR *masscan*)
    ```
12. **DNS queries to a domain and subdomains**
    ```
    query_request:*.evil-example.com OR query_request:evil-example.com
    ```

## Aggregation recipes (`aggregate_messages` / `/api/search/aggregate`)
- Top source IPs for failed logons: query `event_code:4625`, group by `source_ip`, metric `count`.
- Distinct users per IP (spray): query `event_code:4625`, group by `source_ip`, metric `card` on
  `user_name` (TODO-verify that cardinality is available in the scripting API metrics; documented functions
  are average, count, latest, max, min, percentile, stdDev, sum, sumOfSquares, variance).
- Hourly volume: group by `timestamp` with `timeunit: 1h`.
