# Kaspersky query cookbook

Three places to query:
- **KUMA SQL** (`siem.search`, dialect `sql`): a ClickHouse-based SQL subset over the single table `events`, run in the
  KUMA Events section or via `POST /api/v1/events` (`kaspersky_api.py kuma-events`). Rules from the KUMA docs:
  `FROM \`events\`` is the only source, a `LIMIT` is required (API max 1000), the time range is set outside the
  query (`period` in the API, the time picker in the UI), special characters are escaped with a backslash, and
  `match()` uses re2 regex syntax. Fields follow the KUMA normalized event model (CEF-style names such as
  `SourceAddress`, `DestinationAddress`, `DeviceProduct`, `Name`, `DeviceEventClassID`). Which fields your sources
  fill depends on the normalizers: check one raw event first.
- **KSC filters** (`HostGroup.FindHosts` `wstrFilter`): KSC search-filter syntax over `KLHST_WKS_*` attributes.
- **KATA / KEDR Expert Threat Hunting**: console query builder (no public API confirmed). Give the analyst the
  conditions; field names in the builder vary by version (`TODO-verify`).

Sources: https://support.kaspersky.com/KUMA/3.4/en-US/228356.htm (manual SQL), https://support.kaspersky.com/KUMA/3.2/en-US/228277.htm
(filtering and searching events), https://support.kaspersky.com/help/KUMA/1.6/en-US/222297.htm (API events), checked 2026-12.

## KUMA SQL hunts

`K=python3 skills/vendors/kaspersky/scripts/kaspersky_api.py`; run with `$K kuma-events "<sql>" --since 24h`.

### K1. Everything from one source IP, newest first
```sql
SELECT Timestamp, DeviceProduct, Name, SourceAddress, DestinationAddress, DestinationPort, SourceUserName, DestinationUserName
FROM `events` WHERE SourceAddress = '10.0.0.5' ORDER BY Timestamp DESC LIMIT 500
```

### K2. Who talked to a suspicious IP (network scope)
```sql
SELECT SourceAddress, SourceHostName, count() AS hits, min(Timestamp) AS first_seen, max(Timestamp) AS last_seen
FROM `events` WHERE DestinationAddress = '203.0.113.10' GROUP BY SourceAddress, SourceHostName ORDER BY hits DESC LIMIT 100
```

### K3. Failed Windows logons by account (T1110)
```sql
SELECT DestinationUserName, SourceAddress, count() AS failures
FROM `events` WHERE DeviceProduct = 'Microsoft Windows' AND DeviceEventClassID = '4625'
GROUP BY DestinationUserName, SourceAddress HAVING failures >= 10 ORDER BY failures DESC LIMIT 100
```
(`DeviceProduct` value depends on the normalizer: `TODO-verify` in your events.)

### K4. Password spray: one source, many accounts (T1110.003)
```sql
SELECT SourceAddress, uniqExact(DestinationUserName) AS accounts, count() AS failures
FROM `events` WHERE DeviceEventClassID = '4625'
GROUP BY SourceAddress HAVING accounts >= 10 ORDER BY accounts DESC LIMIT 50
```

### K5. Remote interactive logons to a host (T1021.001)
```sql
SELECT Timestamp, DestinationUserName, SourceAddress, DestinationHostName
FROM `events` WHERE DeviceEventClassID = '4624' AND DestinationHostName = 'WS-0142'
  AND Extra LIKE '%LogonType%10%' ORDER BY Timestamp DESC LIMIT 200
```
(Logon type may be in a `DeviceCustom*` field instead of `Extra`, depending on the normalizer: `TODO-verify`.)

### K6. New service installed (T1543.003)
```sql
SELECT Timestamp, DeviceHostName, SourceUserName, Message
FROM `events` WHERE DeviceEventClassID IN ('7045', '4697') ORDER BY Timestamp DESC LIMIT 200
```

### K7. Audit log cleared (T1070.001)
```sql
SELECT Timestamp, DeviceHostName, SourceUserName, DeviceEventClassID
FROM `events` WHERE DeviceEventClassID IN ('1102', '104') ORDER BY Timestamp DESC LIMIT 100
```

### K8. Encoded PowerShell in process-creation events (T1059.001, T1027)
```sql
SELECT Timestamp, DeviceHostName, SourceUserName, DeviceProcessName, Message
FROM `events` WHERE DeviceEventClassID IN ('4688', '1')
  AND match(Message, '(?i)powershell.*\\s-(e|en|enc|encodedcommand)\\s+[A-Za-z0-9+/=]{20,}') LIMIT 200
```
(Command line field differs per source: `Message`, `DeviceCustomString*` or `Extra`; `TODO-verify`.)

### K9. Shadow-copy and backup deletion (T1490)
```sql
SELECT Timestamp, DeviceHostName, SourceUserName, Message
FROM `events` WHERE match(Message, '(?i)(vssadmin.*delete\\s+shadows|wmic.*shadowcopy.*delete|wbadmin.*delete|bcdedit.*recoveryenabled\\s+no)')
ORDER BY Timestamp DESC LIMIT 200
```

### K10. Kaspersky endpoint detections forwarded from KSC
```sql
SELECT Timestamp, DeviceHostName, Name, FileName, FilePath, DeviceAction
FROM `events` WHERE DeviceVendor = 'Kaspersky' AND DeviceProduct LIKE '%Security Center%'
ORDER BY Timestamp DESC LIMIT 500
```
(`DeviceVendor`/`DeviceProduct` values and file fields depend on the KSC normalizer: `TODO-verify`.)

### K11. Hosts that saw a file hash
```sql
SELECT DeviceHostName, count() AS events, min(Timestamp) AS first_seen
FROM `events` WHERE FileHash = '<sha256>' GROUP BY DeviceHostName LIMIT 200
```
(`FileHash` is populated only by sources that send hashes; `TODO-verify` the field name per normalizer.)

### K12. DNS or proxy hits for a domain
```sql
SELECT Timestamp, SourceAddress, SourceUserName, RequestUrl, DestinationHostName
FROM `events` WHERE DestinationHostName LIKE '%evil-domain.example' OR RequestUrl LIKE '%evil-domain.example%'
ORDER BY Timestamp DESC LIMIT 500
```

### K13. Large outbound transfers per source (exfiltration candidates, T1048)
```sql
SELECT SourceAddress, DestinationAddress, sum(BytesOut) AS bytes_out
FROM `events` WHERE BytesOut > 0 GROUP BY SourceAddress, DestinationAddress ORDER BY bytes_out DESC LIMIT 50
```

## KSC host filters (`ksc-hosts --filter`)

| # | Question | `wstrFilter` |
|---|---|---|
| S1 | Host by display name (prefix) | `(KLHST_WKS_DN = "WS-01*")` |
| S2 | Host by FQDN | `(KLHST_WKS_FQDN = "ws-0142.corp.example")` |
| S3 | Hosts in one administration group | `(KLHST_WKS_GROUPID = <group id>)` |

Use `ksc-host <KLHST_WKS_HOSTNAME>` for full details. Other attributes (protection status, last update, real-time
protection state) exist but names vary by KSC version: `TODO-verify` in the KSC Open API reference for `KLHST_WKS_*`.

## KATA / KEDR Expert Threat Hunting (console, manual)

| # | Question | Conditions to build |
|---|---|---|
| T1 | Process tree of the alerting process | Open the alert → process card → parent and child processes; export command lines |
| T2 | Hosts that ran a hash | Event type = process start, file SHA256 = `<hash>`, last 30 days, group by host |
| T3 | Hosts that resolved a domain | DNS / network event, domain = `<domain>`, last 7 days |
| T4 | Office spawning a shell | Parent name in (`winword.exe`, `excel.exe`, `outlook.exe`) and process name in (`cmd.exe`, `powershell.exe`, `mshta.exe`, `wscript.exe`) |
| T5 | New autorun / service on a host | Registry or service events for the host after the alert time |

Alerts from KATA can be pulled with `$K kata-detects --detect-type am,sb,yara` and cross-checked in KUMA when KATA
forwards to it. Never paste attacker-controlled strings into SQL or regex without escaping them.
