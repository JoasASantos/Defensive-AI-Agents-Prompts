# Timeline CSV schema and source mappings

The CSV is the machine-readable deliverable of `timeline-builder`. One row = one timestamped observation
(or one inference). Encoding UTF-8, RFC 4180 quoting, header row required, `,` separator, sorted by `ts_utc`
then `host`. Empty values are empty strings, not `null`/`N/A`.

## 1. Column specification

| # | Column | Type | Required | Description / allowed values |
|---|---|---|---|---|
| 1 | `timeline_id` | int | yes | Stable row number after sorting; referenced by the narrative and JSON (`rows`) |
| 2 | `ts_utc` | string | yes | ISO 8601 UTC with `Z`, max precision available, e.g. `2026-03-04T13:22:05.123456Z` |
| 3 | `ts_precision` | enum | yes | `day`, `s`, `ms`, `us`, `100ns` |
| 4 | `ts_type` | enum | yes | `created`, `modified`, `accessed`, `mft_changed`, `executed`, `first_executed`, `logon`, `logoff`, `network`, `registry_write`, `log_written`, `email_delivered`, `cloud_api`, `inferred` |
| 5 | `ts_original` | string | yes | Timestamp exactly as in the source |
| 6 | `ts_field` | string | yes | Source field name (`TimeCreated`, `SourceModified`, `LastRun`, `eventTime`, `_time`, `@timestamp`) |
| 7 | `source_tz` | string | yes | IANA zone or `UTC` of the original (`America/Sao_Paulo`), `unknown` if assumed |
| 8 | `skew_correction_s` | number | yes | Seconds added to reach `ts_utc` from the source's (TZ-converted) time; `0` if none |
| 9 | `ts_quality` | enum | yes | `good`, `degraded` (low precision, assumed TZ), `unreliable` (unexplained skew, user-modifiable time, suspected timestomp) |
| 10 | `ts_ambiguous` | bool | no | `true` for local times in a DST fall-back hour |
| 11 | `host` | string | yes* | Hostname (upper-case, short name); `cloud:<account/tenant>` for cloud rows |
| 12 | `host_ip` | string | no | |
| 13 | `user` | string | no | `DOMAIN\user`, UPN, or Linux user; `SYSTEM` etc. as-is |
| 14 | `logon_id` / `session_id` | string | no | Windows LogonId, Linux session, cloud session/access key id — key pivot field |
| 15 | `event_type` | enum | yes | `process_start`, `process_end`, `file_create`, `file_modify`, `file_delete`, `file_rename`, `file_access`, `registry_set`, `registry_delete`, `service_install`, `task_create`, `logon_success`, `logon_failure`, `account_change`, `group_change`, `network_conn`, `dns_query`, `http_request`, `email`, `cloud_api_call`, `log_cleared`, `time_change`, `av_detection`, `edr_alert`, `usb_connect`, `other` |
| 16 | `event_id` | string | no | Native ID (`4624`, `Sysmon 1`, `CloudTrail:CreateAccessKey`) |
| 17 | `description` | string | yes | Short factual description, no conclusions |
| 18 | `process_name` | string | no | |
| 19 | `process_pid` | string | no | |
| 20 | `process_cmdline` | string | no | Verbatim; secrets redacted as `[REDACTED:secret]` |
| 21 | `parent_name` / `parent_pid` | string | no | |
| 22 | `file_path` | string | no | Full path |
| 23 | `file_sha256` | string | no | Lower-case hex |
| 24 | `net_src_ip` / `net_src_port` | string | no | |
| 25 | `net_dst_ip` / `net_dst_port` | string | no | |
| 26 | `net_domain` / `net_url` | string | no | Raw (not defanged) — the CSV header comment marks it as live indicators |
| 27 | `bytes_out` / `bytes_in` | int | no | For exfil sizing |
| 28 | `label` | enum | yes | `known_bad`, `suspicious`, `inferred`, `context`, `noise` |
| 29 | `confidence` | enum | yes | `high`, `medium`, `low` for this row's interpretation |
| 30 | `attack_tactic` | string | no | `TA00xx`; multiple separated by `|` |
| 31 | `attack_technique` | string | no | `T1xxx[.xxx]`; only when supported by the row's evidence |
| 32 | `sources` | string | yes | `|`-separated source names after dedup (`EDR|SIEM|EvtxECmd`) |
| 33 | `evidence_ref` | string | yes | File + row/record number, event record ID, alert ID or query ref (`Security.evtx#EventRecordID=88123`) |
| 34 | `include_in_narrative` | bool | yes | |
| 35 | `analyst_note` | string | no | Assumptions, inference basis, uncertainty (`±10 min`) |

\* For cloud/identity rows without a host, use `cloud:<id>` or `idp:<tenant>`.

Recommended first line before the header (many tools accept a comment line; drop it if yours does not):
`# CONTAINS LIVE INDICATORS - do not click links. Case <id>. Generated <UTC ts>. Inputs listed in processing log.`

## 2. Per-source mapping cheat sheet

Field names below are the defaults of common open-source parsers and export formats. **Verify against the
actual header of your file**: parser versions change column names.

| Source (tool) | Timestamp column(s) → `ts_type` | Key mappings |
|---|---|---|
| EVTX via EvtxECmd CSV | `TimeCreated` → `log_written` (or semantic type by EID: 4624 → `logon`, 4688 → `process_start`) | `Computer`→host, `EventId`, `Channel`, `PayloadData1..6`, `ExecutableInfo`, `RecordNumber`→evidence_ref |
| Hayabusa CSV | `Timestamp` (check `--UTC` was used; default output is local time of the analysis machine) | `Computer`, `RuleTitle`, `Level`, `Details`, `MitreTactics/Tags` (hint only; verify) |
| Chainsaw hunt CSV/JSON | `timestamp` | `detections`, `Event.System.Computer`, rule name |
| MFTECmd `$MFT` CSV | `Created0x10`, `LastModified0x10`, `LastAccess0x10`, `LastRecordChange0x10` ($SI) and `Created0x30` … ($FN) → `created`/`modified`/`accessed`/`mft_changed` | `ParentPath`+`FileName`→file_path, `EntryNumber`, `SequenceNumber`; compare 0x10 vs 0x30 for timestomping |
| MFTECmd `$J` (UsnJrnl) CSV | `UpdateTimestamp` | `Name`, `UpdateReasons` (`FileCreate`, `RenameNewName`, `FileDelete`, `DataExtend`) → event_type |
| PECmd (Prefetch) CSV | `LastRun` + `PreviousRun0..6` → `executed`; `SourceCreated` ≈ `first_executed` (inferred, ±10 s) | `ExecutableName`, `RunCount`, `FilesLoaded` (path hints), `Volume0Serial` |
| AmcacheParser CSV | `FileKeyLastWriteTimestamp` → `registry_write` (not execution) | `FullPath`, `SHA1` (Amcache stores SHA-1 of the first 31.4 MB), `ProductName`, `Publisher` |
| AppCompatCacheParser CSV | `LastModifiedTimeUTC` → `modified` (file time, not execution) | `Path`, `CacheEntryPosition`, `Executed` (only meaningful on some OS versions) |
| RECmd / Registry Explorer batch | `LastWriteTimestamp` → `registry_write` | `HivePath`, `KeyPath`, `ValueName`, `ValueData` |
| LECmd (LNK) / JLECmd | `SourceCreated`/`SourceModified` (LNK itself), `TargetCreated/Modified/Accessed` | `LocalPath`, `NetworkPath`, `MachineID`, `VolumeSerialNumber`, `MacAddress` |
| SBECmd (ShellBags) | `LastWriteTime`, `FirstInteracted`, `LastInteracted` | `AbsolutePath` |
| SrumECmd | `Timestamp` (hourly-ish aggregation) → `network`/`executed` with `ts_precision=s` but semantic ±1 h | `ExeInfo`, `BytesSent`, `BytesReceived`, `UserName` |
| Plaso psort `l2tcsv` | `date`,`time`,`timezone` (psort `-z` setting!) | `MACB`, `source`, `sourcetype`, `type`, `host`, `desc`, `filename`, `inode` |
| Plaso psort `dynamic` / JSON-L | `datetime` (UTC if psort ran with default) + `timestamp_desc` → `ts_type` | `data_type`, `parser`, `display_name`, `message` |
| Linux `auth.log`/`secure` (RFC 3164) | `Mmm dd HH:MM:SS` local, no year | Host from header; `sshd[pid]`; infer year (see §3) |
| journald JSON (`journalctl -o json`) | `__REALTIME_TIMESTAMP` (µs epoch, UTC) | `_HOSTNAME`, `_COMM`, `_PID`, `_UID`, `MESSAGE` |
| auditd | `msg=audit(1709558525.123:4567)` epoch + event serial | `type=EXECVE/SYSCALL`, `auid` (original login user), `exe`, `comm`; join records on serial |
| UAC bodyfile / mactime | `atime|mtime|ctime|crtime` epoch | `name`, `inode`, `mode`, `uid` |
| Apache/Nginx combined log | `[04/Mar/2026:13:22:05 +0100]` → apply offset | client IP, method, URI, status, bytes, UA |
| IIS W3C | `date` + `time` (UTC by default) | `c-ip`, `cs-uri-stem`, `cs-uri-query`, `sc-status`, `cs(User-Agent)` |
| EDR export (generic) | event time field (`Timestamp`, `event.created` vs `@timestamp`) | Prefer sensor event time over cloud ingest time |
| AWS CloudTrail | `eventTime` (UTC) | `userIdentity.arn`, `accessKeyId`, `sourceIPAddress`, `eventName`, `requestParameters` |
| Azure Activity / Entra sign-in | `time` / `createdDateTime` (UTC) | `caller` / `userPrincipalName`, `ipAddress`, `operationName`, `correlationId` |
| GCP Audit | `timestamp` / `receiveTimestamp` | `protoPayload.authenticationInfo.principalEmail`, `methodName` |
| Firewall / proxy | device-specific; often local | src/dst/ports/bytes/action/URL/category |

## 3. Timestamp parsing rules

1. **Never guess silently.** Every assumption goes to `analyst_note` and the report's *Sources and time
   normalization* table.
2. **FILETIME** (100-ns intervals since 1601-01-01 UTC): keep 7-digit fractional seconds → `100ns`.
3. **Unix epoch**: detect unit by magnitude (10 digits = s, 13 = ms, 16 = µs, 19 = ns).
4. **Syslog without year**: take the year from the file's mtime or rotation name; if months go backwards
   (Dec → Jan) inside one file, increment the year at the rollover point.
5. **Local time with offset** (`+0200`): subtract offset; do not use the host TZ.
6. **Local time without offset**: convert with the host's IANA zone *for that date* (DST aware). If the
   zone is unknown, set `source_tz=unknown`, `ts_quality=degraded` and confirm using a pairing event.
7. **Excel damage**: values like `04/03/2026 13:22` (ambiguous D/M, seconds lost) → ask for the raw export.
8. **Plaso**: run `psort.py` with `--output_time_zone UTC` (or default UTC) and record the option used.
9. **Hayabusa**: use `--UTC` (or `-U`) or record that output is in the analysis workstation's local time.

## 4. Skew measurement worksheet

| Pair # | Event (reference source) | Ref ts (UTC) | Event (source under test) | Test ts (UTC after TZ) | Offset (s) |
|---|---|---|---|---|---|
| 1 | DC 4624 LogonId X | | Workstation 4624 / EDR logon | | |
| 2 | Firewall session start | | EDR network connect | | |
| 3 | DNS query | | Proxy request | | |

Median offset, spread (max − min). Spread > 5 s or < 3 pairs → do not apply correction automatically.
