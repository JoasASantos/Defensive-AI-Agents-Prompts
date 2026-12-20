# BeyondTrust query cookbook

BeyondTrust products have **no query language** over their APIs: Password Safe and PRA endpoints take simple
filters (account, system, user, status, time window) and the analysis is done client-side or in the SIEM.
Run with the MCP gateway (describe the question; tool names `TODO-verify`), or with
`python3 scripts/beyondtrust_api.py <subcommand>`, then filter the JSON with `jq`.

| # | Question | API / script call | Then |
|---|---|---|---|
| 1 | Who checked out or connected with privileged account X? | `ps-sessions` | `jq '.[] | select(.ManagedAccountName=="X")'` |
| 2 | Active sessions right now (containment candidates) | `ps-sessions --status <active status code>` (`TODO-verify` code) | list `SessionID`, `UserID`, `AssetName` |
| 3 | Pending / active release requests (unexpected approvals) | `ps-requests --status active --queue app` | compare `Reason` and `RequestorName` with change tickets |
| 4 | Off-hours checkouts | `ps-sessions` | `select(.StartTime` hour outside 07–19 local`)` |
| 5 | BeyondInsight admin changes (roles, groups, Smart Rules, API registrations) | `ps-user-audits --since 7d --section "<section>"` | group by `ActionType`, `UserName` |
| 6 | Logins to BeyondInsight from new IPs | `ps-user-audits --since 30d --action-type "<Login>"` (`TODO-verify` value) | distinct `IPAddress` per `UserName` |
| 7 | Quarantined or inactive BeyondInsight users | `ps-users --include-inactive` | `select(.IsQuarantined==true or .IsActive==false)` |
| 8 | Accounts that rotated recently / failed to change | `ps-accounts --type system` | `LastChangeDate`, `ChangeState`, `IsChanging` |
| 9 | PRA sessions in the last 24 h | `pra-sessions --since 24h` | list `lsid`, rep, jump item, start/end |
| 10 | What did a PRA session do (commands, file transfers) | `pra-session <lsid>` | read `session_events` |
| 11 | PRA Vault credential use | `pra-vault-activity --since 7d` | group by account and user |
| 12 | Who is granted PRA Vault account N directly | `pra-vault-account-users <N>` | group-policy grants are not included |
| 13 | Identity detections (ITDR) | `insights-detections` (params `TODO-verify`) | map to ATT&CK, pivot to Password Safe |

## SIEM equivalents (BeyondInsight / PRA syslog ingested)
Field and sourcetype names depend on the add-on or connector: `TODO-verify` against your schema.

Splunk:
```spl
index=pam sourcetype=beyondtrust* ("session" OR "checkout") user="jdoe"
| stats count min(_time) as first max(_time) as last values(dest) as targets by user, account
```
```spl
index=pam sourcetype=beyondtrust* (action="*role*" OR action="*group*" OR action="*api registration*")
| table _time user action src object
```
Microsoft Sentinel (CEF via `CommonSecurityLog`):
```kql
CommonSecurityLog
| where DeviceVendor has "BeyondTrust"
| summarize events=count(), targets=make_set(DestinationHostName, 20) by SourceUserName, Activity, bin(TimeGenerated, 1h)
| order by events desc
```
