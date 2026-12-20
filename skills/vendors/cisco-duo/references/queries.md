# Cisco Duo query pack

Duo has no query language. Native "queries" are **parameter sets** on the Admin API log endpoints
(`scripts/cisco_duo_api.py` flags shown). Multiple values of one parameter are OR'ed; different parameters are AND'ed.
Time is required (`--since` → `mintime`/`maxtime` in ms). Values below are copied from the Admin API docs
(https://duo.com/docs/adminapi, checked 2026-12).

## Native (Admin API v2 authentication log)

| # | Question | Parameters |
|---|---|---|
| D1 | Everything for one user, last 7 d | `auth-logs --since 7d --users <user_id>` |
| D2 | Fraud reports (password known to attacker) | `auth-logs --since 24h --results fraud` (also `--reasons user_marked_fraud`) |
| D3 | MFA fatigue candidates (denied pushes) | `auth-logs --since 24h --results denied --factors duo_push --reasons user_cancelled --reasons no_response` then count per user per 10 min |
| D4 | Bypass-code logins | `auth-logs --since 7d --factors bypass_code` (and `--reasons bypass_user`) |
| D5 | Unenrolled users let through | `auth-logs --since 7d --reasons allow_unenrolled_user` |
| D6 | Anonymous IP / location blocks | `auth-logs --since 7d --reasons anonymous_ip --reasons location_restricted` |
| D7 | New enrollments (device registration) | `auth-logs --since 7d --event-types enrollment` |
| D8 | Duo risk detections (Premier/Advantage) | `auth-logs --since 7d --detections "push harassment" --detections "novel asn" --detections "country code mismatch"` |
| D9 | One application (integration key) | `auth-logs --since 24h --applications <ikey>` |
| D10 | Trust Monitor anomalous auths | `trust-monitor --since 7d --type auth` |
| D11 | Trust Monitor bypass-status enabled | `trust-monitor --since 30d --type bypass_status_enabled` |
| D12 | Admin actions (bypass, status changes, admin logins) | `admin-logs --since 30d` then filter `action` (e.g. `bypass_create`, `user_update`, `admin_login`; check values in output) |
| D13 | Users currently in bypass status | `users --limit 5000` then filter `status == "bypass"` |
| D14 | Users holding bypass codes | `bypass-codes` (account-wide `GET /admin/v1/bypass_codes`) |

## Duo logs in a SIEM (validate field names against your parser)

Splunk (Duo Splunk Connector, sourcetype names vary; `TODO-verify`):
```spl
index=duo result=denied factor=duo_push earliest=-24h
| bin _time span=10m | stats count values(reason) as reasons by _time user.name
| where count>=5
```
```spl
index=duo (result=fraud OR reason=user_marked_fraud) earliest=-7d
| table _time user.name access_device.ip access_device.location.country application.name auth_device.name
```

Microsoft Sentinel (custom table from the Duo data connector; table name `TODO-verify`, e.g. `CiscoDuo_CL`):
```kql
CiscoDuo_CL
| where TimeGenerated > ago(24h) and result_s == "denied" and factor_s == "duo_push"
| summarize denies=count(), reasons=make_set(reason_s) by user_name_s, bin(TimeGenerated, 10m)
| where denies >= 5
```

Elastic (Filebeat/Elastic Agent `cisco_duo` integration, ECS fields):
```esql
FROM logs-cisco_duo.auth-*
| WHERE @timestamp > NOW() - 7 days AND cisco_duo.auth.factor == "bypass_code"
| STATS logins = COUNT(*) BY user.name, source.ip
```

Geo mismatch (any SIEM): access device country != auth device country within the same `txid`:
```spl
index=duo result=success | where 'access_device.location.country' != 'auth_device.location.country'
| table _time user.name access_device.ip access_device.location.country auth_device.location.country
```
