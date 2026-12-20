# Google Workspace query cookbook

## Reports API (`activities.list`)
`GET /admin/reports/v1/activity/users/{userKey|all}/applications/{app}` with `startTime`, `endTime`,
`eventName`, `actorIpAddress`, `filters` (`param==value`, `param<>value`, comma = AND), `maxResults`, `pageToken`.
Script form: `google_workspace_api.py activity <app> [--user] [--event] [--ip] [--filters] [--since]`.
Event and parameter names: https://developers.google.com/workspace/admin/reports/v1/appendix/activity/ (per app;
check before use).

| # | Question | Call |
|---|---|---|
| 1 | Failed logins for a user | `activity login --user jdoe@example.com --event login_failure --since 24h` |
| 2 | Spray from one IP | `activity login --event login_failure --ip 203.0.113.7 --since 6h` → count distinct `actor.email` |
| 3 | Google-flagged suspicious logins | `activity login --event suspicious_login --since 7d` |
| 4 | Logins with a non-standard challenge | `activity login --event login_challenge --since 24h` → inspect `login_challenge_method` |
| 5 | 2SV disabled | `activity user_accounts --event 2sv_disable --since 30d` |
| 6 | Admin role grants | `activity admin --event ASSIGN_ROLE --since 30d` (also `GRANT_ADMIN_PRIVILEGE`) |
| 7 | OAuth grants with mail scope | `activity token --event authorize --since 7d` → filter `scope` contains `mail.google.com` client-side |
| 8 | Bulk Drive downloads by one user | `activity drive --event download --user jdoe@example.com --since 24h` → count per hour |
| 9 | Files made public or link-shared | `activity drive --event change_document_visibility --filters "visibility==people_with_link" --since 7d` (`TODO-verify` filter value) |
| 10 | External ACL changes | `activity drive --event change_user_access --since 7d` → `target_domain` not yours |
| 11 | SAML sign-ins to third-party apps | `activity saml --user jdoe@example.com --since 7d` |
| 12 | Gmail events for a message | `activity gmail --since 24h --filters "message_info.subject==..."` (`TODO-verify` filter paths for gmail) |
| 13 | Alert Center: alerts in 7 days | `alerts --since 7d` (`filter=createTime >= "<ts>"`) |
| 14 | Alert Center: only suspicious logins | `alerts --filter 'type="Suspicious login"'` (`TODO-verify` type strings) |

## BigQuery export (if Workspace logs are exported)
```sql
-- 15. Password spray: one IP, many users (BigQuery activity export)
SELECT ip_address, COUNT(DISTINCT email) AS users, COUNT(*) AS attempts
FROM `project.dataset.activity`
WHERE record_type = 'login' AND login.login_type IS NOT NULL
  AND event_name = 'login_failure' AND time_usec > UNIX_MICROS(TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY))
GROUP BY ip_address HAVING users > 10 ORDER BY users DESC
```
Column names depend on the export schema (`TODO-verify` against your dataset).

## SIEM (Google Workspace logs in Splunk / Sentinel)
Splunk (Google Workspace add-on): `sourcetype="gws:reports:login" event.name="login_failure" | stats dc(actor.email) as users by ipAddress | where users>10` (`TODO-verify` sourcetype for your add-on version).
