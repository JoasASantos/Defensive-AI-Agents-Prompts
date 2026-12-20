# Microsoft Entra ID query cookbook

Two dialects: **Graph OData `$filter`** (live API, 30-day retention) and **KQL** for Microsoft Sentinel / Log
Analytics (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`, `AADRiskyUsers`,
`AADUserRiskEvents`). Check column names against your workspace schema before running.

## Graph `$filter` (use with `microsoft_graph_get` or the script `--filter`)

| # | Question | Endpoint + `$filter` |
|---|---|---|
| 1 | Sign-ins of a user | `/auditLogs/signIns` · `userPrincipalName eq 'jdoe@contoso.com' and createdDateTime ge 2026-12-19T00:00:00Z` |
| 2 | Bad-password failures | `/auditLogs/signIns` · `status/errorCode eq 50126 and createdDateTime ge ...` |
| 3 | Risky sign-ins | `/auditLogs/signIns` · `riskLevelDuringSignIn eq 'high'` (`TODO-verify` filter support for risk fields) |
| 4 | Sign-ins from an IP | `/auditLogs/signIns` · `ipAddress eq '203.0.113.7'` |
| 5 | Role assignments in audit | `/auditLogs/directoryAudits` · `activityDisplayName eq 'Add member to role'` |
| 6 | App consents | `/auditLogs/directoryAudits` · `activityDisplayName eq 'Consent to application'` |
| 7 | MFA method registered | `/auditLogs/directoryAudits` · `activityDisplayName eq 'User registered security info'` |
| 8 | New app secret/cert | `/auditLogs/directoryAudits` · `activityDisplayName eq 'Update application – Certificates and secrets management '` (note: Microsoft's string has an en dash and a trailing space; `TODO-verify`) |
| 9 | High-risk users | `/identityProtection/riskyUsers` · `riskLevel eq 'high' and riskState eq 'atRisk'` |
| 10 | Risk detections for a user | `/identityProtection/riskDetections` · `userId eq '<objectId>'` |

## KQL (Sentinel / Log Analytics)

```kql
// 11. Password spray: one IP, many users, mostly 50126
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "50126"
| summarize users=dcount(UserPrincipalName), attempts=count() by IPAddress
| where users >= 10 | order by users desc
```
```kql
// 12. Success after many failures (spray hit)
let fails = SigninLogs | where TimeGenerated > ago(1d) and ResultType in ("50126","50053") | summarize f=count() by UserPrincipalName, IPAddress;
SigninLogs | where TimeGenerated > ago(1d) and ResultType == "0"
| join kind=inner fails on UserPrincipalName, IPAddress | where f >= 5
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, f
```
```kql
// 13. MFA fatigue: repeated MFA denials/timeouts then success
SigninLogs
| where TimeGenerated > ago(1d) and ResultType in ("500121","50074")
| summarize denials=count() by UserPrincipalName, bin(TimeGenerated, 10m) | where denials >= 5
```
```kql
// 14. Legacy authentication that bypasses Conditional Access
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == "0"
| where ClientAppUsed in ("IMAP4","POP3","Authenticated SMTP","Exchange ActiveSync","Other clients")
| summarize count() by UserPrincipalName, ClientAppUsed, IPAddress
```
```kql
// 15. Session/token reuse from a second ASN (AiTM indicator)
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| extend sid = tostring(SessionId)
| summarize asns=dcount(AutonomousSystemNumber), ips=make_set(IPAddress, 10) by UserPrincipalName, sid
| where asns > 1
```
```kql
// 16. Privileged role granted
AuditLogs
| where TimeGenerated > ago(7d) and OperationName == "Add member to role"
| extend role = tostring(TargetResources[0].modifiedProperties[1].newValue), target = tostring(TargetResources[0].userPrincipalName),
         actor = tostring(InitiatedBy.user.userPrincipalName)
| project TimeGenerated, actor, target, role
```
```kql
// 17. Illicit consent: delegated grants with mail/files scopes
AuditLogs
| where TimeGenerated > ago(30d) and OperationName == "Consent to application"
| extend app = tostring(TargetResources[0].displayName), perms = tostring(TargetResources[0].modifiedProperties)
| where perms has_any ("Mail.Read","Mail.ReadWrite","Files.ReadWrite.All","offline_access")
| project TimeGenerated, InitiatedBy, app, perms
```
