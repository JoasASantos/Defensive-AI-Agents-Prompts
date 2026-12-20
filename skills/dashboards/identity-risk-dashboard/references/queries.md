# Identity risk dashboard: query pack

> **Validate field names against your schema before use.** KQL examples use Microsoft Sentinel / Entra ID tables
> (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`, `IdentityInfo`); SPL uses `index=idp` with Okta
> (`sourcetype=OktaIM2:log`) or Entra (`sourcetype=azure:aad:signin`) field names shown generically; ES|QL uses
> `logs-okta.system*` / `logs-azure.signinlogs*` with ECS. Run §0 and adapt. Replace `{breakglass}`,
> `{priv_roles}` and VPN exclusions with dashboard parameters or lookups (`breakglass.csv`, `vpn_egress.csv`).

## 0. Schema check
**KQL** `SigninLogs | where TimeGenerated > ago(1d) | getschema` and
`SigninLogs | where TimeGenerated > ago(1d) | summarize n=count(), has_risk=countif(isnotempty(RiskLevelDuringSignIn)), has_mfa=countif(isnotempty(MfaDetail))`
**SPL** `index=idp earliest=-1d | fieldsummary maxvals=5 | table field count distinct_count values`
**ES|QL** `FROM logs-okta.system* | WHERE @timestamp > NOW() - 1 day | STATS n = COUNT(*) BY event.action | SORT n DESC | LIMIT 20`

## 1. MFA coverage, privileged vs all (IR-01, IR-02)
Source: directory snapshot with MFA registration (Entra "user registration details" export, Okta factors API
export) loaded as `UserMfa` table/lookup with `user_id, enabled, user_type, is_privileged, mfa_registered`.
**KQL**
```kusto
UserMfa_CL | where enabled_b == true and user_type_s == "human"
| summarize N=count(), n=countif(mfa_registered_b == true) by is_privileged_b
| extend coverage_pct = round(100.0*n/N,1)
```
**SPL**
```spl
| inputlookup user_mfa.csv | search enabled=true user_type=human
| stats count AS N count(eval(mfa_registered="true")) AS n by is_privileged | eval coverage_pct=round(100*n/N,1)
```
**ES|QL**
```esql
FROM user-mfa-snapshot | WHERE user.enabled == true AND user.type == "human"
| STATS N = COUNT(*), n = SUM(CASE(user.mfa_registered, 1, 0)) BY user.privileged
| EVAL coverage_pct = ROUND(100.0 * n / N, 1)
```

## 2. Phishing-resistant share and method mix (IR-03, IR-04)
**KQL**
```kusto
SigninLogs | where TimeGenerated > ago(30d) and ResultType == 0
| mv-expand d = todynamic(AuthenticationDetails)
| extend method = tostring(d.authenticationMethod)
| extend cls = case(method in ("FIDO2 security key","Passkey (Microsoft Authenticator)","Windows Hello for Business","X.509 Certificate"), "phishing_resistant",
                    method has "Authenticator", "push_or_otp", method in ("Text message","Phone call"), "sms_voice",
                    method == "Password", "password_only", "other")
| summarize best = min(case(cls=="phishing_resistant",1, cls=="push_or_otp",2, cls=="sms_voice",3, 4)) by UserPrincipalName
| summarize users=count() by best
```
**SPL**
```spl
index=idp sourcetype=OktaIM2:log eventType="user.authentication.auth_via_mfa" outcome.result=SUCCESS earliest=-30d
| eval cls=case(match('debugContext.debugData.factor',"(?i)webauthn|fido|signed_nonce"),"phishing_resistant",
               match('debugContext.debugData.factor',"(?i)push|totp|token"),"push_or_otp",
               match('debugContext.debugData.factor',"(?i)sms|call"),"sms_voice",true(),"other")
| stats values(cls) AS methods by actor.alternateId | eval best=if(mvfind(methods,"phishing_resistant")>=0,"phishing_resistant",mvindex(methods,0))
| stats count by best
```
**ES|QL**
```esql
FROM logs-okta.system* | WHERE @timestamp > NOW() - 30 days AND event.action == "user.authentication.auth_via_mfa"
| EVAL pr = CASE(okta.debug_context.debug_data.factor RLIKE "(?i).*(webauthn|fido|signed_nonce).*", 1, 0)
| STATS has_pr = MAX(pr) BY okta.actor.alternate_id
| STATS users = COUNT(*), pr_users = SUM(has_pr)
```
Okta FastPass (`signed_nonce`) counts as phishing-resistant only when configured with phishing resistance enforced.

## 3. Risky sign-ins succeeded (IR-08)
**KQL** `SigninLogs | where TimeGenerated > ago(7d) and ResultType == 0 and RiskLevelDuringSignIn in ("low","medium","high") | summarize count() by bin(TimeGenerated,1d), RiskLevelDuringSignIn`
**SPL** `index=idp sourcetype=azure:aad:signin earliest=-7d status.errorCode=0 riskLevelDuringSignIn IN (low,medium,high) | timechart span=1d count by riskLevelDuringSignIn`
**ES|QL** `FROM logs-azure.signinlogs* | WHERE @timestamp > NOW() - 7 days AND azure.signinlogs.properties.status.error_code == 0 AND azure.signinlogs.properties.risk_level_during_signin IN ("low", "medium", "high") | STATS c = COUNT(*) BY day = DATE_TRUNC(1 day, @timestamp), azure.signinlogs.properties.risk_level_during_signin`
Okta: use `debugContext.debugData.risk` / `securityContext.isProxy`, or ThreatInsight `security.threat.detected`.

## 4. Impossible travel (IR-09)
**KQL**
```kusto
let vpn = _GetWatchlist('vpn_egress') | project ip = tostring(SearchKey);
SigninLogs | where TimeGenerated > ago(7d) and ResultType == 0 and IPAddress !in (vpn)
| extend lat = toreal(LocationDetails.geoCoordinates.latitude), lon = toreal(LocationDetails.geoCoordinates.longitude)
| where isnotnull(lat)
| order by UserPrincipalName asc, TimeGenerated asc
| extend pu = prev(UserPrincipalName), pt = prev(TimeGenerated), plat = prev(lat), plon = prev(lon)
| where pu == UserPrincipalName
| extend km = geo_distance_2points(plon, plat, lon, lat)/1000.0, hrs = datetime_diff('second', TimeGenerated, pt)/3600.0
| where km > 500 and (hrs == 0 or km/hrs > 900)
| project TimeGenerated, UserPrincipalName, km=round(km), hrs=round(hrs,2), IPAddress
```
**SPL**
```spl
index=idp earliest=-7d outcome.result=SUCCESS NOT [| inputlookup vpn_egress.csv | fields src_ip]
| iplocation src_ip | sort 0 user _time
| streamstats current=f window=1 last(lat) AS plat last(lon) AS plon last(_time) AS pt by user
| eval km=6371*2*asin(sqrt(pow(sin((lat-plat)*pi()/360),2)+cos(plat*pi()/180)*cos(lat*pi()/180)*pow(sin((lon-plon)*pi()/360),2)))
| eval hrs=(_time-pt)/3600 | where km>500 AND (hrs=0 OR km/hrs>900) | table _time user src_ip km hrs
```
**ES|QL**: no window functions; use the Elastic/IdP built-in impossible-travel rule output, or compute in a transform,
then `FROM identity-travel | WHERE speed_kmh > 900 | STATS c = COUNT(*) BY user.name`.

## 5. Legacy authentication (IR-11)
**KQL** `SigninLogs | where TimeGenerated > ago(7d) and ResultType == 0 and ClientAppUsed in ("Exchange ActiveSync","IMAP4","POP3","Authenticated SMTP","Other clients","Exchange Web Services","MAPI Over HTTP","Offline Address Book","Outlook Anywhere (RPC over HTTP)") | summarize n=count(), users=dcount(UserPrincipalName) by ClientAppUsed, bin(TimeGenerated,1d)`
**SPL** `index=idp sourcetype=azure:aad:signin earliest=-7d status.errorCode=0 clientAppUsed IN ("Exchange ActiveSync","IMAP4","POP3","Authenticated SMTP","Other clients") | timechart span=1d dc(userPrincipalName) by clientAppUsed`
**ES|QL** `FROM logs-azure.signinlogs* | WHERE @timestamp > NOW() - 7 days AND azure.signinlogs.properties.client_app_used IN ("IMAP4", "POP3", "Authenticated SMTP", "Exchange ActiveSync", "Other clients") | STATS users = COUNT_DISTINCT(user.name) BY azure.signinlogs.properties.client_app_used`

## 6. Dormant enabled accounts (IR-06)
From the directory snapshot (`last_signin` includes non-interactive where available).
**KQL** `UserMfa_CL | where enabled_b == true and (last_signin_t < ago(90d) or (isnull(last_signin_t) and created_t < ago(30d))) and user_id_s !in ({breakglass}) | summarize count() by user_type_s, is_privileged_b`
**SPL** `| inputlookup user_mfa.csv | search enabled=true | eval ls=strptime(last_signin,"%FT%T") | where ls<relative_time(now(),"-90d") OR isnull(ls) | stats count by user_type is_privileged`
**ES|QL** `FROM user-mfa-snapshot | WHERE user.enabled == true AND (user.last_signin < NOW() - 90 days OR user.last_signin IS NULL) | STATS c = COUNT(*) BY user.type, user.privileged`

## 7. Standing vs JIT privilege (IR-05) and grants outside PIM (IR-14)
**KQL**
```kusto
AuditLogs | where TimeGenerated > ago(30d) and OperationName in ("Add member to role","Add eligible member to role")
| extend role = tostring(TargetResources[0].modifiedProperties[1].newValue), actor = tostring(InitiatedBy.user.userPrincipalName)
| extend via_pim = InitiatedBy has "MS-PIM"
| summarize grants=count(), outside_pim=countif(OperationName == "Add member to role" and not(via_pim)) by role
```
**SPL** `index=idp sourcetype=azure:aad:audit earliest=-30d activityDisplayName IN ("Add member to role","Add eligible member to role") | eval via_pim=if(like('initiatedBy.app.displayName',"%PIM%"),1,0) | stats count AS grants sum(eval(if(activityDisplayName="Add member to role" AND via_pim=0,1,0))) AS outside_pim by targetResources{}.displayName`
**ES|QL** `FROM logs-azure.auditlogs* | WHERE @timestamp > NOW() - 30 days AND azure.auditlogs.operation_name IN ("Add member to role", "Add eligible member to role") | STATS grants = COUNT(*) BY azure.auditlogs.operation_name`
Okta: `eventType IN ("user.account.privilege.grant","group.user_membership.add")` on admin groups.

## 8. High-privilege OAuth consent (IR-13)
**KQL**
```kusto
AuditLogs | where TimeGenerated > ago(30d) and OperationName == "Consent to application"
| extend app = tostring(TargetResources[0].displayName), actor = tostring(InitiatedBy.user.userPrincipalName)
| extend scopes = tostring(TargetResources[0].modifiedProperties)
| where scopes has_any ("Mail.ReadWrite","Mail.Send","Files.ReadWrite.All","Directory.ReadWrite.All","RoleManagement.ReadWrite.Directory","Application.ReadWrite.All","full_access_as_app")
| extend admin_consent = scopes has "IsAdminConsent: True"
| project TimeGenerated, app, actor, admin_consent
```
**SPL** `index=idp sourcetype=azure:aad:audit activityDisplayName="Consent to application" earliest=-30d | search "Mail.ReadWrite" OR "Mail.Send" OR "Files.ReadWrite.All" OR "Directory.ReadWrite.All" OR "full_access_as_app" | table _time targetResources{}.displayName initiatedBy.user.userPrincipalName`
**ES|QL** `FROM logs-azure.auditlogs* | WHERE azure.auditlogs.operation_name == "Consent to application" AND @timestamp > NOW() - 30 days | KEEP @timestamp, azure.auditlogs.properties.target_resources.*, user.name`
Okta: `eventType == "app.oauth2.as.consent.grant"`; Google Workspace: token audit `authorize` events with scopes.

## 9. Break-glass use (IR-12) and MFA fatigue (IR-10)
**KQL** `SigninLogs | where TimeGenerated > ago(7d) and UserId in ({breakglass}) | project TimeGenerated, UserPrincipalName, IPAddress, ResultType, AppDisplayName`
**SPL** `index=idp earliest=-7d [| inputlookup breakglass.csv | fields user] | table _time user src_ip outcome.result app`
**ES|QL** `FROM logs-azure.signinlogs* | WHERE @timestamp > NOW() - 7 days AND user.id IN ("<bg-id-1>", "<bg-id-2>") | KEEP @timestamp, user.name, source.ip`
MFA fatigue (Okta): `eventType="user.mfa.okta_verify.deny_push"` or `outcome.reason="..."` timeouts; count ≥ 5 per user per hour.
Entra: `ResultType in (500121, 50074)` bursts per user per hour.

## Performance
Hygiene panels read a daily snapshot table/lookup. Sign-in panels on a 15 m refresh scan ≤ 7 d; use summary rules
(Sentinel), accelerated data models (`Authentication` CIM data model in Splunk with `tstats`) or Elastic transforms.
