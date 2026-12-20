# IAM access review query pack

Table, field and command names are **examples** from common defaults (Microsoft Sentinel/Entra diagnostic
tables, Splunk add-ons, Elastic integrations, AWS/GCP/Azure CLIs, AD PowerShell). **Validate every field and
index against your local schema and check log retention before running**: an account missing from a 30-day log
table is not necessarily dormant. Replace `<…>` placeholders. All commands below are **read-only**.

## 1. Last successful sign-in per account (dormancy, C1)

**KQL (Sentinel; retention must cover the threshold)**
```kql
union SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(180d) and ResultType == 0
| summarize LastAny=max(TimeGenerated),
            LastInteractive=maxif(TimeGenerated, Type == "SigninLogs") by UserPrincipalName, UserId
| join kind=rightouter (IdentityInfo | summarize arg_max(TimeGenerated, *) by AccountObjectId
    | project AccountObjectId, AccountUPN, IsAccountEnabled, UserType, AssignedRoles, Department)
    on $left.UserId == $right.AccountObjectId
| where IsAccountEnabled == true
| extend DaysSince = datetime_diff('day', now(), coalesce(LastAny, datetime(1970-01-01)))
| where DaysSince >= 90
| project AccountUPN, UserType, AssignedRoles, LastAny, LastInteractive, DaysSince
```
Alternative without log retention: Microsoft Graph `users?$select=userPrincipalName,signInActivity,accountEnabled,userType,createdDateTime`
(`signInActivity.lastSuccessfulSignInDateTime`).

**SPL**
```spl
index=<azuread> sourcetype IN ("azure:monitor:aad","ms:aad:signin") status.errorCode=0 earliest=-180d
| stats max(_time) AS last_signin BY user
| append [| inputlookup <identity_inventory.csv> | fields user enabled user_type]
| stats max(last_signin) AS last_signin values(enabled) AS enabled values(user_type) AS user_type BY user
| where enabled="true" AND (isnull(last_signin) OR last_signin < relative_time(now(),"-90d"))
| eval last_signin=if(isnull(last_signin),"never/beyond retention",strftime(last_signin,"%F"))
```

**ES|QL**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 180 days AND azure.signinlogs.properties.status.error_code == 0
| STATS last_signin = MAX(@timestamp) BY user.name
| WHERE last_signin < NOW() - 90 days
```
(Accounts with *no* events will not appear; join against the inventory outside ES|QL or with an ENRICH policy.)

**Okta**: `GET /api/v1/users?search=status eq "ACTIVE" and lastLogin lt "<ISO date 90d ago>"`.
**Google Workspace**: Admin console user list column *Last sign-in*, or Directory API `users.list` field `lastLoginTime`.

## 2. Active Directory: dormant, privileged, stale passwords

```powershell
# Dormant enabled users (lastLogonTimestamp replicates with up to ~14 days of lag)
$cut = (Get-Date).AddDays(-90)
Get-ADUser -Filter {Enabled -eq $true -and lastLogonTimestamp -lt $cut} `
  -Properties lastLogonTimestamp,whenCreated,pwdLastSet,adminCount,servicePrincipalName,description |
  Select-Object sAMAccountName,
    @{n='LastLogon';e={[DateTime]::FromFileTimeUtc($_.lastLogonTimestamp)}},
    @{n='PwdLastSet';e={[DateTime]::FromFileTimeUtc($_.pwdLastSet)}},
    whenCreated, adminCount, @{n='HasSPN';e={[bool]$_.servicePrincipalName}}

# Accounts protected by AdminSDHolder (current or former privileged) – adminCount=1
Get-ADUser -LDAPFilter "(&(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -Properties memberOf,lastLogonTimestamp

# Recursive membership of tier-0 groups
'Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','Server Operators','Print Operators','DnsAdmins','Group Policy Creator Owners' |
  ForEach-Object { Get-ADGroupMember $_ -Recursive | Select-Object @{n='Group';e={$_}},sAMAccountName,objectClass }

# Password never expires / not required
Get-ADUser -LDAPFilter "(|(userAccountControl:1.2.840.113556.1.4.803:=65536)(userAccountControl:1.2.840.113556.1.4.803:=32))" -Properties userAccountControl
```
Raw LDAP filter for dormant users (FILETIME value of the cut-off date):
`(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(lastLogonTimestamp<=<FILETIME>))`

**SPL (interactive logons by service accounts on Windows, C3)**
```spl
index=<wineventlog> EventCode=4624 Logon_Type IN (2,10,11) user IN ("svc*","sa-*","<service account pattern>") earliest=-30d
| stats count min(_time) AS first max(_time) AS last values(src_ip) AS src values(dest) AS hosts BY user Logon_Type
```

## 3. Stale access keys and secrets (C2)

**AWS credential report (per account)**
```bash
aws iam generate-credential-report >/dev/null; sleep 5
aws iam get-credential-report --query Content --output text | base64 --decode > cred_report.csv
```
Columns to evaluate: `user, password_enabled, password_last_used, mfa_active, access_key_1_active,
access_key_1_last_rotated, access_key_1_last_used_date, access_key_2_active, …`. Row `<root_account>` must have
both keys `false` and `mfa_active=true`.

**Athena / any SQL engine over the loaded CSV**
```sql
SELECT "user", access_key_1_last_rotated, access_key_1_last_used_date,
       date_diff('day', from_iso8601_timestamp(access_key_1_last_rotated), current_timestamp) AS key1_age_days
FROM iam_credential_report
WHERE access_key_1_active = 'true'
  AND (date_diff('day', from_iso8601_timestamp(access_key_1_last_rotated), current_timestamp) > 90
       OR access_key_1_last_used_date IN ('N/A', 'no_information'))
-- repeat for access_key_2; also: password_enabled='true' AND mfa_active='false'
```

**CloudTrail Lake SQL (keys still in use, to protect service accounts from blind disable)**
```sql
SELECT userIdentity.accessKeyId, userIdentity.arn, max(eventTime) AS last_used, count(*) AS calls
FROM <event_data_store_id>
WHERE eventTime > date_add('day', -90, now()) AND userIdentity.accessKeyId LIKE 'AKIA%'
GROUP BY userIdentity.accessKeyId, userIdentity.arn
```

**Azure / Entra (app registrations with old or long-lived secrets)**
```bash
az ad app list --all --query "[].{app:displayName, appId:appId, secrets:passwordCredentials[].{end:endDateTime,start:startDateTime}, certs:keyCredentials[].endDateTime}" -o json
```
Flag secrets with `start` > 90 d ago or `end` > 365 d after `start`.

**GCP (user-managed service account keys)**
```bash
for sa in $(gcloud iam service-accounts list --project <project> --format="value(email)"); do
  gcloud iam service-accounts keys list --iam-account "$sa" --managed-by=user \
    --format="table[no-heading](name.basename(), validAfterTime, validBeforeTime, disabled)" | sed "s|^|$sa |"
done
```
Key last-use: Policy Intelligence *Service account key insights* / Activity Analysis
(`gcloud policy-intelligence query-activity --activity-type=serviceAccountKeyLastAuthentication --project=<project>`).

## 4. Service accounts with interactive sign-in (C3)

**KQL**
```kql
SigninLogs
| where TimeGenerated > ago(30d) and ResultType == 0
| where UserPrincipalName matches regex @"(?i)^(svc|sa|srv|app)[-_.]" or UserPrincipalName in (<service account list>)
| summarize Count=count(), Apps=make_set(AppDisplayName), IPs=make_set(IPAddress), Last=max(TimeGenerated)
            by UserPrincipalName, ClientAppUsed
```

**ES|QL**
```esql
FROM logs-azure.signinlogs-*
| WHERE @timestamp > NOW() - 30 days AND azure.signinlogs.properties.status.error_code == 0
  AND user.name RLIKE "(svc|sa|srv|app)[-_.].*"
| STATS n = COUNT(*), last = MAX(@timestamp) BY user.name, azure.signinlogs.properties.app_display_name
```
AWS: IAM users intended as service identities with `password_enabled=true` in the credential report.
GCP: service accounts should never appear as console principals; check Cloud Audit Logs `protoPayload.authenticationInfo.principalEmail`
ending in `iam.gserviceaccount.com` with `requestMetadata.callerSuppliedUserAgent` from a browser.

## 5. Privileged role inventory and recent grants (C4, C9)

**KQL (Entra role grants in the cycle)**
```kql
AuditLogs
| where TimeGenerated > ago(90d)
| where OperationName in ("Add member to role", "Add eligible member to role", "Add member to role completed (PIM activation)",
        "Add member to role outside of PIM", "Add owner to application", "Add owner to service principal")
| extend Role = tostring(TargetResources[0].modifiedProperties[1].newValue),
         Target = tostring(TargetResources[0].userPrincipalName),
         Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName))
| project TimeGenerated, OperationName, Role, Target, Actor, Result
```
Graph (current state): `roleManagement/directory/roleAssignments?$expand=principal` (active) and
`roleManagement/directory/roleEligibilitySchedules` (eligible/JIT).

**SPL (AWS IAM policy attachments)**
```spl
index=<aws> sourcetype=aws:cloudtrail eventSource=iam.amazonaws.com
  eventName IN ("AttachUserPolicy","AttachRolePolicy","AttachGroupPolicy","PutUserPolicy","PutRolePolicy","AddUserToGroup","CreateAccessKey","CreateLoginProfile") earliest=-90d
| stats count values(requestParameters.policyArn) AS policies BY userIdentity.arn eventName requestParameters.userName requestParameters.roleName
```

**Azure RBAC (subscription Owner/Contributor/User Access Administrator)**
```bash
az role assignment list --all --include-inherited \
  --query "[?roleDefinitionName=='Owner' || roleDefinitionName=='User Access Administrator' || roleDefinitionName=='Contributor'].{p:principalName,t:principalType,r:roleDefinitionName,s:scope}" -o table
```

**GCP (primitive roles and org-level admins)**
```bash
gcloud asset search-all-iam-policies --scope=organizations/<org_id> \
  --query="policy:(roles/owner OR roles/editor OR roles/resourcemanager.organizationAdmin OR roles/iam.securityAdmin)" \
  --format="table(resource, policy.bindings.role, policy.bindings.members)"
```

## 6. Used vs granted (C5)

- **AWS:** `aws iam generate-service-last-accessed-details --arn <role/user arn>` then
  `aws iam get-service-last-accessed-details --job-id <id>`; IAM Access Analyzer unused access findings
  (`aws accessanalyzer list-findings-v2 --analyzer-arn <arn>` with an unused-access analyzer).
- **GCP:** `gcloud recommender recommendations list --recommender=google.iam.policy.Recommender --project=<project> --location=global`.
- **Azure/Entra:** compare role actions with Activity Log `Authorization/action` values per principal over 90 d;
  Entra PIM role usage / access reviews where licensed.
Present as: principal, granted (role / services count), used (services count), ratio, proposed least-privilege role.

## 7. Guests and external users (C7)

**KQL**
```kql
IdentityInfo
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| where UserType == "Guest" or AccountUPN contains "#EXT#"
| join kind=leftouter (union SigninLogs, AADNonInteractiveUserSignInLogs | where ResultType == 0
    | summarize LastSignin=max(TimeGenerated) by UserId) on $left.AccountObjectId == $right.UserId
| project AccountUPN, AssignedRoles, GroupMembership, LastSignin
| extend Inactive90d = isnull(LastSignin) or LastSignin < ago(90d)
```
Graph: `users?$filter=userType eq 'Guest'&$select=mail,createdDateTime,externalUserState,signInActivity`
(`externalUserState == "PendingAcceptance"` = unredeemed invitation).
Okta: users whose `profile.userType` or login domain is outside corporate domains. Google: Drive external
sharing reports and groups with external members (`allowExternalMembers`).
