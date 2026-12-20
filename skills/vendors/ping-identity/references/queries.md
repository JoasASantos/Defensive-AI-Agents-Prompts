# PingOne / PingFederate query pack

Two dialects: the **PingOne activities SCIM filter** (API / script) and **SIEM queries** over forwarded PingOne
or PingFederate logs. Event type names (`action.type`) and SIEM field names vary by connector and version:
pull the distinct `action.type` values from a 1-hour window first, and check the official event type list
(https://docs.pingidentity.com/r/en-us/pingone/pingone_event_types). Values marked `TODO-verify` were not
confirmed in this pass.

## SCIM filter essentials (activities endpoint)
- Mandatory date range: `recordedAt gt "<ISO>" and recordedAt lt "<ISO>"`.
- `eq` only on: `correlationid`, `actors.user.id`, `actors.user.name`, `actors.client.id`, `action.type`,
  `resources.id`, `resources.type`, `resources.population.id`, `org.id`, `environment.id`.
- `or` only within one attribute: `(action.type eq "A" or action.type eq "B")`.
- No `ne`, `co`, `sw`, `ew`, `in`, `pr`, `not`: filter further client-side (`jq`).
- Users endpoint supports richer SCIM (`sw`, `eq`, `and`/`or`) on user attributes.

## Ready queries (PingOne API)

P1. Everything a user did or had done to them, last 24 h
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and actors.user.name eq "jdoe"
```
`python3 ping_identity_api.py activities --since 24h --user jdoe`

P2. Everything that happened to a user resource (admin changes against the user)
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and resources.id eq "{{userID}}"
```

P3. Actions performed by an API client (worker app abuse, T1098)
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and actors.client.id eq "{{clientID}}"
```

P4. One sign-on transaction end to end
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and correlationid eq "{{correlationId}}"
```

P5. Sign-on events for a population (scope a spray), then group by IP/user with jq
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and resources.population.id eq "{{popID}}"
```
`... activities --since 6h | jq 'group_by(.actors.user.name) | map({user: .[0].actors.user.name, n: length})'`

P6. Admin role assignment changes (privilege escalation)
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and (action.type eq "ROLE_ASSIGNMENT.CREATED" or action.type eq "ROLE_ASSIGNMENT.DELETED")
```
`TODO-verify` exact action.type names.

P7. MFA device added or removed (MFA manipulation, T1556.006)
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and (action.type eq "DEVICE.CREATED" or action.type eq "DEVICE.DELETED")
```
`TODO-verify` exact action.type names.

P8. Application created or changed (redirect URI / secret persistence)
```
recordedAt gt "{{since}}" and recordedAt lt "{{until}}" and resources.type eq "APPLICATION"
```
`TODO-verify` resources.type value; cross-check with MCP `list_applications` / `get_application`.

P9. Users with a given admin role prefix (users endpoint)
```
GET /users?filter=username sw "adm"
```
then `roles <id>` for each.

## SIEM queries (forwarded logs; adapt field names)

S1. KQL — PingOne failed sign-ons by IP (password spray, T1110.003)
```kql
PingOneActivities_CL            // table name depends on the connector
| where TimeGenerated > ago(1h)
| where action_type_s has "AUTHENTICATION" and result_status_s != "SUCCESS"
| summarize users=dcount(actors_user_name_s), attempts=count() by client_ip=tostring(source_ip_s)
| where users > 10
```

S2. SPL — sign-on success after many failures for one user
```spl
index=pingone (action.type="*AUTHENTICATION*" OR action.type="*PASSWORD*")
| stats count(eval(result.status!="SUCCESS")) as fails count(eval(result.status="SUCCESS")) as ok by actors.user.name
| where fails>=10 AND ok>=1
```

S3. SPL — PingFederate audit.log, sign-ons from new countries per user (requires geo enrichment)
```spl
index=pingfederate sourcetype=pingfederate:audit event=SSO status=success
| iplocation ip | stats values(Country) as countries dc(Country) as n by subject | where n>1
```

S4. KQL — admin changes by non-human actors (worker apps)
```kql
PingOneActivities_CL
| where TimeGenerated > ago(7d) and isnotempty(actors_client_id_s) and isempty(actors_user_id_s)
| summarize count() by actors_client_id_s, action_type_s
```

Always record the exact filter or query, window and result count in the evidence.
