# SailPoint ISC Search query pack

Syntax: Elasticsearch `query_string` inside `{"indices": [...], "query": {"query": "<here>"}}` sent to
`POST /v3/search` (or typed in the ISC **Search** UI). Time math: `created:[now-7d TO now]`.
Nested access/accounts use `@access(...)` and `@accounts(...)`.

**Validate first.** Field names below follow the ISC search documents; event `type`, `action` and `technicalName`
values differ by tenant and connector. Run the aggregation in Q0 before trusting a hunt query. Items marked
`TODO-verify` are not confirmed in public docs.

## Q0. What event types exist in this tenant (last 30 days)
`POST /v3/search/aggregate`
```json
{"indices": ["events"], "aggregationType": "DSL", "query": {"query": "created:[now-30d TO now]"},
 "aggregationsDsl": {"types": {"terms": {"field": "type", "size": 50}},
                     "actions": {"terms": {"field": "action", "size": 100}}}}
```

## Q1. Everything that happened TO a user (last 30 days)
index `events`
```
target.name:"jdoe" AND created:[now-30d TO now]
```

## Q2. Everything a user DID as an actor (admin / approver activity)
index `events`
```
actor.name:"jdoe" AND created:[now-30d TO now]
```

## Q3. Access granted in the last 24 h (all identities)
index `events` (`TODO-verify` the exact `type`/`action` values with Q0)
```
type:ACCESS_ITEM AND action:*Add* AND created:[now-24h TO now]
```

## Q4. Failed provisioning in the last 7 days
index `events`
```
type:PROVISIONING AND status:FAILED AND created:[now-7d TO now]
```

## Q5. Identities holding any privileged access on a source
index `identities`
```
@access(privileged:true AND source.name:"Active Directory")
```

## Q6. Who holds a specific entitlement or role
index `identities`
```
@access(name:"Domain Admins")
```

## Q7. Leavers (inactive lifecycle) that still have enabled accounts
index `identities` (`TODO-verify` lifecycle attribute name; commonly `attributes.cloudLifecycleState`)
```
attributes.cloudLifecycleState:inactive AND @accounts(disabled:false)
```

## Q8. Identities with no manager but privileged access (ownership gap)
index `identities`
```
NOT _exists_:manager AND @access(privileged:true)
```

## Q9. Accounts that are not correlated to any identity (orphans)
Use the API: `GET /v3/accounts?filters=uncorrelated eq true` (filter documented in the v3 spec),
or the Search UI **Accounts** view filtered on *Uncorrelated*.

## Q10. Access request activity for a user (requester, approvers)
index `accountactivities`
```
recipient.name:"jdoe" AND created:[now-30d TO now]
```
Then `GET /v3/access-request-status?requested-for=<identityId>` for approval state.

## Q11. Approvals by one approver in a short window (rubber-stamping / collusion)
index `accountactivities` (`TODO-verify` approval field names)
```
approvals.owner.name:"mgr1" AND created:[now-7d TO now]
```

## Q12. Recently created identities with privileged access (possible persistence, T1136/T1098)
index `identities`
```
created:[now-7d TO now] AND @access(privileged:true)
```

## Q13. Source configuration changes (connector credentials, aggregation schedule)
index `events`
```
type:SOURCE_MANAGEMENT AND created:[now-30d TO now]
```

## Q14. ISC console logins by a user (ISC only, not workforce SSO)
index `events`
```
type:AUTH AND actor.name:"jdoe" AND created:[now-30d TO now]
```

## Counting / top-N
`POST /v3/search/aggregate` with `aggregationType: DSL` and a `terms` aggregation on `actor.name`, `target.name`,
`attributes.sourceName` or `access.name` to find outliers (who grants the most, which entitlement grew most).
