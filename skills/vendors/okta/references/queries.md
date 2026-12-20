# Okta System Log query cookbook

Okta System Log `filter` uses SCIM-style expressions on event fields: operators `eq`, `ne`, `co`, `sw`, `ew`,
`pr`, `gt`, `ge`, `lt`, `le`, joined with `and` / `or`. `published` cannot be used inside `filter`: set the time
range with `since` and `until`. `q` is a keyword search (all terms must match, 40 chars max per term).
Source: https://developer.okta.com/docs/reference/system-log-query/

Run with MCP `get_logs` (describe the filter in the prompt), or:
`python3 scripts/okta_api.py logs --since 24h --filter '<filter>'`.
Most queries need aggregation, which the API does not do: pull the events and count client-side (the
script prints JSON lines you can pipe to `jq`), or run the SIEM version.

| # | Question | Filter / parameters |
|---|---|---|
| 1 | Failed sign-ins for a user | `eventType eq "user.session.start" and outcome.result eq "FAILURE" and actor.alternateId eq "jdoe@example.com"` |
| 2 | Password spray: failures from one IP across many users | `eventType eq "user.session.start" and outcome.result eq "FAILURE" and client.ipAddress eq "203.0.113.7"` → count distinct `actor.alternateId` |
| 3 | MFA push fatigue | `eventType eq "system.push.send_factor_verify_push" or eventType eq "user.mfa.okta_verify.deny_push"` → group by `actor.id` per 10 min, alert ≥ 5 |
| 4 | Factor changes after sign-in | `eventType sw "user.mfa.factor"` (activate / deactivate / reset_all) |
| 5 | Admin role grants | `eventType eq "user.account.privilege.grant"` |
| 6 | Group membership added to admin groups | `eventType eq "group.user_membership.add" and target.displayName co "Admin"` |
| 7 | API token created | `eventType eq "system.api_token.create"` |
| 8 | Sign-on policy or rule changed | `eventType sw "policy.lifecycle" or eventType sw "policy.rule"` |
| 9 | Network zone changes (allowlist tampering) | `eventType sw "zone."` |
| 10 | Sign-ins from anonymizing proxies | `eventType eq "user.session.start" and securityContext.isProxy eq true` |
| 11 | Everything one session did (session hijack check) | `authenticationContext.externalSessionId eq "<id>"` → distinct `client.ipAddress`, `client.userAgent.rawUserAgent` |
| 12 | Session cleared by admin (verify containment) | `eventType eq "user.session.clear" and target.id eq "<00u...>"` |
| 13 | User suspended / unsuspended | `eventType eq "user.lifecycle.suspend" or eventType eq "user.lifecycle.unsuspend"` |
| 14 | Policy deny then later success (bypass attempt) | `eventType eq "policy.evaluate_sign_on" and outcome.result eq "DENY"` then compare with #1 success events |
| 15 | Risk changes (Identity Threat Protection) | `eventType eq "user.risk.change"` (`TODO-verify` event name for your tenant) |

## SIEM equivalents (Okta logs ingested)

Splunk (Okta add-on, sourcetype `OktaIM2:log`):
```spl
sourcetype="OktaIM2:log" eventType="system.push.send_factor_verify_push"
| bin _time span=10m | stats count by _time, actor.alternateId | where count>=5
```
Microsoft Sentinel (Okta connector, table `OktaV2_CL` or `Okta_CL`: check your connector version):
```kql
OktaV2_CL
| where EventOriginalType == "user.session.start" and EventResult == "Failure"
| summarize users=dcount(ActorUsername), attempts=count() by SrcIpAddr, bin(TimeGenerated, 1h)
| where users > 10
```
Column names depend on the connector version (`TODO-verify` against your schema).
