# Cortex XSOAR search cookbook

XSOAR search syntax (incidents, indicators, War Room) is Lucene-like: `field:value`, `and`, `or`, `-field:value`
(negation), quotes for phrases, wildcards `*`, ranges `created:>="2026-12-01T00:00:00"`, relative dates
`created:>="7 days ago"`. Field names are the **machine names** of incident fields (lowercase, no spaces).
Check custom field machine names in Settings > Objects setup > Incidents > Fields before use.

Reference: https://cortex-docs.paloaltonetworks.com/cortex-xsoar-8-saas/troubleshoot-and-reference/reference/how-to-search-in-cortex-xsoar.md

Use in `incidents --query`, `indicators --query`, or the search bars in the UI.

## Incidents

1. Open high/critical incidents:
   `status:Active and severity:High or status:Active and severity:Critical`
   (API filter equivalent: `{"status":[1],"level":[3,4]}`)
2. Unassigned open incidents (queue hygiene): `-owner:* and status:Active`
3. Created in the last 24 hours by type: `type:Phishing and created:>="24 hours ago"`
4. Incidents mentioning a host: `hostname:"WS-0142" or "WS-0142"`
5. Incidents for a user: `username:"jdoe" or accountname:"jdoe"`  (field names TODO-verify per content pack)
6. Closed as false positive this week (tuning input): `status:Closed and closeReason:"False Positive" and closed:>="7 days ago"`
7. Stale active incidents (> 3 days without update): `status:Active and modified:<"3 days ago"`
8. Incidents from one source integration: `sourceBrand:"Cortex XDR - IR" and created:>="7 days ago"`
9. Incidents with SLA breached (if Time-to-Resolve SLA field is used): `timetoassignment.breachTriggered:true`  (TODO-verify)
10. Duplicates candidates by name: `name:"*Impossible travel*" and status:Active`

## Indicators (TIM)

11. Look up one value: `value:"evil.example"`
12. Malicious IPs seen in the last 7 days: `type:IP and verdict:Malicious and lastSeen:>="7 days ago"`
13. Indicators related to an incident: `investigationIDs:1234`
14. Expiring/expired indicators for clean-up review: `expirationStatus:expired`

## War Room (inside an incident)

15. Find command errors: use the War Room filter "Errors" or search `!` commands with `entryType:error` (UI). TODO-verify API filter.

## Dashboards / widgets

For SOC metrics, build widgets on the same queries (Dashboards > New widget > Incidents, group by
`type`, `owner` or `closeReason`; time range 30 days). MTTA/MTTR use the built-in SLA fields
`timetoassignment` and `remediationsla` when those SLA timers are configured.
