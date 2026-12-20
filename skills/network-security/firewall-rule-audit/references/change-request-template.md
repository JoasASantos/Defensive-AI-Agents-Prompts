# Firewall change request template

One change request (CR) per rule or per tightly related group of rules. All CRs are **tier C**
(`fw.change_rule`): the agent drafts, a human approves and executes. Fill every field; "unknown" is
allowed only for owner, and then the CR must use the disable-first path.

```
CR draft ID:        CR-draft-<nnn>
Audit reference:    firewall-rule-audit <device/policy> <audit date> — finding(s) <FW-xx, ...>
Priority / wave:    <critical|high|medium|low> / wave <0-3>
Device / policy:    <device>, <policy>, rule seq <n>, name "<name>", UID <id>
Rule owner:         <name/team or unknown>      Ticket of origin: <ticket or none>

Current rule:       <action> <src_zone>:<src> -> <dst_zone>:<dst> service <svc> app <app> log <log> profiles <p>
Proposed change:    <delete | disable | tighten to ... | add logging | move above/below seq n | add expiry YYYY-MM-DD>
Proposed rule:      <full new rule definition, if modified>

Why (evidence):
  - <fact 1, e.g. "0 hits since counter reset 2025-09-01 (Q1 run 2026-03-01T08:10Z)">
  - <fact 2, e.g. "internet sources reached tcp/3389 on 10.20.4[.]15: 1,204 sessions, 311 src IPs (Q3)">
Risk if NOT changed: <exposure / attack path in one or two sentences>
Risk of the change:  <what could break; observed flows that would be dropped (from Q2), or "none observed in 90 d">

Pre-checks:
  [ ] Owner confirmed (or 14-day notice to app owners of affected destinations sent)
  [ ] Not a DR/BCP/annual-job rule, or owner accepted
  [ ] HA peer counters checked
  [ ] Config backup taken (file/commit ID: ______)

Implementation:   <step-by-step, vendor-specific, done by network engineer>
Validation:       <Q2 re-run shows only expected flows / no denies for legitimate flows for 7 days / service check>
Rollback:         <re-enable rule seq n | restore commit ID | re-add rule from backup> — max rollback time: <minutes>
Monitoring:       deny logs on new/quarantine rule watched for <30> days; owner contacted on any hit

Approval:         approver <name>, role <network/security lead>, date <UTC>, justification <text>
Maintenance window: <start/end UTC>
```

## Disable-first path for unused/undocumented rules
1. Add a logging **deny** copy of the rule directly above it (or disable it and add a logged deny catch for the same tuple).
2. Wait 30 days (or one business cycle). Every hit is reviewed and the requester identified.
3. No legitimate hits → delete both. Legitimate hits → recreate as a documented, tightened rule with owner, ticket and expiry.

## Naming/documentation standard to request for every new or kept rule
`<ticket>-<owner-team>-<purpose>-<expiry YYYYMMDD or perm>`, e.g. `CHG0012345-payments-sftp-partnerX-20261231`,
plus tags `owner:<team>`, `ticket:<id>`, `review:<YYYY-MM>`.
