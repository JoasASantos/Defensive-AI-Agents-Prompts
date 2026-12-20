# Incident report templates

Marking line on every document: `CONFIDENTIAL - <org> - Incident <id> - <INTERIM|FINAL> v<n> - cut-off <time>Z`.
Add counsel's privilege header only when legal instructs it.

## 1. Executive summary (≤ 1 page)

```markdown
# Incident <id>: <neutral title, e.g., "Unauthorized access to finance mailbox">
**Status:** <Closed | Recovering | Monitoring>   **Severity:** <SEV#>   **Period:** <start> – <end> (UTC)

## Bottom line
<2–3 sentences: what happened, what it meant for the business, whether it is resolved.>

## Impact
- Operations: <services, duration, users affected>
- Data: <types, approximate volume, how determined; "no evidence of X in <sources>" where relevant>
- Financial: <figures from finance, or "being assessed by finance">
- Customers / partners: <affected yes/no, notified yes/no per legal>

## What we did
- <Detection: how and when>
- <Containment: key actions, time to contain>
- <Recovery: what was restored, from what>

## Risk going forward
<Residual risk in plain language and what reduces it.>

## Decisions / support requested
1. <Decision or investment, owner, by when>

## Notifications
<Legal decisions on regulatory/contractual notifications, with dates. Owned by legal.>
```

## 2. Technical report

```markdown
# Incident <id>: Technical Report
## 1. Summary
## 2. Scope
| Entity | Type | Role/criticality | Status | First seen | Last seen | Evidence |
## 3. Timeline (UTC)
| Time | Source | Event | Evidence ref | Fact/Inference | Confidence |
## 4. Attack narrative (ATT&CK)
| Phase / tactic | Technique | Observation | Evidence | Status (confirmed/probable) |
Initial access: <confirmed|probable|unknown> - <basis>
## 5. Detection analysis
- What detected it, when, and after how long (dwell time)
- Earlier signals that existed but did not alert (with why)
- Detection gaps by ATT&CK technique
## 6. Response analysis
- Containment actions (from execution log) with approval and verification times
- Eradication and recovery actions; what was rebuilt vs cleaned
## 7. Indicators (defanged)
| Type | Value | Context | First/last seen |
## 8. Evidence index
| Ref | Description | Location / hash | Collected by | Time | Chain of custody ref |
## 9. Open questions and gaps
```

## 3. Post-incident review (blameless)

```markdown
# Post-incident review: Incident <id>
Meeting date: <date>   Facilitator: <role>   Participants: <teams>
Ground rule: we look at systems and conditions, not individual fault. Decisions are judged by what was known at the time.

## Metrics
| Metric | Value | Target | Notes |
## What went well
## Where we got lucky
## Contributing factors
| Category | Factor | Evidence | Effect |
(Categories: detection coverage, preventive controls, identity, asset/data inventory, process/runbooks, tooling,
staffing/training, third parties, communication.)
## Key decisions revisited
| Decision | Info available then | Outcome | What would help next time |
## Action items
| ID | Title | Type | Owner | Priority | Due | Success criterion | Ticket |
## Follow-up
Review date for action-item status: <date>
```

## 4. Wording guide

| Avoid | Use instead |
|---|---|
| "The attacker stole 2 GB of customer data" (if unproven) | "2.1 GB were transferred to <dest> (proxy logs, ref X). Contents are assessed likely to include …, confidence medium." |
| "No data was exfiltrated" | "No evidence of exfiltration was found in <sources> for <window>. <Sources> were not available." |
| "John failed to apply the patch" | "The patch was pending for 41 days; the patch process lacked an SLA for internet-facing devices." |
| "Sophisticated nation-state attack" | "The activity used <techniques>. Attribution: none / assessed <actor> with <confidence> based on <intel ref>." |
| "Fully remediated" | "Known persistence removed and verified (refs); monitoring continues until <date>." |

Confidence words: `confirmed` (direct evidence), `likely` (multiple consistent indicators), `possible` (single
or weak indicator), `unknown`.

## 5. Metric definitions

| Metric | Formula | Notes |
|---|---|---|
| Dwell time | `Tdetect − T0` | `T0` = earliest confirmed malicious activity; give range if uncertain |
| Time to detect (MTTD contribution) | `Tdetect − T0` | Same as dwell for single incidents; aggregate across incidents for MTTD |
| Time to acknowledge | `Tack − Tdetect` | First human/agent action on the alert |
| Time to declare | `Tdeclare − Tdetect` | |
| Time to contain | `Tcontain − Tdetect` | `Tcontain` = attacker access cut **and verified** |
| Time to eradicate | `Teradicate − Tcontain` | |
| Time to recover | `Trecover − Tdetect` | Business service restored with owner sign-off |
| Scope growth | Final scope count / scope at declaration | Indicates scoping quality |
| Containment verification failures | Count | From containment-orchestrator log |

## 6. Action item quality checklist
- Specific and testable ("Enforce phishing-resistant MFA for all finance roles" not "improve MFA").
- Owner is a team or role that exists and has accepted it.
- Due date realistic; P1 ≤ 30 days.
- Linked to a contributing factor.
- Success criterion can be checked later (control evidence, detection test, tabletop).
