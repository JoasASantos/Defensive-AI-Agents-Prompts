# Incident status update, exec brief, response plan and decision log templates

Keep updates short, factual and consistent. Times in UTC (add business local time in parentheses for exec
audiences). Mark anything not confirmed as **(unconfirmed)**. Never include secrets, full PII, or live
(refanged) indicators in broad-audience updates.

## 1. Operational status update (incident channel)

```text
[IR-<id>] <SEV#> | <status> | Update #<n> | <yyyy-mm-ddThh:mmZ>
IC: <name> | Scribe: <name> | Next update: <time>Z

WHAT CHANGED SINCE LAST UPDATE
- <fact> (evidence: <ref>)
- <fact>

CURRENT PICTURE
- Scope: hosts <confirmed>/<suspected> | identities <c>/<s> | cloud accounts <c>/<s> | data stores <c>/<s>
- Attacker activity: <active | none seen since hh:mmZ | unknown>
- Initial access: <known: … | hypothesis: … | unknown>
- Business impact: <services affected, users affected>

ACTIONS IN PROGRESS
| # | Action | Owner | Tier | Status | ETA |
|---|--------|-------|------|--------|-----|

DECISIONS NEEDED (from IC / exec)
1. <decision> - options: A / B - recommendation: <A because …> - needed by <time>Z

CLOCKS (verify with legal)
- <regime>: deadline <time>Z (<local>) - status <…>

RISKS / GAPS
- <missing telemetry, unreached owner, unanswered question>
```

## 2. Executive brief (non-technical, ≤ 200 words)

```text
Subject: [Confidential - Incident IR-<id>] Status <n> - <SEV#>

Bottom line: <one sentence: what happened, what it means for the business, whether it is under control>.

Impact now: <services / customers / data affected, in business terms>.
What we are doing: <2–3 bullets, plain language>.
What we need from you: <decisions, approvals, budget, spokesperson> by <time>.
Legal / notification: <counsel engaged; potential obligations under review; next deadline>.
Next brief: <time>.
```
Avoid: speculation on attacker identity, ransom amounts, blame of individuals or teams, technical jargon.

## 3. Response plan (living)

| ID | Phase | Task | Target | Skill / team | Owner | Tier | Approval ref | Status | Verified |
|---|---|---|---|---|---|---|---|---|---|
| C1 | Contain | Isolate confirmed hosts | WS-0142, SRV-12 | containment-orchestrator | | C | | pending | |
| C2 | Contain | Revoke sessions + reset creds | jdoe, svc_backup | containment-orchestrator | | C | | pending | |
| E1 | Eradicate | Remove persistence (scheduled task X) | SRV-12 | endpoint team | | D | | | |
| E2 | Eradicate | Patch initial-access vector | VPN gateway | infra | | change mgmt | | | |
| R1 | Recover | Restore from snapshot T-1 | FS01 | infra | | D | | | |
| M1 | Monitor | Heightened detections for 14 d | IOCs, TTPs | detection eng. | | C | | | |

Phase gates:
- **Contain → Eradicate:** no new attacker activity for ≥ 24 h (SEV1/2) after containment; scope stable.
- **Eradicate → Recover:** all known persistence removed, credentials rotated, entry vector closed, verified.
- **Recover → Close:** business owner sign-off; monitoring period running; tier C changes reverted or formalized.

## 4. Decision log entry

```text
<time>Z | D-<n> | Decision: <what>
Options considered: <A>, <B>, <C>
Rationale: <evidence-based reason; cite refs>
Risks accepted: <…>
Decided by: <name, role> | Recorded by: <scribe>
CSF tag: <RS.MA | RS.AN | RS.CO | RS.MI | RC.RP | RC.CO> | Reversible: <yes/no> | Review at: <time>Z
```

## 5. Timeline entry

```text
<event time>Z | <source system> | <entity> | <event> | <evidence ref / query id> | FACT|INFERENCE | added <time>Z by <who>
```
Rules: sort by event time, not by when it was learned; keep the "added" time for audit; never delete an
entry, mark it `RETRACTED` with a reason.

## 6. Shift handover addendum
- State JSON of `incident-response-commander` (latest)
- Open actions with owners who are going off shift and their replacements
- Pending approvals and who can grant them overnight
- Clocks expiring in the next 24 h
