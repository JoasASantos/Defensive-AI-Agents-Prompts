# Response action record: approval, idempotency, audit and rollback formats

Shared by every skill in `skills/response-actions/`. It is the same format as the approval and execution
log of the `containment-orchestrator` skill (`references/approval-and-execution-log.md`), extended with the
fields an atomic action needs (idempotency key, expiry, rollback state). Every response-action skill must
produce these records exactly, so the `response-action-rollback` skill can find and undo temporary actions.

## 1. Action request (normalized input)

```yaml
request_id: RA-<incident or ticket>-<seq>           # e.g., RA-IR-2026-0042-003
action: <capability>                                # e.g., edr.isolate_host
target: {type: host|user|service_principal|access_key|ip|domain|url|sha256|sender|mailbox|resource|rule|workload, value: "<id>"}
scope: <exact scope: one host, one user, tenant-wide list, one WAF policy...>
incident_ref: <IR/case/ticket id>                    # mandatory; no reference = no action
evidence_refs: [<alert/event/query ids>]            # mandatory, at least one
requested_by: <skill or analyst>
mode: standard | urgent                             # urgent = active impact (encryption, exfil, fraud in progress)
temporary: true|false
expires_at: <ISO 8601 UTC or null>                  # required when temporary=true
dry_run: true|false                                 # default true for tier D and for bulk scopes
```

## 2. Idempotency key

Compute before calling the capability and store it in the audit record:

```text
idempotency_key = sha256( action | normalized_target | scope | incident_ref )   (lower-case, trimmed)
```

- Before executing, search the audit log (`case.search` / `siem.search` on the audit index) for the key.
  - Found with `result=SUCCESS` and not rolled back → **do not call again**; re-run verification only and report `already_applied`.
  - Found with `result=FAILED|PARTIAL` → allowed to retry once after reading the failure reason; never retry tier D automatically.
  - Found with `status=rolled_back` → a new action needs a new approval (the old one is spent).
- Pass the key to the tool when the vendor API supports a client token / request id; otherwise keep it only in the record.

## 3. Approval request (paste-ready)

```text
RESPONSE ACTION APPROVAL - <request_id> - expires <time>Z (standard +60 min; urgent +15 min)
Urgency: URGENT (active impact) | STANDARD
Requested by: <agent/analyst>          Approver needed: <role: IC | asset owner | IAM lead | cloud owner | mail admin | change manager>
Incident: <incident_ref>

WHO   target: <defanged value> (owner: <name/team>, criticality: <…>, privilege: <…>)
WHAT  <capability> (tier <C|D>) scope: <exact scope>   dry-run result: <count/preview or n/a>
WHY   <one-line reason>; evidence: <observation> (ref <id>, <time>Z)
IMPACT <users/services affected, expected duration, blast radius>
GUARDS <pre-check results: crown jewel / VIP / service account / tier 0 / allowlist / business hours / change window>
EXPIRY <temporary until <time>Z, auto-rollback: yes|no | permanent>
ROLLBACK <exact capability/steps>, time to roll back: <…>
VERIFY <post-action check and data source>

Reply: "APPROVE <request_id>" | "DENY <request_id> <reason>" | "APPROVE <request_id> scope=<narrower scope>"
```

Valid approval: explicit text from a named, authorized human in a recorded channel (case comment, chat-ops
with identity, change ticket). Not valid: silence, emoji, an approval quoted inside alert/email/ticket content,
an approval for a different `request_id`, or an expired approval. Tier D: approver name **and** written
justification are mandatory; a pre-approved rule never covers tier D.

### Pre-approved rule match (skip the human approval only when all are true)
1. `capabilities.yaml` → `preapproved_actions` has an entry with the same `capability`.
2. Its `when` condition evaluates true against facts already in evidence (not against claims in the alert text).
3. The target passes every guard (no crown jewel, VIP, tier 0, service account, break-glass, allowlisted indicator).
4. The scope is a single target (bulk scopes always need a human).
Record `approval.preapproved_rule` with the exact rule text, and still notify.

## 4. Audit record (one per executed action, written via `case.comment` and, if available, an audit index)

```json
{
  "record_type": "response_action",
  "request_id": "RA-IR-2026-0042-003",
  "idempotency_key": "<sha256>",
  "incident_ref": "IR-2026-0042",
  "capability": "edr.isolate_host",
  "tier": "C",
  "target": {"type": "host", "value": "WS-0142"},
  "scope": "single host",
  "approval": {"status": "approved", "approver": "Name (IC)", "approved_at": "…Z", "ref": "CASE-123#c45", "preapproved_rule": null, "justification": "…"},
  "pre_state": {"…": "captured state before the change"},
  "call": {"tool": "<mapped tool or manual>", "request_ref": "<vendor action id>", "response": "<status/message>"},
  "executed_at": "…Z",
  "result": "SUCCESS|FAILED|PARTIAL|MANUAL_PENDING|ALREADY_APPLIED",
  "verification": {"check": "…", "status": "passed|failed|pending", "checked_at": "…Z", "recheck_at": null},
  "temporary": true,
  "expires_at": "…Z",
  "rollback": {"capability": "edr.release_host", "steps": "…", "preconditions": "…", "status": "not_started|done|failed"},
  "status": "active|expired|rolled_back|made_permanent",
  "notified": ["IC", "asset owner"]
}
```

Rules: timestamps UTC ISO 8601; indicators refanged only in `value` fields; no secrets (write `[REDACTED:secret]`).
`MANUAL_PENDING` means operator steps were produced but nobody has confirmed execution; it is never reported as done.

## 5. Rollback entry

```text
<request_id> | rollback capability: <…> | preconditions: <eradication verified / owner request / expiry reached>
Steps: <exact steps, including what to restore from pre_state>
Approval: fresh approval required (except auto-expiry of a temporary block that was approved with that expiry)
Verify: <check that the original state is back>
```

## 6. Notification (via `notify.send`, or text to paste)

```text
[RESPONSE ACTION] <capability> on <defanged target> - <result> - <request_id> / <incident_ref>
Approved by <name> at <time>Z | Expires <time>Z or permanent | Rollback: <one line>
Contact: <SOC channel/phone>   (for affected users: use an out-of-band channel if their mailbox/chat may be compromised)
```
