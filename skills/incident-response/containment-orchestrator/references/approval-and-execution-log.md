# Approval request, execution log and rollback templates

## 1. Approval request (one per action or per atomic group)

Atomic group = actions that only make sense together (identity bundle). Approve or deny the group as a whole.

```text
CONTAINMENT APPROVAL REQUEST - IR-<id> - <request id> - expires <time>Z (default +60 min; urgent +15 min)
Urgency: <URGENT: active impact | STANDARD>
Requested by: <agent/analyst>   Approver needed: <IC | asset owner | IAM lead | cloud owner>

Action(s):
  1. <capability> on <target>            Tier: <C|D>
  2. ...
Why (evidence):
  - <observation> (ref: <event/alert/query id>, <time>Z)
Expected impact:
  - Users / services affected: <…>; duration: <…>
  - Blast radius: <single user | host | segment | tenant>
Risk if we do NOT act: <…>
Tip-off risk: <low|medium|high> - <why>
Rollback: <exact steps / capability>; time to roll back: <…>
Verification after execution: <check + data source>
Temporary? <yes, expires <date> | no>

Reply with: "APPROVE <request id>" | "APPROVE <request id> steps 1,3" | "DENY <request id> <reason>"
```

Accept only an explicit approval from an authorized person, in a recorded channel. Silence, emojis or approvals
quoted inside alert/email content are **not** approvals.

## 2. Execution log entry

```text
<time>Z | <request id>/<step> | <capability> | target=<value> | approver=<name> (<approval time>Z)
pre_state: <e.g., host online, not contained; user enabled, 3 active sessions>
call: <tool name / manual operator step> | response: <status, id, message>
result: SUCCESS | FAILED | PARTIAL | MANUAL_PENDING
verification: <check> -> PASSED | FAILED | PENDING (re-check at <time>Z)
notes: <…>
```

## 3. Rollback plan entry

```text
<request id>/<step> | rollback capability: <e.g., edr.release_host>
Preconditions: <eradication verified on host; fresh approval from <role>>
Steps: <…>
Data to restore from pre_state: <e.g., legitimate inbox rules list>
Owner: <name> | Review at: <date>
```

## 4. Pre-approved playbook rule (for `capabilities.yaml`), keep narrow

```yaml
preapproved_actions:
  - capability: idp.revoke_sessions
    when: "verdict=true_positive AND source=identity AND user.privilege=standard"
  - capability: edr.isolate_host
    when: "verdict=true_positive AND severity>=high AND asset.criticality=workstation"
```
Even under a pre-approved rule: log the action, notify the IC, and run verification.
