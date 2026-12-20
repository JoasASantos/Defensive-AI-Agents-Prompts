# Playbook pseudo-spec (vendor-neutral YAML)

This is a **design** format, not an executable one. It is precise enough to build from in any SOAR or low-code
engine and to review in a pull request. Keep one playbook per file, versioned in git.

## Top-level structure

```yaml
playbook:
  name: phishing-submission-triage        # kebab-case, unique
  version: "1.2.0"                        # semver; bump minor on new step, major on new C/D action
  owner: soc-engineering                  # team accountable for maintenance
  description: >-
    One paragraph: trigger, goal, what is automated, what stays human.
  status: shadow                          # draft | shadow | assisted | production | retired
  kill_switch: config.automation_enabled  # when false, every C/D step becomes "recommend only"

trigger:
  type: mailbox                           # alert | schedule | webhook | mailbox | manual | case_event
  source: email.get_message               # capability that produces the payload
  filter: "mailbox == 'phishing@corp' AND NOT subject startswith '[AUTO]'"
  schedule: null                          # cron in UTC for type=schedule, e.g. "0 6 * * 1-5"
  dedupe:
    key: "sha256(email.message_id)"
    window_min: 15
    on_duplicate: link_to_existing_run

config:                                   # all thresholds here, never hard-coded in steps
  prevalence_rare_max: 5
  ti_malicious_min_sources: 2
  approval_timeout_min: 15
  max_hosts_auto_isolate: 1

inputs:                                   # normalized fields the trigger must provide
  - {name: alert.id, type: string, required: true}
  - {name: host.id, type: string, required: false}

steps:            # ordered list; see step types below
  - ...

end_states:
  - {id: closed_fp, verdict: false_positive}
  - {id: closed_btp, verdict: benign_true_positive}
  - {id: escalated_n2, verdict: undetermined}
  - {id: contained_pending_ir, verdict: true_positive}

audit:
  sink: [case, siem]                      # where step logs are written
  fields: [run_id, step_id, capability, inputs_sha256, output_summary, actor, started_at, ended_at, status]
  retain_days: 365

metrics:
  - {name: auto_close_rate, definition: "closed_* without human touch / runs"}
  - {name: approval_latency_p95, definition: "p95(approved_at - requested_at)"}
  - {name: minutes_saved, definition: "runs * manual_minutes - human_touch_minutes", manual_minutes: 18}
  - {name: auto_close_reopen_rate, definition: "auto-closed later reopened as TP / auto-closed", target: "< 0.02"}
```

## Step types

Every step has `id` (snake_case, unique), `type`, and `next` (or branches). Optional on all: `when` (guard
expression), `timeout_s`, `retry`, `on_failure`, `idempotency_key`, `audit_note`.

### action
Calls a capability.
```yaml
- id: get_host
  type: action
  capability: edr.host_info          # must exist in docs/capability-contract.md
  tier: R                            # R | E | C | D (copied from the contract)
  binding: mapped                    # mapped | manual | missing  (resolved via capabilities.yaml)
  with: {host_id: "{{inputs.host.id}}"}
  output: host                       # variable name for later steps
  timeout_s: 30
  retry: {max_attempts: 3, backoff: exponential, base_s: 2, jitter: true, on: [timeout, 429, 5xx]}
  on_failure: continue_with_gap      # continue_with_gap | route_to_human | abort_and_alert
  next: enrich_ti
```

### decision
Branches on normalized, typed fields. **Always** declare `default` for missing/unknown data.
```yaml
- id: gate_asset
  type: decision
  branches:
    - {when: "host.criticality in ['workstation','lab']", next: gate_ti}
    - {when: "host.criticality in ['crown_jewel','server']", next: human_review}
  default: human_review              # unknown criticality → human
```

### approval
Required before any tier C/D action unless `preapproved` matches exactly.
```yaml
- id: approve_isolate
  type: approval
  for_step: isolate_host
  approver_group: soc-l2             # D actions: approver_group + named approver required
  channel: chat_buttons              # chat_buttons | case_task | email_link
  present: [bluf, evidence_top5, blast_radius, rollback_steps, preapproval_check]
  timeout_min: "{{config.approval_timeout_min}}"
  on_timeout: escalate               # C: escalate (+ notify.page if severity>=high, page itself needs confirm); D: abort
  on_reject: escalated_n2
  require_justification: false       # true for tier D
  preapproved:                       # optional, mirrors capabilities.yaml preapproved_actions
    capability: edr.isolate_host
    when: "verdict == 'true_positive' AND severity in ['high','critical'] AND host.criticality == 'workstation'"
  next: isolate_host
```

### human_task
Work the automation cannot do (judgment, unmapped capability).
```yaml
- id: human_review
  type: human_task
  assignee_group: soc-l1
  instructions: "Review enrichment summary; choose verdict."
  form: {verdict: [true_positive, false_positive, benign_true_positive, undetermined], note: text}
  sla_min: 240
  next: route_verdict
```

### ai_step (optional)
Calls an agent skill (e.g. `alert-triage`). Output is **advisory** and schema-validated.
```yaml
- id: ai_triage
  type: ai_step
  skill: alert-triage
  input: "{{alert}}"
  output: triage
  validate: json_envelope_v1         # reject if JSON envelope missing or verdict not in enum
  trust: advisory                    # advisory output may set fields; it cannot approve C/D actions
  on_failure: route_to_human
  next: gate_verdict
```

### loop / parallel
```yaml
- id: enrich_all_iocs
  type: loop
  over: "{{iocs}}"
  max_items: 50                      # cap; overflow → human_task
  concurrency: 5                     # respect TI rate limits
  do: [{capability: ti.lookup, tier: E, with: {indicator: "{{item}}"}}]
  next: gate_ti
```

### wait
Polling with a ceiling (sandbox detonation, scan results).
```yaml
- id: wait_sandbox
  type: wait
  until: "sandbox.status in ['done','failed']"
  poll_s: 30
  max_wait_min: 15
  on_timeout: continue_with_gap
```

### end
```yaml
- id: end_fp
  type: end
  state: closed_fp
  actions: [{capability: siem.update_alert, tier: "R*", with: {status: closed, verdict: false_positive, note: "{{summary}}"}}]
```

## Idempotency rules
- Run key: `sha256(trigger.source + alert.id)`. If a run with the same key is active, link and exit.
- Action key per C step: `<capability>:<target>` (e.g. `edr.isolate_host:host-123`). Before executing, read current
  state; if already in target state, log `skipped_already_applied` and continue.
- Case creation: search for an open case by run key / entity before `case.create`.
- Notifications: one per run per channel, unless severity changes.

## Error handling defaults
| Call type | timeout_s | retries | on_failure |
|---|---|---|---|
| Read (SIEM/EDR/IdP) | 30–60 | 3, exponential | `route_to_human` if a gate depends on it, else `continue_with_gap` |
| Enrichment (TI) | 15–30 | 2 | `continue_with_gap` |
| Sandbox | submit 60 / wait 900 | 1 | `continue_with_gap` |
| Containment (C) | 60 | 2 only if API is idempotent | `abort_and_alert` + verify state after |
| Destructive (D) | n/a | 0 | `abort_and_alert` |
| Notification | 15 | 3 | log and continue |

Post-action verification is mandatory for C/D: re-read state (`edr.host_info` isolation status, IdP account status,
block list contents) and record it.

## Expression conventions
- Variables: `{{step_output.field}}`; config: `{{config.key}}`.
- Operators: `==, !=, in, not in, >=, <=, AND, OR, NOT, startswith, exists()`.
- Never interpolate raw free-text fields (subject, body, command line, URL) into: query strings without escaping,
  shell commands, HTML rendered to approvers without encoding, or LLM instructions (put them in a data block).

## Validation checklist (lint before merge)
- [ ] Every `capability` exists in the contract; tier matches.
- [ ] Every C/D `action` is preceded by an `approval` (or exact `preapproved`) on all paths.
- [ ] Every `decision` has a `default`.
- [ ] Every external call has `timeout_s` and `on_failure`.
- [ ] C/D actions have `idempotency_key` and post-action verification.
- [ ] Every path reaches an `end` state; no orphan steps.
- [ ] `kill_switch` defined; `status` set.
- [ ] Golden test cases listed (TP, FP, BTP, missing data, prompt injection, duplicate, outage).
