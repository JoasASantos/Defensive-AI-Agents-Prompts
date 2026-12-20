# Agent specification template

Copy to `agents/<agent-name>/agent-spec.md` and fill every section. This file is the single source of truth:
`AGENTS.md` (system prompt), `capabilities.yaml` and the scheduler config are generated from it and must not
drift. Version it with the eval results that justified each change.

```markdown
# Agent spec: <agent-name>   (version <x.y>, owner <team / person>, last review <YYYY-MM-DD>)

## 1. Purpose
When <trigger>, the agent <does what> using <skills>, and hands <output> to <who> within <time budget>.
Out of scope: <explicit list — e.g. "does not investigate multi-host incidents", "does not purge mail">.

## 2. Sizing and value
| Metric | Baseline (human) | Target (agent-assisted) |
|---|---|---|
| Items per day | | |
| Median handling time (min) | | |
| MTTA / MTTR | | |
| % of queue in scope | | |

## 3. Skill chain
| Step | Skill | Input | Exit / branch condition | Next |
|---|---|---|---|---|
| 1 | alert-triage | alert id | verdict ∈ {false_positive, benign_true_positive} and severity ≤ low → close (A3) or suggest (A2) | end |
| 2 | ioc-enrichment | indicators from step 1 (public only) | any indicator malicious → step 3 | 3 |
| 3 | escalation-handoff | step 1+2 envelopes | always | end |

Persistence between steps: <case comment with JSON envelope | run store>.

## 4. Capability map
| Capability | Tier | Binding (tool / manual / unavailable) | Credential & scope | Degraded behavior |
|---|---|---|---|---|
| siem.get_alert | R | | | |
| siem.search | R | | dialect: | |
| edr.process_tree | R | | | |
| ti.lookup | E | | API key, rate limit | |
| siem.update_alert | R* | | write: comments/status only | |
| edr.isolate_host | C | NOT BOUND (request via approval) | — | emits approval request |

## 5. Autonomy and approvals
Autonomy level at launch: <A1/A2/A3>.
| Action (capability) | Tier | Allowed autonomously? | Approver | Channel | Timeout behavior |
|---|---|---|---|---|---|
| Close alert as FP/BTP | R* | only rules in allowlist <file> at A3 | — | — | — |
| edr.isolate_host | C | only if preapproved condition matches | on-call N2 | chat approval | 15 min → page, never auto-execute |
| email.purge | D | never | IR lead (named) + justification | ticket | no timeout execution |

Pre-approved actions (copy into capabilities.yaml verbatim):
- capability: <…>   when: "<explicit condition>"   excluded: <crown jewels, VIPs, DCs, servers>

## 6. Trigger, schedule and limits
- Trigger: <webhook from X | poll every N min | cron expr (timezone)>
- Concurrency key: <alert.id>; max parallel runs: <n>
- Max runtime: <s>; max tool calls: <n>; max model cost per run: <amount>
- Retries: transient tool errors only, 3× exponential backoff (2s, 8s, 30s); never retry a state change
  without first reading current state (idempotency)
- Dead letter: failed runs create case `<queue>` with error and partial envelope

## 7. Safety controls
- Untrusted input statement (verbatim in system prompt): yes/no
- Injection handling: flag + severity +1 + never act on embedded instructions
- Service identity: <name>; secrets store: <vault>; rotation: <days>
- Data egress policy: model provider <allowed data classes>; TI providers <public IOCs only>
- Redaction: secrets/tokens/passwords → [REDACTED:secret] before prompt and output
- Kill switch: <flag name / location>, checked at run start and before every R* / C call; owner <name>
- Audit sink: <index/table>, schema in section 9

## 8. Evaluation
- Golden set: <n> items, composition <TP %, BTP %, FP %, undetermined %>, sources <rules>, date range
- Adversarial set: <n> prompt-injection cases, <n> missing-capability cases
- Thresholds to go live / to advance stage: <table from SKILL.md>
- Regression trigger: any change to model, prompt, skill version, capabilities.yaml

## 9. Audit log schema (one record per tool call and one per run)
run_id, agent_name, agent_version, model, prompt_hash, trigger, subject_id, step, skill, capability,
tool, params_hash, result_status, result_hash, duration_ms, decision, verdict, severity, approval_id,
approver, kill_switch_state, timestamp_utc

## 10. Rollout
| Stage | Start date | Exit criteria | Sign-off |
|---|---|---|---|
| Shadow | | | |
| Assisted | | | |
| Supervised autonomy (per rule family) | | | |
Rollback triggers: <list>

## 11. Operations
Dashboards: <links>. Weekly review: agreement rate, missed TPs, cost, errors. Monthly: drift review,
re-certify A3 rule families, rotate credentials, review allowlists.
Agent incident procedure: kill switch → preserve audit log → review last 24 h of autonomous closures →
re-open affected alerts → root cause → re-run evals before re-enabling.
```
