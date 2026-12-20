# Purple exercise report templates

## Metric definitions (keep identical across exercises)
| Metric | Definition |
|---|---|
| Valid procedures (N) | Procedures executed as planned (excludes `invalid`, `unverifiable`) |
| Visibility rate | Procedures with telemetry `full` or `partial` / N |
| Full visibility rate | Telemetry `full` / N |
| Prevention rate | `blocked` / N |
| Detection rate (specific) | `alert_specific` / N |
| Detection rate (any) | (`alert_specific` + `alert_generic`) / N |
| TTD | first alert time − executed_at, per detected procedure; report p50 and p90 in minutes |
| TTR | first analyst triage action time (case status change / comment) − first alert time; blind mode only |
| Chain linking | Yes if ≥ 2 phases were grouped into one incident by SOC/correlation |
| Success criteria met | Per phase, from the plan |

## Executive summary template
```
We emulated <actor/scenario> across <k> phases (<N> procedures) on <dates>, with the SOC <blind/informed>.
Visibility <x>% | detected <y>% (specific <z>%) | prevented <p>% | median time to detect <t> min.
Versus <previous exercise> (<overlap> common procedures): detection <+/-d> pts.

Top risks:
1. <phase/technique>: <what an attacker could do undetected>, fix <backlog id> due <date>.
2. …
3. …

Decisions / support needed: <budget, data source, headcount, policy change>.
```

## Backlog ticket template
```
Title: [PT-BL-<n>] <technique> <short gap>  (P<1-3>)
Technique: <T-ID> <name>
Root cause: <no_rule | rule_logic | suppressed | field_missing | no_telemetry | pipeline_delay | response_gap | process_gap>
Evidence: proc <id> executed <UTC> on <host>; telemetry <query ref/result>; alerts <none | ids>
Proposed fix: <rule idea / parser fix / log source / playbook change>
Acceptance test: re-run <proc id> (marker <...>) → expected alert <rule> within <SLO>
Owner: <team>   Due: <date>   Re-test scheduled: <date>
```

## Results matrix legend
- telemetry: full | partial | none | unknown
- prevention: blocked | not_blocked | n/a
- detection: alert_specific | alert_generic | none | unknown
- response: triaged_in_slo | triaged_late | not_triaged | n/a
- result: met | partially_met | not_met | exceeded | invalid
