# SOC Operations Dashboard: Panel Catalog

Pick ≤ 12 per view. Each panel has one question. `Data` lists the neutral fields required; map them to
local names (Sentinel `SecurityIncident`, Splunk ES `notable` + `incident_review`, Elastic
`.alerts-security.alerts-*` / cases, ServiceNow `sn_si_incident`, TheHive `case`).

| # | Panel id | Question | Data | Viz | Threshold / target | Drill-down |
|---|---|---|---|---|---|---|
| 1 | `open_queue_by_sev` | How many incidents are open right now, by severity? | status, severity | stat ×4 (one per severity) | critical > 0 unassigned = bad | list of open incidents |
| 2 | `oldest_open_by_sev` | How long has the oldest open incident of each severity waited? | created, status, severity | stat with age | SLA table (warn/bad) | incident detail |
| 3 | `sla_breaches` | How many incidents breached ack or resolve SLA this period? | created, first_ack, closed, severity | stat + delta | 0 crit/high = good; ≥ 3 = bad | breach table |
| 4 | `alert_volume_trend` | Is alert volume rising, and from which severity? | alert time, severity | stacked bar per day | annotate > 2σ days | alerts for that day |
| 5 | `alert_volume_by_source` | Which products generate the load? | product/source | horizontal bar (top 10) | none | alerts by source |
| 6 | `mtta_trend` | Are we acknowledging fast enough? | created, first_ack, severity | timeseries median + P90, target line | per-severity ack SLA | slowest 20 incidents |
| 7 | `mttr_by_sev` | How long do we take to close, per severity? | created, closed, severity | bar (median) with P90 marker | resolve SLA | slowest 20 |
| 8 | `fp_rate_per_rule` | Which rules waste analyst time? | rule_id, rule_name, classification | horizontal bar, top 15 by FP count, label `FP% (n)` | > 80 % with n ≥ 20 = bad | rule's closed incidents |
| 9 | `escalation_rate` | Are we escalating the right amount? | escalated flag / tier | stat + trend | < 2 % or > 30 % = warn | escalated cases |
| 10 | `automation_rate` | How much work do playbooks remove? | automation flag, closed_by | timeseries touchless % and assisted % | target ≥ 40 % touchless | playbook runs |
| 11 | `workload_per_analyst` | Is work balanced across the shift? (leads only) | owner, status, shift roster | bar per analyst (pseudonymized on shared screens) | > 20 open = bad | owner's queue |
| 12 | `classification_mix` | What fraction of closures are TP / BTP / FP / undetermined? | classification | 100 % stacked bar per week (donut allowed, ≤ 5 parts) | undetermined > 10 % = warn | closures by class |
| 13 | `breach_table` | Which incidents are breaching now? | id, severity, age, owner, status | table sorted by age desc | row color by severity + text label | incident |
| 14 | `reopen_rate` | Are we closing incidents too early? | reopened flag | stat | > 5 % = warn | reopened cases |

## Lifecycle timestamp rules
- `created`: incident creation in the case tool (not first event time). Detection delay (MTTD) belongs in
  `soc-metrics-report` or `threat-detection-dashboard`.
- `first_ack`: first of (owner assigned to a human, status changed out of New). Playbook assignment does not count.
- `closed`: last close if reopened. Merged duplicates are excluded from MTTx.
- Business hours vs 24×7: state which in the annotation; most SOC SLAs are wall-clock.

## Wallboard variant (no PII)
Panels 1, 2, 3, 4, 6, 10 and 13 with owner column removed; 5-minute refresh on pre-aggregated data.
