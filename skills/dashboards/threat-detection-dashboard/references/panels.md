# Threat Detection Dashboard: Panel Catalog

| # | Panel id | Question | Data | Viz | Threshold / target | Drill-down |
|---|---|---|---|---|---|---|
| 1 | `enabled_rules` | How many detections are live, and did that change? | rule inventory | stat + delta | — | rule list |
| 2 | `tagged_pct` | Are our rules mapped to ATT&CK? | rules with technique tag / enabled rules | stat (n shown) | ≥ 95 % | untagged rules |
| 3 | `alerts_by_tactic` | Where in the attack lifecycle are we detecting things? | alerts × tactic | bar in kill-chain order | annotate tactics with 0 | alerts for tactic |
| 4 | `rules_by_tactic` | Where do we have detections at all? | enabled rules × tactic | bar | gaps in priority tactics | rules for tactic |
| 5 | `coverage_heatmap` | Which priority techniques are validated, assumed, blind or missing? | rules, tags, tests, source health, hunts, priority list | heatmap tactic × technique with state labels | priority validated ≥ 70 % | rules/tests for cell |
| 6 | `top_firing_rules` | Which rules generate most alerts and are they worth it? | alerts per rule, closures | horizontal bar top 15, label `count · yield% (n)` | yield < 5 % with > 100 alerts = warn | rule alerts |
| 7 | `silent_rules` | Which enabled rules never fired, and why? | rules, alert counts, execution health, source freshness | table with class column | broken classes = 0 | execution log |
| 8 | `rule_health_errors` | Which rules failed to run? | rule execution log | table + stat | 0 | error detail |
| 9 | `detections_deployed` | What did we ship this period? | rules created/modified time, author, technique | timeline/table | target per quarter | rule diff |
| 10 | `mttd_by_tactic` | How long between first malicious event and alert? (TP only) | first event time, alert time | bar median + P90 | org target | incidents |
| 11 | `hunts_outcomes` | What did hunting find? | hunt log: date, hypothesis, techniques, outcome | stacked bar by outcome per month + table | target hunts/quarter | hunt report |
| 12 | `hunt_to_detection` | Do hunts turn into detections? | hunts with "new rule" outcome / hunts completed | stat (n) | ≥ 30 % | rules created from hunts |

## Hunt outcome categories (PEAK-aligned)
`threat_found` (escalated incident), `detection_created`, `visibility_gap_found` (→ `log-source-onboarding`),
`hypothesis_refuted`, `inconclusive`. Colors via Okabe-Ito with labels.

## Building the heatmap
1. Rows = tactics in kill-chain order; columns or cells = techniques (sub-techniques roll up; show "3/5 subs").
2. Cell state from the table in SKILL.md (worst-case wins for multiple rules: one blind rule does not hide a
   validated one; use the best evidence of any rule, but mark blind rules separately in the tooltip).
3. Restrict to priority techniques by default; toggle `variable: scope = priority|all`.
4. Export the same data as an ATT&CK Navigator layer (`techniqueID`, `score`, `color`, `comment`) for
   teams using Navigator; `attack-coverage-mapper` produces this layer.
5. Platforms without native matrix heatmaps (Splunk Studio, Kibana Lens) use a table with cell coloring
   by state or a heatmap with tactic on Y and technique on X.
