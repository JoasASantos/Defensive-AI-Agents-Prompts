# Dashboard spec schema (vendor-neutral)

One YAML file per dashboard is the source of truth. Every dashboards skill in this repository emits this
format; `dashboard-as-code` compiles it per platform and `html-dashboard-generator` renders it offline.

## Schema

```yaml
dashboard:
  id: kebab-id                      # stable; becomes Grafana uid / Workbook name / Splunk dashboard id
  title: "SOC Operations"
  description: "Queue health, speed and quality of the SOC"   # optional
  audience: soc_lead                # soc_lead | analyst | ciso | board | engineering
  owner: "soc-engineering"          # optional: team that maintains it
  refresh: 15m                      # 1m..24h; exec dashboards: 24h
  timezone: UTC
  time_range: {default: 7d, compare: previous_period}   # compare: previous_period | same_period_last_year | none
  variables:
    - {name: severity, type: multi, values: [critical, high, medium, low], default: all}
    - {name: business_unit, type: query, query: {kql: "...", spl: "...", esql: "..."}}
  sections:                         # become rows (Grafana), groups/tabs (Workbooks), tabs (Studio)
    - title: "Queue health"
      panels:
        - id: oldest_open_alert_age          # unique snake_case
          question: "Is anything aging past SLA right now?"
          metric:
            name: "Oldest open alert age"
            definition: "now() - min(created_time) over alerts with status in (new, in_progress)"
            unit: minutes                     # count | percent | minutes | hours | days
            aggregation: count                # count | sum | median | p90 | ratio
            numerator: "..."                  # required when aggregation = ratio
            denominator: "..."                # required when aggregation = ratio
            exclusions: "test alerts, tag=simulation"
          viz: stat                           # stat | timeseries | bar | stacked_bar | table | heatmap | gauge | donut
          queries: {kql: "...", spl: "...", esql: "..."}
          thresholds: [{op: ">=", value: 30, color: warn}, {op: ">=", value: 60, color: bad}]
          target: {value: 15, direction: lower_is_better}   # lower_is_better | higher_is_better
          drilldown: {type: query, target: "open_alerts_table", pass: [severity]}  # dashboard | query | url
          min_sample: 20                      # rates with n below this render neutral "n too small"
          width: 6                            # optional, in 24-column units
          annotation: "Plain-language note shown under the panel"
          needs_validation: false             # true when a query was translated, not tested
```

## Defaults

| Key | Default |
|---|---|
| `refresh` | `15m` operational, `24h` for `ciso` / `board` |
| `time_range.default` | `7d` operational, `90d` executive |
| `time_range.compare` | `previous_period` |
| `timezone` | `UTC` |
| `min_sample` | `20` |
| `width` | stat 4, timeseries 12, bar 8, table 24, heatmap 24 |

## Color tokens (use names in specs, hex in platform output)

| Token | Hex | Use |
|---|---|---|
| `critical` | `#7F1D1D` | severity |
| `high` | `#DC2626` | severity |
| `medium` | `#F59E0B` | severity |
| `low` | `#2563EB` | severity |
| `informational` | `#6B7280` | severity |
| `good` | `#15803D` | status / threshold |
| `warn` | `#B45309` | status / threshold |
| `bad` | `#B91C1C` | status / threshold |
| `neutral` | `#6B7280` | n too small, no target |
| `cat1..cat8` | `#0072B2 #E69F00 #009E73 #CC79A7 #56B4E9 #D55E00 #F0E442 #000000` | Okabe-Ito categorical |

Severity is ordinal: keep the order dark-red → red → amber → blue → grey even if you rebrand, and always print
the label next to the color (WCAG 1.4.1). On dark backgrounds lighten `critical` to `#F87171`-range only if
contrast < 3:1; keep the order.

## Dataviz rules (lint)

1. One question per panel; the question is the panel description.
2. Durations: median and P90, never mean alone (security durations are long-tailed).
3. Every rate shows its denominator (`n=`). Below `min_sample`, render neutral.
4. KPI tiles show: value, delta vs comparison period (arrow + %), target, n.
5. Bars start at zero, sorted descending, top 10 + "Other".
6. Max one donut per dashboard, ≤ 5 slices, parts of a whole only, never over time.
7. Time series: one unit per axis, target as a horizontal line, gaps shown (no interpolation over missing data).
8. ≤ 12 panels per section; > 30 total → split dashboards by audience.
9. UTC everywhere; show "data as of" timestamp.
10. No 3D, no dual axes with different units unless labeled clearly; no rainbow scales.

## Full example (excerpt)

```yaml
dashboard:
  id: soc-operations
  title: "SOC Operations"
  audience: soc_lead
  refresh: 15m
  time_range: {default: 7d, compare: previous_period}
  variables:
    - {name: severity, type: multi, values: [critical, high, medium, low]}
  sections:
    - title: "Speed"
      panels:
        - id: mtta_p90
          question: "Are we acknowledging high and critical alerts fast enough?"
          metric: {name: "MTTA P90", definition: "P90 of (first_ack_time - created_time) for alerts created in range, severity in (critical, high)", unit: minutes, aggregation: p90}
          viz: stat
          queries:
            kql: |
              SecurityIncident
              | where CreatedTime {TimeRange}
              | summarize arg_max(LastModifiedTime, *) by IncidentNumber
              | where Severity == "High" and isnotempty(FirstModifiedTime)
              | extend tta = datetime_diff('minute', FirstModifiedTime, CreatedTime)
              | summarize p90_tta = percentile(tta, 90), n = count()
            spl: |
              `notable` | search urgency IN ("critical","high")
              | eval tta=(review_time-_time)/60
              | stats perc90(tta) AS p90_tta count AS n
            esql: |
              FROM .alerts-security.alerts-default
              | WHERE kibana.alert.severity IN ("critical","high") AND kibana.alert.workflow_status_updated_at IS NOT NULL
              | EVAL tta = DATE_DIFF("minute", @timestamp, kibana.alert.workflow_status_updated_at)
              | STATS p90_tta = PERCENTILE(tta, 90), n = COUNT(*)
          thresholds: [{op: ">=", value: 30, color: warn}, {op: ">=", value: 60, color: bad}]
          target: {value: 30, direction: lower_is_better}
          drilldown: {type: query, target: "unacked_high_alerts", pass: [severity]}
          min_sample: 20
          annotation: "P90 means 9 in 10 high/critical alerts were acknowledged within this time."
```

Field names above are common defaults (Sentinel `SecurityIncident`, Splunk ES notables, Elastic Security
alerts). **Validate every field name against your schema** before compiling; `FirstModifiedTime` and
`review_time` vary by version and workflow.
