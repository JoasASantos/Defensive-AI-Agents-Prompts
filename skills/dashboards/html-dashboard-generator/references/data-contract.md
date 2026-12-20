# Data contract for `dashboard-template.html`

The template reads one JSON object from `<script type="application/json" id="dashboard-data">`. Everything
it renders comes from this object. Keep it small (< 5 MB); pre-aggregate in the SIEM, don't embed raw events.

```json
{
  "meta": {
    "title": "SOC Operations",                    // required
    "subtitle": "Weekly review",
    "period": "Last 7 days vs previous 7 days",
    "generated_at": "2026-12-20T09:00:00Z",       // UTC
    "data_as_of": "2026-12-20T08:55:00Z",         // latest event time in the exports
    "source": "Sentinel export (SecurityIncident), Jira export",
    "mock": false,                                // true → "MOCK DATA" badge + [MOCK] in tab title
    "min_sample": 20                              // rates with n below this are shown neutral "n too small"
  },
  "kpis": [
    {"id": "mtta_p90", "label": "MTTA P90", "question": "Are we acknowledging fast enough?",
     "value": 24, "unit": "min", "previous": 31, "target": 30,
     "direction": "lower_is_better",               // or higher_is_better
     "n": 118,                                     // required when unit is "%"
     "thresholds": {"warn": 30, "bad": 60}}        // lower_is_better: >= warn → warn; higher_is_better: < warn → warn, <= bad → bad
  ],
  "charts": [
    {"id": "volume", "type": "line", "title": "Alerts per day", "question": "Is volume changing?",
     "unit": "alerts", "target": null,
     "x": ["2026-12-14", "2026-12-15"],
     "series": [{"name": "high", "color": "sev-high", "values": [9, null]}]},   // null = gap, never interpolated
    {"id": "fp_by_rule", "type": "bar", "title": "FP by rule", "question": "Which rules waste time?",
     "unit": "closed as FP",
     "bars": [{"label": "Rule A", "value": 61, "color": "sev-medium", "n": 70}]}  // pre-sorted descending, ≤ 12 bars
  ],
  "tables": [
    {"id": "oldest_open", "title": "Oldest open alerts", "question": "What is aging past SLA?",
     "columns": [{"key": "id", "label": "Alert", "type": "string"},          // string | number | severity
                 {"key": "severity", "label": "Severity", "type": "severity"},
                 {"key": "age_h", "label": "Age (h)", "type": "number"}],
     "rows": [{"id": "ALR-1043", "severity": "high", "age_h": 30.5}]}       // first 1000 rows rendered
  ],
  "definitions": [{"term": "MTTA P90", "text": "90th percentile of acknowledgement time minus creation time."}]
}
```
(Comments above are explanatory; the real JSON must not contain comments.)

## Color tokens
Only these tokens are accepted (anything else falls back to neutral grey, so data cannot inject CSS):
`sev-critical`, `sev-high`, `sev-medium`, `sev-low`, `sev-informational`, `st-good`, `st-warn`, `st-bad`,
`st-neutral`, `cat1` … `cat8` (Okabe-Ito). Light and dark values are defined in the template's CSS variables.

## Chart types
Only `line` and `bar` are supported on purpose. Ranked categories → `bar`; trends → `line`; parts of a whole
with ≤ 5 parts → `bar` with a percent unit (no pie). Heatmaps → a `table` with a severity or number column.

## Mapping from the dashboard spec YAML
| Spec `viz` | Contract |
|---|---|
| `stat`, `gauge` | `kpis[]` (value, previous from the comparison period, target, thresholds, n) |
| `timeseries` | `charts[]` type `line` |
| `bar`, `stacked_bar`, `donut` | `charts[]` type `bar` (stacked → one bar chart per stack group, or a table) |
| `table`, `heatmap` | `tables[]` |
| `question`, `annotation`, `metric.definition` | `question` on the item; definitions go to `definitions[]` |

## Escaping rules (the builder applies them)
- In the embedded JSON replace `<` → `\u003c`, `>` → `\u003e`, `&` → `\u0026`, U+2028/U+2029 → escapes. This keeps
  `</script>` or `<!--` inside data from breaking out of the data block.
- The renderer only uses `textContent`, `createElement` and `setAttribute` with fixed attribute names; it never
  uses `innerHTML`, `eval`, or data-derived URLs, styles or event handlers.
- The page's Content-Security-Policy is `default-src 'none'` plus inline style/script: no network requests, no
  external fonts, images or scripts, so a leaked file cannot beacon out.
