# Platform notes: Splunk Simple XML, Google SecOps, limits and gotchas

## Microsoft Sentinel / Azure Monitor Workbooks
- Save path: Sentinel → Workbooks → Add workbook → Edit → Advanced editor (`</>`) → paste the gallery template
  JSON (`references/workbook.json`) → Apply → Save. For Git, wrap in an ARM template
  (`Microsoft.Insights/workbooks`, `kind: shared`, `serializedData` = the JSON string, `sourceId` = workspace ID,
  `category: sentinel`) and deploy with your pipeline.
- Item types: `1` text (Markdown), `3` query, `9` parameters, `10` metric, `11` links/tabs, `12` group.
  Tabs = a links item (type 11, style `tabs`) setting a parameter + groups with `conditionalVisibility`.
- Time: `{TimeRange}` in `where` clauses plus `timeContextFromParameter`; `{TimeRange:grain}` for `bin()`.
- Thresholds live in grid formatters (`formatter: 18` thresholds, `8` heatmap/bar); tiles use `tileSettings`.
- Previous-period comparison is not built in: compute it in KQL (see `queries.md`).
- Limits: query results capped (~10k rows for grids); avoid > 20 query items per tab for load time.

## Splunk Dashboard Studio
- Create → Dashboard Studio → Grid or Absolute layout → Source (`{}`) → paste `references/dashboard-studio.json`.
- Use one **base search** (`ds.search`) + **chain searches** (`ds.chain`, `extend`) per data domain; base searches
  should end in `fields`/`table`, not raw events, or chains are slow and truncated.
- Expensive metrics: use `tstats` over accelerated data models (`Authentication`, `Endpoint`, `Network_Traffic`)
  or a summary index fed by a scheduled saved search; reference with `ds.savedSearch` for heavy panels.
- Colors: `majorColor` / `rowBackgroundColors` with `rangeValue(...)` contexts; `seriesColorsByField` for series.
- Drill-downs: `eventHandlers` with `drilldown.linkToSearch`, `drilldown.linkToDashboard`, `drilldown.setToken`.

## Splunk Simple XML (legacy)
Use only if Dashboard Studio is unavailable. Mapping: `<row><panel><single>` (stat, with `rangeValues` /
`rangeColors`), `<chart>` with `charting.chart` = `line|column|bar|pie`, `<table>` with `<format type="color">`.
Colors: `<option name="rangeColors">["0x15803D","0xB45309","0xB91C1C"]</option>` with
`<option name="rangeValues">[30,60]</option>`. Base search: `<search id="base">` + `<search base="base">`.
Escape `<`, `>` and `&` in queries (`&lt;`) or wrap in `<![CDATA[ ... ]]>`.

## Grafana
- Import: Dashboards → New → Import → upload `references/grafana.json` → map `DS_LOGS` to your data source.
  For Git, use provisioning (`/etc/grafana/provisioning/dashboards`) or the dashboard HTTP API with a service
  account token held by the pipeline, never in the JSON.
- Grid is 24 columns; `gridPos.y` stacks rows. `row` panels group sections.
- Query shape depends on the plugin: Azure Monitor (`azureLogAnalytics.query`, macros `$__timeFilter(col)`),
  Elasticsearch (Lucene query + metrics/bucketAggs, or ES|QL on recent plugin versions), Splunk plugin (SPL string),
  Loki (LogQL). Translate the spec query to the plugin's dialect and mark `needs_validation`.
- Thresholds: `fieldConfig.defaults.thresholds.steps` (first step `value: null` = base color).
- Previous-period: duplicate the query with `timeShift` on a second target (relative time "7d" shift).

## Kibana
See `references/kibana.md`.

## Google Security Operations (SecOps / Chronicle)
- **Native dashboards** (current): each chart is a search/stats query in YARA-L 2.0 over UDM (and entity / rule
  detection data), with `match`, `outcome`, `order`, `limit` sections. Build charts in the UI
  (Dashboards → Create → Add chart → query), then use the dashboard **Export / Import** (JSON) to move them
  between tenants and keep them in Git. Verify the import/export format in your tenant version.
- Example chart query (top users with failed logins; validate fields and syntax in your tenant):
  ```
  metadata.event_type = "USER_LOGIN"
  security_result.action = "BLOCK"
  $user = target.user.userid
  match:
    $user
  outcome:
    $failures = count(metadata.id)
  order:
    $failures desc
  limit:
    10
  ```
- Detection metrics: query the rule detections data source (detections by rule, severity, time) rather than raw UDM.
- **Legacy (Looker-based) dashboards** exist in older tenants: they use LookML explores; treat them as read-only
  and rebuild in native dashboards rather than porting.
- Colors and thresholds are set per chart in the UI; record the intended thresholds in the chart description so
  reviewers can check them.

## Common gotchas (all platforms)
| Gotcha | Fix |
|---|---|
| Counting alert *updates* instead of alerts (Sentinel `SecurityIncident`, ES notables) | Deduplicate with `arg_max(LastModifiedTime, *) by IncidentNumber` / `dedup rule_id` / latest status |
| Time zone mismatch between tiles and charts | Force UTC in dashboard settings and in `bin()`/`span` |
| Percent of zero denominator shows 0 % | Return null and render "n too small / no data" |
| Long-tail durations hidden by averages | Median + P90 |
| Panels silently empty after a schema change | `noDataMessage` / "No data" text that says "check connector", plus the validation dry-run |
