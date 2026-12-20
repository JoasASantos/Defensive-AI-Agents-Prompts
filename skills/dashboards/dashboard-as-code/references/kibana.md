# Kibana (Elastic) dashboards: saved objects NDJSON outline

Kibana dashboards are **saved objects**: a data view, one object per Lens visualization (or panels embedded by
value), and a dashboard object whose `panelsJSON` places them on a 48-column grid. The full Lens state is
verbose and changes between versions, so the reliable method is **template-from-export**: build one panel of each
type in the UI of the target Kibana version, export it, and let this skill fill the template from the spec.

## Object graph

```
index-pattern (data view)  <── references ── lens (one per panel)  <── references ── dashboard
   id: secops-alerts                         id: <dashboard-id>-<panel-id>            id: <dashboard-id>
```

## NDJSON skeleton (one JSON object per line in the real file; pretty-printed here)

```json
{"type":"index-pattern","id":"secops-alerts","attributes":{"title":".alerts-security.alerts-*","timeFieldName":"@timestamp","name":"Security alerts"},"references":[]}
```

```json
{
  "type": "lens",
  "id": "soc-operations-alerts_by_severity",
  "attributes": {
    "title": "Is alert volume changing? (alerts by severity)",
    "description": "Alerts per interval by kibana.alert.severity. Bars start at zero.",
    "visualizationType": "lnsXY",
    "state": {
      "datasourceStates": {
        "formBased": {
          "layers": {
            "layer1": {
              "columnOrder": ["col_time", "col_sev", "col_count"],
              "columns": {
                "col_time": {"label": "@timestamp", "dataType": "date", "operationType": "date_histogram",
                             "sourceField": "@timestamp", "isBucketed": true, "params": {"interval": "auto"}},
                "col_sev": {"label": "Severity", "dataType": "string", "operationType": "terms",
                            "sourceField": "kibana.alert.severity", "isBucketed": true,
                            "params": {"size": 5, "orderBy": {"type": "column", "columnId": "col_count"}, "orderDirection": "desc"}},
                "col_count": {"label": "Alerts", "dataType": "number", "operationType": "count",
                              "sourceField": "___records___", "isBucketed": false}
              }
            }
          }
        }
      },
      "visualization": {
        "preferredSeriesType": "bar_stacked",
        "layers": [{"layerId": "layer1", "layerType": "data", "seriesType": "bar_stacked",
                    "xAccessor": "col_time", "splitAccessor": "col_sev", "accessors": ["col_count"],
                    "palette": {"type": "palette", "name": "default"}}],
        "legend": {"isVisible": true, "position": "bottom"}
      },
      "query": {"language": "kuery", "query": ""},
      "filters": []
    }
  },
  "references": [
    {"type": "index-pattern", "id": "secops-alerts", "name": "indexpattern-datasource-layer-layer1"}
  ]
}
```

```json
{
  "type": "dashboard",
  "id": "soc-operations",
  "attributes": {
    "title": "SOC Operations",
    "description": "Each panel answers one question. UTC. Rates show n.",
    "timeRestore": true, "timeFrom": "now-7d", "timeTo": "now",
    "refreshInterval": {"pause": false, "value": 900000},
    "optionsJSON": "{\"useMargins\":true,\"syncColors\":true,\"hidePanelTitles\":false}",
    "panelsJSON": "[{\"type\":\"lens\",\"panelIndex\":\"p1\",\"gridData\":{\"x\":0,\"y\":0,\"w\":24,\"h\":15,\"i\":\"p1\"},\"panelRefName\":\"panel_p1\",\"embeddableConfig\":{}}]",
    "kibanaSavedObjectMeta": {"searchSourceJSON": "{\"query\":{\"language\":\"kuery\",\"query\":\"\"},\"filter\":[]}"}
  },
  "references": [
    {"type": "lens", "id": "soc-operations-alerts_by_severity", "name": "p1:panel_p1"}
  ]
}
```

Notes:
- `panelsJSON`, `optionsJSON` and `searchSourceJSON` are **JSON strings inside JSON**: serialize, then escape.
- Reference names: Kibana 8.x uses `"<panelIndex>:panel_<panelIndex>"` in the dashboard references and
  `panelRefName: "panel_<panelIndex>"` in `panelsJSON`. Confirm against an export from your version.
- Grid is 48 columns wide. Spec widths (24-col) × 2. KPI tiles `w: 8–12, h: 6–8`; time series `w: 24–48, h: 12–15`.
- Viz types: `lnsMetric` (stat, supports trendline and color by value), `lnsXY` (line/bar/area, `bar_horizontal`
  for ranked lists), `lnsDatatable`, `lnsHeatmap`, `lnsGauge`, `lnsPie` (shape `donut`; one per dashboard max).
- Severity colors: in Lens, assign per-term colors in the XY layer (`colorMapping`/`palette` depends on version) or
  use a Kibana runtime field + color rules in the Datatable. Validate after import; palettes are the part most often
  lost between versions.

## ES|QL panels (Kibana 8.11+)

When the stack supports ES|QL in Lens, a panel can be built from the spec's `esql` query directly: in the UI create
the visualization from Discover (ES|QL mode) → "Save to dashboard", then export. The saved Lens state uses
`datasourceStates.textBased` with the ES|QL query string. Prefer this for panels whose logic (percentiles, ratios,
`EVAL` buckets) is hard to express in form-based Lens.

```esql
FROM .alerts-security.alerts-default
| WHERE @timestamp >= ?_tstart AND @timestamp < ?_tend
| STATS alerts = COUNT(*) BY kibana.alert.severity
| SORT alerts DESC
```
(`?_tstart` / `?_tend` bind to the dashboard time picker in recent versions; on older versions rely on the
implicit time filter on `@timestamp`. Validate in your version.)

## Import / export

```bash
# Import into a dev space first; overwrite=false prevents clobbering an existing dashboard ID
curl -sS -X POST "$KIBANA_URL/s/dev/api/saved_objects/_import?overwrite=false" \
  -H "kbn-xsrf: true" -H "Authorization: ApiKey $KIBANA_API_KEY" \
  --form file=@soc-operations.ndjson

# Export the current version before changing it (rollback copy)
curl -sS -X POST "$KIBANA_URL/s/prod/api/saved_objects/_export" \
  -H "kbn-xsrf: true" -H "Content-Type: application/json" -H "Authorization: ApiKey $KIBANA_API_KEY" \
  -d '{"objects":[{"type":"dashboard","id":"soc-operations"}],"includeReferencesDeep":true}' > backup.ndjson
```
The API key comes from the operator's environment, never from the NDJSON file or the spec.
