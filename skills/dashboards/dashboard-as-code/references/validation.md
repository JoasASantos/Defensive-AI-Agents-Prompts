# Validation, import and rollback

Run these before anyone sees the dashboard. Record results in `details.validation`.

## 1. Static checks (no platform access needed)

```bash
# JSON parses
python3 -m json.tool workbook.json > /dev/null && echo "json ok"

# Kibana NDJSON: every line is a JSON object
python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1]) if l.strip()]; print("ndjson ok")' soc-operations.ndjson

# Secrets scan (should print nothing)
grep -nEi '(api[_-]?key|secret|password|passwd|bearer |authorization|token=|sharedkey|hec[_-]?token|AKIA[0-9A-Z]{16}|xox[bp]-)' *.json *.ndjson

# Write/admin commands in queries (dashboards are read-only; should print nothing)
grep -nE '(\| *collect|\| *outputlookup|\| *delete|\.set-or-append|\.drop |_delete_by_query|DROP TABLE)' *.json *.ndjson

# Script/HTML in text panels (should print nothing)
grep -nEi '<script|javascript:|onerror=|onload=' *.json *.ndjson
```

Structural checks (by reading the file or a small script):
| Platform | Check |
|---|---|
| All | Panel/item IDs unique; every panel title is the spec `question`; every rate panel shows `n` |
| Workbook | Every `{Param}` used in queries is defined in a type 9 item; `timeContextFromParameter` set on time-bound items |
| Studio | Every `dataSources.primary` exists in `dataSources`; every `ds.chain.extend` points to an existing base; every `layout.structure.item` exists; no overlapping `position` rectangles |
| Grafana | Unique `id`; `gridPos` rectangles do not overlap; every `${var}` exists in `templating.list`; `uid` stable |
| Kibana | Every `panelRefName` has a matching reference; every Lens layer references an existing data view id |

## 2. Dry-run every query (`siem.search`)
- Run with the dashboard default time range. Record: rows returned, runtime, errors.
- `0 rows` → check the silence query (`queries.md` §6). Source silent → status `no_data`, route to
  `log-source-onboarding`. Source alive but filter wrong → `needs_field_mapping`.
- Runtime > 10 s at a refresh ≤ 15 min → move to a summary table / accelerated model, or raise the refresh interval.

## 3. Reconcile numbers
- For each KPI tile, run an independent simple count in the search UI for the same window. Accept ± 1 %
  (ingestion lag). Larger gaps usually mean duplicate rows (alert updates counted as alerts) or a time-zone shift.
- Spot-check 3 rows of every drill-down table against the source record.

## 4. Visual review checklist
- [ ] One question per panel, visible as title or description
- [ ] Severity colors match the scale; labels shown next to colors
- [ ] KPI tiles: value, delta, target, n
- [ ] Durations shown as median/P90
- [ ] At most one donut; bars sorted, axis from zero
- [ ] Dark and light theme both readable (contrast ≥ 3:1 for graphics, 4.5:1 for text)
- [ ] "Data as of" / freshness visible
- [ ] Broad-audience views pseudonymize users

## 5. Import (human step, approval if shared)
1. Export the current version of the dashboard, if one exists (rollback copy).
2. Import into a personal / dev workspace or Kibana space with overwrite disabled.
3. Review with the owner; fix; then promote to the shared workspace with approval recorded in the change ticket.
4. Commit spec + generated files under `dashboards/<id>/` with the validation results in the commit message.

## 6. Rollback
- Workbook: restore the previous ARM/gallery JSON or the saved version.
- Splunk Studio: paste the previous source JSON (keep it in Git).
- Grafana: dashboard version history → restore, or re-import the previous JSON with the same `uid`.
- Kibana: re-import `backup.ndjson` with `overwrite=true` (approval required in shared spaces).
