# Rapid7 InsightVM query cookbook

InsightVM has no single query language. Three dialects matter to the agent:

| Where | Dialect | Run with |
|---|---|---|
| Bulk Export MCP (local DuckDB over Parquet) | SQL (DuckDB) | `query_rapid7` after an export is loaded; check columns with `get_rapid7_schema` |
| Cloud Integrations API v4 | criteria strings in `{"asset": "...", "vulnerability": "..."}` | `rapid7_insightvm_api.py assets|vulns` |
| Security Console API v3 | JSON search filters `{"filters": [...], "match": "all"}` | `rapid7_insightvm_api.py console-search` |

Checked 2026-12. Column names below come from the Bulk Export agent skill in
https://github.com/rapid7/rapid7-bulk-export-mcp (tables `assets`, `vulnerabilities`, `vulnerability_exceptions`,
`policies`, `vulnerability_remediation`, `asset_software`). Run `get_rapid7_schema` before relying on them: the
schema follows the export version. v4 criteria examples come from the v4 OpenAPI spec; other v4 field names are
`TODO-verify` against the spec's criteria table.

## 1. Bulk Export SQL (DuckDB)

| # | Question | SQL |
|---|---|---|
| 1 | Severity distribution | `SELECT severity, COUNT(*) AS findings FROM vulnerabilities GROUP BY severity ORDER BY findings DESC` |
| 2 | Which assets have CVE-X? | `SELECT a.hostName, a.ip, a.osFamily, v.title, v.firstFoundTimestamp FROM vulnerabilities v JOIN assets a USING (assetId) WHERE list_contains(v.cves, 'CVE-2024-3400')` |
| 3 | Exploitable criticals (exploit or high EPSS) | `SELECT a.hostName, a.ip, v.title, v.cvssV3Score, v.epssscore, v.hasExploits FROM vulnerabilities v JOIN assets a USING (assetId) WHERE v.severity = 'Critical' AND (v.hasExploits OR v.epssscore >= 0.5) ORDER BY v.epssscore DESC LIMIT 200` |
| 4 | Top 20 riskiest assets | `SELECT a.hostName, a.ip, SUM(v.riskScoreV2_0) AS risk, COUNT(*) AS findings FROM vulnerabilities v JOIN assets a USING (assetId) GROUP BY ALL ORDER BY risk DESC LIMIT 20` |
| 5 | Oldest unremediated criticals (age) | `SELECT a.hostName, v.title, v.firstFoundTimestamp, date_diff('day', v.firstFoundTimestamp, now()) AS age_days FROM vulnerabilities v JOIN assets a USING (assetId) WHERE v.severity = 'Critical' ORDER BY age_days DESC LIMIT 100` |
| 6 | Reintroduced vulnerabilities (patch regression) | `SELECT a.hostName, v.title, v.reintroducedTimestamp FROM vulnerabilities v JOIN assets a USING (assetId) WHERE v.reintroducedTimestamp IS NOT NULL ORDER BY v.reintroducedTimestamp DESC` |
| 7 | Findings on internet-facing / tagged assets | `SELECT a.hostName, a.ip, v.title, v.severity FROM vulnerabilities v JOIN assets a USING (assetId) WHERE list_contains(list_transform(a.tags, t -> t.name), 'Internet Facing')` (tag struct fields TODO-verify) |
| 8 | Is a vulnerable product installed (software inventory) | `SELECT a.hostName, s.* FROM asset_software s JOIN assets a USING (assetId) WHERE lower(s.product) LIKE '%log4j%'` (column `product` TODO-verify: run `get_rapid7_schema`) |
| 9 | Accepted-risk findings (exceptions) | `SELECT * FROM vulnerability_exceptions LIMIT 100` then join on `assetId` + `vulnId` |
| 10 | Fix-it list by best solution | `SELECT v.bestSolutionSummary, COUNT(DISTINCT v.assetId) AS assets FROM vulnerabilities v WHERE v.severity IN ('Critical','Severe') AND v.bestSolutionSummary IS NOT NULL GROUP BY 1 ORDER BY assets DESC LIMIT 25` |
| 11 | Context for a host from an EDR alert | `SELECT v.title, v.severity, v.cvssV3Score, v.hasExploits, v.cves FROM vulnerabilities v JOIN assets a USING (assetId) WHERE a.hostName ILIKE 'ws-0142%' OR a.ip = '10.0.0.5'` |

Notes: `cves` is a list column (use `list_contains` / `unnest`). `bestSolution*` columns exist only when the
feature is enabled for the org. No export carries a CISA KEV flag: join KEV yourself (`vuln.intel`).

## 2. Cloud API v4 criteria (`POST /vm/v4/integration/assets` and `/vulnerabilities`)

| # | Question | Body |
|---|---|---|
| 12 | Critical/Severe findings on assets scanned this week | `{"asset": "last_scan_end > 2026-12-13T00:00:00Z", "vulnerability": "severity IN ['Critical', 'Severe']"}` |
| 13 | Vulnerability definitions with CVSS ≥ 9 | `{"vulnerability": "cvss_score >= 9"}` |
| 14 | Linux x86_64 assets with any risk | `{"asset": "os.arch = 'x86_64' && vulnerability.risk > 0.0"}` |
| 15 | Definitions modified recently (new checks) | `{"vulnerability": "modified > 2026-12-01T00:00:00Z"}` |

A `vulnerability` chunk alone filters the findings inside each asset but does not reduce the asset set: add an
`asset` chunk to narrow assets.

```bash
python3 scripts/rapid7_insightvm_api.py assets --asset-criteria "last_scan_end > 2026-12-13T00:00:00Z" \
  --vuln-criteria "severity IN ['Critical', 'Severe']" --limit 200
python3 scripts/rapid7_insightvm_api.py vulns --criteria "cvss_score >= 9" --limit 100
```

## 3. Console API v3 search filters (`POST /api/3/assets/search`)

| # | Question | Filters |
|---|---|---|
| 16 | Asset by IP | `[{"field":"ip-address","operator":"is","value":"10.0.0.5"}]` |
| 17 | Asset by hostname | `[{"field":"host-name","operator":"contains","value":"ws-0142"}]` |
| 18 | Assets with a CVE | `[{"field":"cve","operator":"is","value":"CVE-2024-3400"}]` |
| 19 | High-risk assets in a site | `[{"field":"risk-score","operator":"is-greater-than","value":20000},{"field":"site-id","operator":"in","values":[3]}]` |
| 20 | Assets not scanned in 30 days (coverage gap) | `[{"field":"last-scan-date","operator":"is-earlier-than","value":30}]` |

Operators per field are listed in the v3 spec "Search Criteria" table; `is-greater-than`, `in` and
`is-earlier-than` on these fields are TODO-verify for your console version.

```bash
python3 scripts/rapid7_insightvm_api.py console-search --ip 10.0.0.5
python3 scripts/rapid7_insightvm_api.py console-search --cve CVE-2024-3400 --limit 500
python3 scripts/rapid7_insightvm_api.py console-search --filters-json '[{"field":"last-scan-date","operator":"is-earlier-than","value":30}]'
```
