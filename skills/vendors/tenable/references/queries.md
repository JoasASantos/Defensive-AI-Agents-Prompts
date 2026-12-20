# Tenable query and filter recipes

Tenable VM has no findings query language. Recipes below are **vulnerability export filter bodies** (`POST
/vulns/export`, confirmed fields: `severity`, `state`, `since`, `first_found`, `last_found`, `last_fixed`,
`plugin_family`, `num_assets`) and **Explorer UI** steps. Fields marked `TODO-verify` were not confirmed in the
reference page read for this pack: check https://developer.tenable.com/reference/exports-vulns-request-export.
Timestamps are Unix seconds (UTC).

## 1. Open critical/high findings seen in the last 7 days
```json
{"num_assets": 500, "filters": {"severity": ["critical", "high"], "state": ["OPEN", "REOPENED"], "since": <now-7d>}}
```
CLI: `tenable_api.py vulns --since 7d --severity critical high`

## 2. Everything fixed in the last 30 days (remediation verification)
```json
{"filters": {"state": ["FIXED"], "last_fixed": <now-30d>}}
```
CLI: `tenable_api.py vulns --state FIXED --since 30d` (with `state` FIXED, `since` applies to fix time).

## 3. Findings first discovered in the last 24 h (new exposure)
```json
{"filters": {"state": ["OPEN"], "first_found": <now-24h>}}
```

## 4. Findings for a CVE
1. Map CVE → plugin IDs: MCP `plugins_search_plugins` with the CVE, or Explorer **Findings > Vulnerabilities**
   filter **CVE is CVE-2026-XXXX**.
2. Export by plugin: `{"filters": {"plugin_id": [<ids>]}}` (`plugin_id` filter: TODO-verify), or filter the export
   output locally on `plugin.cve`.

## 5. Findings by plugin family (e.g. missing Microsoft patches)
```json
{"filters": {"plugin_family": ["Windows : Microsoft Bulletins"], "severity": ["critical", "high"]}}
```

## 6. High VPR only
`{"filters": {"vpr_score": {"gte": 9.0}}}`: TODO-verify filter name. Fallback: export by severity and filter locally
on `plugin.vpr.score >= 9`.

## 7. Findings on a subnet
`{"filters": {"cidr_range": "10.20.0.0/16"}}`: TODO-verify. Fallback: filter locally on `asset.ipv4`.

## 8. Findings on tagged assets (e.g. internet-facing)
`{"filters": {"tag.Exposure": ["Internet-Facing"]}}`: TODO-verify for vulns export (the v2 **asset** export does not
support `tag.<category>`). UI: Explorer filter **Tag is Exposure:Internet-Facing**.

## 9. One host: all open findings
1. `tenable_api.py assets --limit 5000` → find UUID by hostname / IP.
2. MCP `vm_explorer_list_vulnerabilities` filtered on the asset, or Explorer **Assets > (host) > Vulnerabilities**.

## 10. Assets not authenticated-scanned in 14 days (coverage gap)
Explorer **Assets**: filter **Last Authenticated Scan** older than 14 days. API: asset export with
`last_authenticated_scan_time` filter (Unix seconds, confirmed on asset export v2) and compare locally.

## 11. Assets seen by an agent only vs scanner only
Asset export v2 filter `sources` (`NESSUS_AGENT`, `NESSUS_SCAN`, `AWS`, `PVS`, `WAS`) (confirmed).

## 12. Recently executed scans
`GET /scans?started_from=<now-24h>` → `tenable_api.py scans --since 24h`.

## 13. Exposure of an incident entry host at incident time
Export the host's findings with state `OPEN`,`REOPENED`,`FIXED`; keep rows where
`first_found <= incident_time` and (`state != FIXED` or `last_fixed > incident_time`).

## Explorer UI quick path
**Exposure Management / Vulnerability Management > Explore > Findings** → add filters (Severity, State, CVE, Plugin ID,
VPR, Tag, Last Seen) → **Export** (CSV/JSON) and paste into the agent when no API/MCP access is available.
