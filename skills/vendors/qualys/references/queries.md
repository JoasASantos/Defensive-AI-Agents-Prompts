# Qualys query recipes (API parameters and QQL)

API parameters are confirmed in the Qualys VM/PA API docs (checked 2026-12). QQL token names vary by module
(VMDR vs CSAM) and release: those marked `TODO-verify` must be checked with the QQL token help (type in the search bar
and pick from the autocomplete). Dates are UTC.

## API (host detection: `/api/<ver>/fo/asset/host/vm/detection/?action=list`)

1. **Severity 4–5, updated in the last 7 days**
   `severities=4-5&detection_updated_since=<YYYY-MM-DD>&status=New,Active,Re-Opened`
   CLI: `qualys_api.py detections --since 7d --severities 4-5`
2. **All findings on one IP, including fixed**
   `ips=10.0.0.5&status=New,Active,Re-Opened,Fixed`
3. **Which hosts have these QIDs**
   `qids=90082,91234&status=New,Active,Re-Opened`
4. **Confirmed only (exclude potential)**
   `include_vuln_type=confirmed` (values: confirmed, potential)
5. **With QDS (detection score), only QDS ≥ 90**
   `show_qds=1&qds_min=90`
6. **Fixed in the last 30 days (remediation verification)**
   `status=Fixed&detection_updated_since=<now-30d>`
7. **Findings for an asset group**
   `ag_titles=Internet-Facing` (or `ag_ids=...`)

## API (host list: `/api/<ver>/fo/asset/host/?action=list`)
8. **Hosts scanned since yesterday**: `vm_scan_since=<YYYY-MM-DD>&details=Basic`
9. **Host details for an IP range**: `ips=10.20.0.1-10.20.0.254&details=All`

## API (KnowledgeBase: `/api/<ver>/fo/knowledge_base/vuln/?action=list`)
10. **QID details with CVEs, CVSS, threat intel**: `ids=90082&details=All`
11. **Patchable QIDs in a range**: `ids=1-200&is_patchable=1&details=Basic`

## QQL (VMDR / CSAM UI)
12. **Active critical vulns on internet-facing assets**
    `vulnerabilities.vulnerability.criticality:CRITICAL and asset.tags.name:"Internet-Facing" and vulnerabilities.status:ACTIVE` (TODO-verify tokens)
13. **Assets with a given CVE**
    `vulnerabilities.vulnerability.cveIds:"CVE-2026-12345"` (TODO-verify)
14. **CISA KEV vulns still open**
    `vulnerabilities.vulnerability.threatIntel.cisaKnownExploitedVulns:true and vulnerabilities.status:ACTIVE` (TODO-verify)
15. **Assets not scanned in 14 days (CSAM)**
    `lastVmScanDate < now-14d` / `agent.lastCheckedIn < now-14d` (TODO-verify)

## Manual export
VMDR > Vulnerabilities: enter the QQL, then **Download** (CSV) and paste into the agent when no API access exists.
