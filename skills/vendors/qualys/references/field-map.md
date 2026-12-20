# Qualys field map (host detection XML → OCSF / ECS)

Source: `HOST_LIST_VM_DETECTION_OUTPUT/RESPONSE/HOST_LIST/HOST` (host) and `.../HOST/DETECTION_LIST/DETECTION`
(finding), as converted to JSON by `qualys_api.py`. Check against a sample from your subscription.
OCSF class: Vulnerability Finding (2002).

| Qualys field | OCSF | ECS | Notes |
|---|---|---|---|
| `HOST.ID` | `device.uid` | `host.id` | Qualys host ID |
| `HOST.IP` | `device.ip` | `host.ip` | |
| `HOST.DNS` / `HOST.NETBIOS` | `device.hostname` | `host.hostname` | |
| `HOST.OS` | `device.os.name` | `host.os.full` | |
| `HOST.TRACKING_METHOD` | `device.type` (context) | — | IP, DNS, NETBIOS, AGENT |
| `HOST.LAST_VM_SCANNED_DATE` | `device.last_seen_time` | — | Coverage check |
| `DETECTION.QID` | `finding_info.product_uid` | `vulnerability.id` (scanner id) | Map to CVE via KB |
| KB `VULN.CVE_LIST.CVE.ID` | `vulnerabilities[].cve.uid` | `vulnerability.id` | Several per QID |
| KB `VULN.TITLE` | `finding_info.title` | `vulnerability.description` (short) | |
| `DETECTION.TYPE` | `confidence` (Confirmed=high, Potential=low) | — | Also Info |
| `DETECTION.SEVERITY` (1–5) | `severity_id` (1→1 … 5→5 approx.) | `vulnerability.severity` | 5 = urgent |
| `DETECTION.STATUS` | `status` | — | New, Active, Re-Opened, Fixed |
| `DETECTION.FIRST_FOUND_DATETIME` | `finding_info.first_seen_time` | `event.created` | |
| `DETECTION.LAST_FOUND_DATETIME` | `finding_info.last_seen_time` | — | |
| `DETECTION.LAST_FIXED_DATETIME` | `end_time` | — | |
| `DETECTION.PORT`, `PROTOCOL` | `dst_endpoint.port` | `destination.port`, `network.transport` | |
| `DETECTION.QDS` | `risk_score` | — (keep as `qualys.qds`) | 1–100 |
| `DETECTION.RESULTS` | `raw_data` | `message` | Untrusted; may contain secrets |
| KB `VULN.CVSS_V3.BASE` | `vulnerabilities[].cve.cvss[].base_score` | `vulnerability.score.base` | |
