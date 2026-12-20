# Qualys API reference (VMDR VM/PA API + CSAM)

Checked: 2026-12. Official docs: https://docs.qualys.com/en/vm/qweb-all-api/ (VM/PA API) and
https://docs.qualys.com/en/csam/api/ (CSAM). Only confirmed endpoints are listed; versions are tenant-dependent.

## Auth
- **VM/PA API (`/api/<ver>/fo/...`)**: HTTP Basic auth (`-u user:pass`) or session login on `/2.0/` URLs. Header
  `X-Requested-With: <any client name>` is **mandatory**. Newer versions (e.g. host detection v5.0) show
  `Authorization: Bearer <JWT>` in samples; Basic support for those versions: TODO-verify.
  https://docs.qualys.com/en/vm/qweb-all-api/get_started/get_started.htm
- **Gateway / CSAM**: get a JWT: `POST <gateway>/auth` form-encoded `username`, `password`, `token=true`
  (`Content-Type: application/x-www-form-urlencoded`). Token lifetime 4 h. Send as `Authorization: Bearer <JWT>`
  (some pages show the raw token without "Bearer": test). https://docs.qualys.com/en/csam/api/get_started/API_Authentication.htm

## Base URLs
Per platform (pod). Examples: API server `https://qualysapi.qualys.com` (US1), `https://qualysapi.qg2.apps.qualys.com`
(US2); gateway `https://gateway.qg1.apps.qualys.com` (US1). Find yours at https://www.qualys.com/platform-identification/.

## Read endpoints (confirmed)
| Use case | Method + path | Doc |
|---|---|---|
| Host detections (findings per host) | `GET/POST /api/{2.0,3.0,5.0,...}/fo/asset/host/vm/detection/?action=list` | https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm |
| Host list (asset inventory) | `GET/POST /api/{2.0,3.0,4.0,...}/fo/asset/host/?action=list` | https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_list.htm |
| KnowledgeBase (QID details) | `GET/POST /api/2.0/fo/knowledge_base/vuln/?action=list` (newer `/api/4.0/...`) | https://docs.qualys.com/en/vm/api/scans/kbase/knowledgebase.htm |
| CSAM asset search | `POST <gateway>/rest/2.0/search/am/asset` (`pageSize`, `lastSeenAssetId`) | https://docs.qualys.com/en/csam/api/get_started/introduction_to_gav_csam_api_paradigm.htm |

Host detection parameters (confirmed): `ids`, `id_min`, `id_max`, `ips`, `ag_ids`/`ag_titles`, `qids`, `severities`,
`status` (default New, Active, Re-Opened; Fixed must be explicit), `detection_updated_since`/`_before`
(`YYYY-MM-DD[THH:MM:SSZ]`), `truncation_limit` (default 1000), `show_results`, `include_vuln_type`, `show_qds`,
`qds_min`/`qds_max`, `show_tags`, `output_format` (XML default, CSV options).
Host list parameters (confirmed): `ips`, `ids`, `details` (`Basic`, `Basic/AGs`, `All`, `All/AGs`, `None`),
`truncation_limit` (1–1,000,000; 0 = all), `vm_scan_since`.
KB parameters (confirmed): `ids` (QIDs or ranges), `details` (`Basic`, `All`, `None`), `is_patchable`.

## Write / response endpoints (gated, not in the script)
Qualys does not contain threats. Operational writes (scan launch `/api/<ver>/fo/scan/?action=launch`, tag edits,
ignoring detections, **asset purge = tier D**) are TODO-verify per version and must go through the ops credential and
approval. The bundled script implements none of them.

## Pagination
- VM/PA XML: when more than `truncation_limit` records, the response has `<WARNING><CODE>1980</CODE>...<URL>` with the
  next-batch URL (`id_min=<last id + 1>`). Follow it until no WARNING.
- CSAM: `hasMore` + `lastSeenAssetId` in the response; repeat with `?lastSeenAssetId=<id>` (TODO-verify field names in a sample).

## Rate limits
Headers: `X-RateLimit-Limit`, `X-RateLimit-Window-Sec`, `X-RateLimit-Remaining`, `X-RateLimit-ToWait-Sec`,
`X-Concurrency-Limit-Limit`, `X-Concurrency-Limit-Running`. Over the limit → **HTTP 409**. Wait `X-RateLimit-ToWait-Sec`.

## curl examples
```bash
# host detections, critical/high, updated in the last 7 days
curl -s -u "${QUALYS_USERNAME}:${QUALYS_PASSWORD}" -H 'X-Requested-With: curl' \
  "${QUALYS_API_URL}/api/2.0/fo/asset/host/vm/detection/?action=list&severities=4-5&detection_updated_since=2026-12-13&truncation_limit=500"
# host list for an IP
curl -s -u "${QUALYS_USERNAME}:${QUALYS_PASSWORD}" -H 'X-Requested-With: curl' \
  "${QUALYS_API_URL}/api/2.0/fo/asset/host/?action=list&ips=10.0.0.5&details=All"
# KB for a QID
curl -s -u "${QUALYS_USERNAME}:${QUALYS_PASSWORD}" -H 'X-Requested-With: curl' \
  "${QUALYS_API_URL}/api/2.0/fo/knowledge_base/vuln/?action=list&ids=90082&details=All"
# CSAM
TOKEN=$(curl -s -X POST "${QUALYS_GATEWAY_URL}/auth" -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "username=${QUALYS_USERNAME}" --data-urlencode "password=${QUALYS_PASSWORD}" -d token=true)
curl -s -X POST "${QUALYS_GATEWAY_URL}/rest/2.0/search/am/asset?pageSize=100" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json'
```
