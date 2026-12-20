# Trellix API reference (for agents)

Sources (checked 2026-12):
- Official Trellix docs portal: https://docs-dr.trellix.com/docs/edrf-apis (pages "GET - Threats", "GET - Threats by
  ID", "GET - Detections by threat id", "GET - Affected hosts by threat id", "Get Alerts", "POST - Threat
  Remediation", "POST - Host Remediation", "POST - Global-Threats") and the Developer Portal
  https://developer.manage.trellix.com/mvision/apis/home (JavaScript app). The docs portal refused TLS from our
  research client, so **endpoint paths and payloads were confirmed from Trellix's own published sample code**:
  https://github.com/trellix-enterprise/EDR-Integration-Scripts and
  https://github.com/trellix-enterprise/MVISION_EDR_SampleScript (vendor GitHub org), cross-checked with the SEKOIA.IO
  Trellix connector (github.com/SEKOIA-IO/automation-library, `Trellix/client`).
- ePO SaaS: Elastic `trellix_epo_cloud` integration docs and Google SecOps `McAfeeMvisionEPOV2` connector
  (github.com/chronicle/content-hub), both referencing the Trellix Developer Portal.
- ePO on-prem Web API: Trellix "ePolicy Orchestrator Web API Reference Guide" (docs.trellix.com, `TODO-verify` exact
  URL) — commands cross-checked in the Cortex XSOAR `epoV2` integration (github.com/demisto/content, `Packs/epo`) and
  OpenDXL ePO samples (https://opendxl.github.io/opendxl-epo-service-python/).
- Helix: Cortex XSOAR `FireEyeHelix` integration (github.com/demisto/content, `Packs/FireEyeHelix`) and the
  community `mcp-helix` server (IAM flow). Official Helix API reference is in the Helix console (`TODO-verify`).

Anything not confirmed in those sources is marked `TODO-verify`.

## 1. Trellix cloud (EDR + ePO SaaS): IAM client credentials + API key

```bash
TOKEN=$(curl -s -X POST "$TRELLIX_IAM_URL" -u "$TRELLIX_CLIENT_ID:$TRELLIX_CLIENT_SECRET" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "scope=soc.hts.r soc.rts.r soc.act.tg soc.qry.pr" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
```

- Token URL: `https://iam.cloud.trellix.com/iam/v1.0/token` (Trellix samples). Older tenants/integrations use
  `https://iam.mcafee-cloud.com/iam/v1.1/token`. HTTP Basic with client ID/secret; scopes space-separated.
- Every API call: `Authorization: Bearer $TOKEN`, `x-api-key: $TRELLIX_API_KEY`,
  `Content-Type: application/vnd.api+json`.
- Credentials: Developer Portal → Self Service → API Access Management, or IAM → Client Credentials.
- Base URL: the gateway in your onboarding email; docs and samples use `https://api.manage.trellix.com`.

Scopes seen in Trellix samples: `soc.hts.c`/`soc.hts.r` (historical search create/read), `soc.rts.c`/`soc.rts.r`
(real-time search), `soc.act.tg` (threats, alerts, remediation), `soc.qry.pr`, `mi.user.investigate`
(investigations), `mi.user.config`. ePO SaaS: `epo.device.r`, `epo.device.w`, `epo.evt.r`, `epo.tags.r`,
`epo.tags.w`, `epo.taggroup.r`, `epo.taggroup.w`. Which scope gates which endpoint: `TODO-verify`.

### Read endpoints (tiers R/E)

| Use case | Method + path | Notes |
|---|---|---|
| List threats | `GET /edr/v2/threats?sort=-lastDetected&filter=<json>&from=<epoch_ms>&to=<epoch_ms>&page[limit]=&page[offset]=` | `filter` JSON, e.g. `{"severities":["s0","s1","s2","s3","s4","s5"],"scoreRange":[30]}`; `from` applies to `lastDetected` |
| Threat by ID | `GET /edr/v2/threats/{threatId}` | |
| Detections of a threat | `GET /edr/v2/threats/{threatId}/detections?from=&page[limit]=&page[offset]=&sort=firstDetected` | Per-host trace IDs, tags (`@ATE.T...`), host block |
| Affected hosts of a threat | `GET /edr/v2/threats/{threatId}/affectedhosts?from=&page[limit]=&page[offset]=` | `host.maGuid`, hostname, OS, IPs |
| Alerts | `GET /edr/v2/alerts?from=<epoch_ms>&filter=<json>&sort=detectionDate&page[limit]=` | Default sort `-detectionDate`; `meta.totalResourceCount` |
| Real-time search, start | `POST /edr/v2/searches/realtime` body `{"data":{"type":"realTimeSearches","attributes":{"query":"<RTS query>"}}}` | Returns `data.id` |
| Search job status | `GET /edr/v2/searches/queue-jobs/{id}` (do not follow redirects) | HTTP **303** = finished; otherwise `data.attributes.status` |
| Real-time search results | `GET /edr/v2/searches/realtime/{id}/results` | |
| Historical search, start | `POST /edr/v2/searches/historical` body `{"data":{"type":"historicalSearches","attributes":{"query":"ProcessName = x.exe and DeviceName = HOST1","startTime":"<ISO>","endTime":"<ISO>"}}}` | |
| Historical search results | `GET /edr/v2/searches/historical/{id}/results?page[offset]=0&page[limit]=500` | `?output=file&format=csv` returns `file_url` |
| Remediation action history | `GET /edr/v2/remediation/actions?page[limit]=&page[offset]=&sort=` | Audit of who did what |
| Remediation job status | `GET /edr/v2/remediation/queue-jobs/{id}` | |
| Investigation evidence | `GET /edr/v2/investigations/{id}/evidence?evidenceType=Device` | Investigations are created with `POST /edr/v2/investigations` (R*, creates an object) |
| ePO SaaS devices | `GET /epo/v2/devices?page[offset]=&page[limit]=`; `GET /epo/v2/devices/{id}`; `/epo/v2/devices/{id}/installedProducts` | Server-side filter syntax `TODO-verify` (`filter[name][EQ]` works on tags) |
| ePO SaaS events | `GET /epo/v2/events?filter={"GT":{"timestamp":"<ISO>"}}&page[limit]=&page[offset]=` | **3-day retention** |
| ePO SaaS groups / tags | `GET /epo/v2/groups`, `GET /epo/v2/tags?filter[name][EQ]=<name>` | |

### Response endpoints (tier C/D: human approval required)

| Action | Capability | Tier | Method + path + body |
|---|---|---|---|
| Stop process / stop and remove file / quarantine host / unquarantine host, for a threat | `edr.kill_process`, `edr.quarantine_file`, `edr.isolate_host`, `edr.release_host` | C | `POST /edr/v2/remediation/threat` body `{"data":{"type":"threatRemediation","attributes":{"action":"StopProcess\|StopAndRemove\|QuarantineHost\|UnquarantineHost","threatId":"<id>","affectedHostIds":["<affected-host id>"],"processName":"<name>"}}}` |
| Quarantine / unquarantine a host from an investigation | `edr.isolate_host` / `edr.release_host` | C | `POST /edr/v2/remediation/host` body `{"data":{"type":"hostRemediation","attributes":{"action":"QuarantineHost\|UnquarantineHost","investigationId":"<id>","hostIds":["<host guid>"]}}}` |
| Act on search results (kill by name, remove file) | `edr.kill_process`, `edr.quarantine_file` | C (removeFile: D without backup) | `POST /edr/v2/remediation/search` body `{"data":{"type":"searchRemediation","attributes":{"action":"killProcessByName\|removeFile","searchId":"<rts id>","rowIds":["<row id>"],"actionInputs":[{"name":"full_name","value":"<path or name>"}]}}}` |
| Global threat remediation | `edr.quarantine_file` | C/D | docs page "POST - Global-Threats" exists; path and body `TODO-verify` |
| Tag / untag ePO SaaS device (tags often drive policy) | — | C | `POST` / `DELETE /epo/v2/devices/{id}/relationships/assignedTags` body `{"data":[{"type":"tags","id":<tagId>}]}` |
| ePO SaaS response actions | — | C | `POST /epo/v2/response-actions` listed by third-party catalogs only: `TODO-verify` |
| IOC block (hash/domain) | `edr.add_ioc_block` | C | No confirmed public endpoint; TIE reputation via DXL/ePO: `TODO-verify` |

`affectedHostIds` are the `id` values returned by `/threats/{id}/affectedhosts`, not `maGuid`.

## 2. ePO on-prem Web API

- Base: `https://<epo-server>:8443/remote/<command>?:output=json` (HTTP Basic, dedicated ePO user). `core.help` lists
  the commands your user may run; `core.help?command=<name>` shows parameters.
- Read: `system.find?searchText=<host|ip|user>`, `system.findTag`, `system.findGroups`, `epogroup.findSystems`,
  `core.listTables`, `core.executeQuery` (ad-hoc query; parameter names `TODO-verify` with `core.help`),
  `policy.find`, `clienttask.find`, `epo.getVersion`, `issue.listIssues`.
- Response (tier C): `system.applyTag` / `system.clearTag` (`names`, `tagName`), `system.wakeupAgent`,
  `clienttask.run` (`names`, `productId`, `taskId`), `policy.assignToSystem`, `policy.assignToGroup`, `system.move`,
  `repository.pull`. Isolation in ePO-only estates is commonly a tag that assigns a quarantine policy: tagging is then
  a containment action.

```bash
curl -s -u "$EPO_USER:$EPO_PASS" -G "https://$EPO_HOST:8443/remote/system.find" \
  --data-urlencode ":output=json" --data-urlencode "searchText=WS-0142"
```

## 3. Trellix Helix

- Legacy API key: base `https://apps.fireeye.com/helix/id/<helix_id>` (`TODO-verify` regional hosts), header
  `x-fireeye-api-key: $HELIX_API_KEY`.
- Trellix IAM (newer): token from `https://iam.cloud.trellix.com/iam/v1.0/token`, scope `xdr.alr.r` (alerts read),
  headers `Authorization: Bearer`, `X-FeApi-Token: <api key>`, optional `x-tenant-id`; customer ID from
  `GET <base>/helix/api/v1/environment/`; then `<base>/helix/id/<customer_id>/api/...`. Source: community mcp-helix only
  → `TODO-verify`.

| Use case | Method + path (under `/helix/id/<id>`) | Tier |
|---|---|---|
| List alerts | `GET /api/v3/alerts?limit=&offset=&created_at__gte=<ISO>` | R |
| Alert | `GET /api/v3/alerts/{id}`; events `GET /api/v3/alerts/{id}/events`; endpoints `GET /api/v3/alerts/{id}/endpoints`; cases `GET /api/v3/alerts/{id}/cases` | R |
| MQL search | `GET /api/v1/search?query=<MQL>` | R |
| Archive search | `POST /api/v1/search/archive`; `GET /api/v1/search/archive/{id}`; `GET .../{id}/results` | R |
| Event | `GET /api/v1/events/{id}` | R |
| Rules | `GET /api/v1/rules`, `GET /api/v1/rules/{id}` | R |
| Lists (watch/allow lists) | `GET /api/v3/lists`, items `/api/v3/lists/{id}/items` | R; writes C |
| Sensors | `GET /api/v3/sensors` | R |
| Alert notes | `POST /api/v3/alerts/{id}/notes` | R* |
| Suppress alerts | `POST /api/v1/alerts/suppress` | C |

## Pagination

- EDR / ePO SaaS: JSON:API `page[limit]` + `page[offset]`; stop when `links.next` is null or fewer items than
  requested. `meta.totalResourceCount` gives the total. Trellix's own threat monitor uses `page[limit]` up to 10000
  for threats and 5000 for detections; we use 500.
- Search results: `page[offset]`/`page[limit]` on `/results`.
- Helix: `limit` + `offset`.

## Rate limits

HTTP 429 with `Retry-After` (seconds) on EDR APIs (handled in Trellix's samples). Limits are not published:
`TODO-verify`. The script honours `Retry-After`, else exponential backoff.

## curl examples

```bash
H=(-H "Authorization: Bearer $TOKEN" -H "x-api-key: $TRELLIX_API_KEY" -H "Content-Type: application/vnd.api+json")
FROM=$(( ($(date +%s) - 86400) * 1000 ))

# Threats in the last 24 h, newest first
curl -s -g "${H[@]}" "$TRELLIX_API_BASE/edr/v2/threats?sort=-lastDetected&from=$FROM&page[limit]=100&page[offset]=0"
# Affected hosts and detections for one threat
curl -s -g "${H[@]}" "$TRELLIX_API_BASE/edr/v2/threats/<threat_id>/affectedhosts?from=$FROM&page[limit]=100"
curl -s -g "${H[@]}" "$TRELLIX_API_BASE/edr/v2/threats/<threat_id>/detections?from=$FROM&page[limit]=100"

# Real-time search for a hash
curl -s "${H[@]}" -X POST "$TRELLIX_API_BASE/edr/v2/searches/realtime" \
  -d '{"data":{"type":"realTimeSearches","attributes":{"query":"HostInfo hostname, ip_address and Files name, sha256, status, full_name where Files sha256 equals \"<sha256>\""}}}'
curl -s -o /dev/null -w '%{http_code}\n' "${H[@]}" "$TRELLIX_API_BASE/edr/v2/searches/queue-jobs/<id>"   # 303 = done
curl -s -g "${H[@]}" "$TRELLIX_API_BASE/edr/v2/searches/realtime/<id>/results"

# Tier C — quarantine the hosts affected by a threat (ONLY after approval)
curl -s "${H[@]}" -X POST "$TRELLIX_API_BASE/edr/v2/remediation/threat" \
  -d '{"data":{"type":"threatRemediation","attributes":{"action":"QuarantineHost","threatId":"<threat_id>","affectedHostIds":["<affected_host_id>"]}}}'

# Helix (legacy key) alerts since a date
curl -s -G "$HELIX_BASE_URL/api/v3/alerts" -H "x-fireeye-api-key: $HELIX_API_KEY" \
  --data-urlencode "created_at__gte=2026-12-19T00:00:00Z" --data-urlencode "limit=50"
```

## Script

`scripts/trellix_api.py` wraps the EDR read endpoints (`threats`, `threat`, `alerts`, `rts`, `hsearch`,
`actions`), ePO SaaS (`epo-devices`, `epo-device`, `epo-events`), Helix (`helix-alerts`, `helix-alert`,
`helix-search`) and one gated response action (`threat-remediate`) that only runs with
`--execute --confirm <threat_id>`. Standard library only; not tested against a live tenant.
