# Corelight Investigator API and Zeek data access (for agents)

Sources (checked 2026-12):
- Corelight Investigator API: https://eu.investigator.corelight.com/docs/api.html (same doc for all regions)
- Zeek log reference: https://docs.zeek.org/en/master/logs/index.html
- Suricata EVE JSON: https://docs.suricata.io/en/latest/output/eve/eve-json-format.html
- Corelight sensor API client (open source): https://github.com/corelight/corelight-client

Anything not confirmed there is marked `TODO-verify`.

## 1. Corelight Investigator (SaaS) — GraphQL

### Auth
- API keys are created in the Investigator UI (General Settings → API Keys; max 20 active keys per tenant).
- Headers: `Authorization: Bearer $CORELIGHT_INVESTIGATOR_API_KEY`, `Content-Type: application/json`.
- All requests are `POST` to the regional `/graphql` endpoint, **one operation per request** (batching → 403).

### Regional endpoints
| Region | URL |
|---|---|
| Americas (`us`) | `https://api.investigator.corelight.com/graphql` |
| Europe (`eu`) | `https://eu.api.investigator.corelight.com/graphql` |
| Middle East (`me`) | `https://me.api.investigator.corelight.com/graphql` |
| Asia Pacific (`apac`) | `https://apac.api.investigator.corelight.com/graphql` |

### Operations (all read; the API has no response actions)
| Use case | Operation | Notes |
|---|---|---|
| Alerts | query `alerts(alert_filter, offset, size, sort)` | `page_info.total_items`; max 100 per page |
| Detections (correlated alerts) | query `detections(detection_filter, offset, size, sort)` | status, severity (`rank.severity`), `system_names` (sensors) |
| Alert rule metadata | query `alertMetadataList` | Rule definitions (`TODO-verify` arguments) |
| Log search, start | mutation `createLogJob(query, start_ts, end_ts, result_size)` → `job_id` | LogScale syntax; window ≤ 48 h; `result_size` ≤ 5000; Unix seconds |
| Log search, results | query `pollLogJob(job_id, page_size, page_offset)` → `done`, `num_of_events`, `events` | Poll every 1–5 s; jobs deleted after 90 s without polling; `page_size` default 200 (max 750 per reference section, schema says 5000: `TODO-verify`) |

Entities are not a standalone query: they appear as `alert_entity`, `source_entities`, `destination_entities`.
No mutation exists for updating detection or alert status (`siem.update_alert` is manual in the UI).

Restricted functions in API log jobs: `sankey`, `timeChart`, `table`, `worldMap`, `join`, `defineTable`,
`selfJoin`, `lookup`, `transaction`, `correlate`, `bucket`, `accumulate`, `sort`, `array:dedup`, `top`.
`groupBy` is allowed.

### Rate limits
Global across Alerts and Logs, counting successful requests: **50/min, 250/hour, 5000/day**. Exceeding returns
`429 Too Many Requests`, usually with `Retry-After`. The script honours it and backs off on 5xx.

### curl examples
```bash
URL=https://eu.api.investigator.corelight.com/graphql
AUTH="Authorization: Bearer $CORELIGHT_INVESTIGATOR_API_KEY"

# Alerts in the last 24 h with score >= 5
SINCE=$(( $(date +%s) - 86400 ))
curl -s -X POST "$URL" -H "$AUTH" -H "Content-Type: application/json" -d "{
  \"query\": \"query(\$f: AlertFilterInput){ alerts(alert_filter: \$f, offset: 0, size: 100){ page_info{ total_items } alerts{ alert_id score alert_info{ alert_name alert_type } alert_timestamp{ start } alert_entity{ entity_name entity_type } } } }\",
  \"variables\": {\"f\": {\"alert_timestamp\": {\"start\": {\"gte\": $SINCE}}, \"score\": {\"gte\": 5}}}}"

# Log job: who resolved a domain in the last 6 h
END=$(date +%s); START=$(( END - 21600 ))
curl -s -X POST "$URL" -H "$AUTH" -H "Content-Type: application/json" -d "{
  \"query\": \"mutation(\$q: String!, \$s: Int!, \$e: Int!){ createLogJob(query: \$q, start_ts: \$s, end_ts: \$e, result_size: 1000){ job_id } }\",
  \"variables\": {\"q\": \"#path=dns | query=*evil-example.com\", \"s\": $START, \"e\": $END}}"
curl -s -X POST "$URL" -H "$AUTH" -H "Content-Type: application/json" -d '{
  "query": "query($j: String!){ pollLogJob(job_id: $j, page_size: 200, page_offset: 0){ done num_of_events events } }",
  "variables": {"j": "<job_id>"}}'
```
Filter input field names (`alert_timestamp`, `score`, `detection_statuses`, `severity`, `system_names`) follow the
script and the published schema; `TODO-verify` against the schema introspection of your tenant if a call fails.

## 2. Corelight sensor / Fleet Manager

The sensor exposes a REST API used by `corelight-client` (users `admin` and read-only `monitor`). Endpoint paths
are not published as a reference: use `corelight-client --help` on your version (`TODO-verify`). Configuration
changes (Suricata rulesets, Intel files, packages) are tier C: change management, never from an agent.
Smart PCAP retrieval is UI-driven (`TODO-verify` API).

## 3. Open-source Zeek and Suricata (local files)

No API: read the files (read-only mount) with `zeek-mcp` or the script.
- Zeek directories: `<prefix>/logs/current/*.log` (open hour) and `<prefix>/logs/YYYY-MM-DD/<log>.HH:MM:SS-HH:MM:SS.log.gz`.
- Formats: TSV with `#fields` / `#types` headers (`-` unset, `(empty)` empty set) or JSON lines (`LogAscii::use_json=T`).
- Suricata: `eve.json` (one JSON object per line, `event_type` = `alert`, `dns`, `http`, `tls`, `flow`, `fileinfo`).
- Sensor health: `capture_loss.log`, `stats.log`, `reporter.log` — check them before claiming absence.

## Script
`scripts/corelight_zeek_api.py`: `logs`, `top`, `beacon` (local files, TSV/JSON/EVE, `.gz`, stdin) and
`inv-alerts`, `inv-detections`, `inv-logs` (Investigator). Read-only; standard library only; not tested against
a live Investigator tenant.
