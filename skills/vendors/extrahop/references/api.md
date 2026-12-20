# ExtraHop RevealX REST API reference (for agents)

Sources (checked 2026-12):
- RevealX 360 REST API guide: https://docs.extrahop.com/current/rx360-rest-api/ and RevealX Enterprise REST API
  guide: https://docs.extrahop.com/current/rest-api-guide/ (the docs site blocked automated fetches; content was
  confirmed through the sources below).
- ExtraHop's official endpoint references generated from the OpenAPI spec, in
  https://github.com/ExtraHop/agent-skills (`extrahop-rest-api/references/detections.md`, `records.md`,
  `devices.md`) and the attack-investigation skill's `references/api-queries.md` (tested on firmware 26.4).
- ExtraHop's official code samples: https://github.com/ExtraHop/code-examples (`py_rx360_auth`, `search_device`,
  `update_detections`, `tag_device`, `query_records_explore`, `extract_files`, `upload_stix2`).
- On your console: API Explorer `https://<console>/api/v1/explore/`, spec `https://<console>/api/v1/api-docs`.

Anything not confirmed in those sources is marked `TODO-verify`.

## Authentication

**RevealX 360 (OAuth2 client credentials):**
```bash
TOKEN=$(curl -s -X POST "https://$EXTRAHOP_HOST/oauth2/token" \
  -u "$EXTRAHOP_CLIENT_ID:$EXTRAHOP_CLIENT_SECRET" \
  -H "Content-Type: application/x-www-form-urlencoded" -d "grant_type=client_credentials" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
```
Response `access_token`, `expires_in` (cache and renew before expiry). Send `Authorization: Bearer $TOKEN`.
`EXTRAHOP_HOST` is the API hostname shown with the credentials (format like `<tenant>.api.cloud.extrahop.com`).

**RevealX Enterprise / sensors (API key):** `Authorization: ExtraHop apikey=$EXTRAHOP_API_KEY`.

Base path for everything below: `https://$EXTRAHOP_HOST/api/v1`.

Privileges: NDR module access + Full read-only for reads; Packets access for PCAP; Full write for the R*/C
actions below.

## Read endpoints (tiers R/E)

| Use case | Method + path | Notes |
|---|---|---|
| Search detections | `POST /detections/search` body `{"from": -86400000, "until": 0, "limit": 1000, "offset": 0, "filter": {"status": [".none", "new", "in_progress"], "risk_score_min": 60, "types": [...], "categories": [...]}, "sort": [{"field": "mod_time", "direction": "desc"}], "include_activity_log": false}` | `limit` max 20000; `offset` pagination. Replaces deprecated `GET /detections` |
| One detection | `GET /detections/{id}?include_activity_log=true` | Participants (offender/victim), properties, MITRE |
| Related detections | `GET /detections/{id}/related` | |
| Detection notes | `GET /detections/{id}/notes` | |
| Detection types / formats | `GET /detections/formats` | Display names, MITRE mapping |
| Tuning (hiding) rules | `GET /detections/rules/hiding` | `siem.list_rules` |
| Investigations | `POST /investigations/search`, `GET /investigations/{id}`, `GET /detections/{id}/investigations` | |
| Search devices | `POST /devices/search` body `{"filter": {"field": "ipaddr", "operand": "10.1.2.3", "operator": "="}, "active_from": -604800000, "limit": 100, "offset": 0}` | Filter fields include `ipaddr`, `name`, `macaddr`, `discovery_id` (`TODO-verify` full list in explorer) |
| Device details | `GET /devices/{id}` (+ `/devices/{id}/ipaddrs`, `/dnsnames`, `/software`, `/tags`, `/devicegroups`, `/activity`) | `id` = API ID on the device page |
| Device groups | `GET /devicegroups`, `GET /devicegroups/{id}/devices` | |
| Watchlist | `GET /watchlist/devices` | |
| Records (flows, DNS, HTTP, SSL...) | `POST /records/search` body `{"from": -3600000, "until": 0, "types": ["~dns"], "filter": {...}, "limit": 100, "context_ttl": 300000}` or with `"eql": "<EQL>"` | `limit` max 10000; needs Premium Investigation / recordstore |
| Next page of records | `POST /records/cursor?context_ttl=300000` body `{"cursor": "<cursor>"}` | Replaces deprecated `GET /records/cursor/{cursor}` |
| Record formats | `GET /records/formats` | Valid `types` |
| EQL record search | `POST /search/eql/records` body `{"eql": "...", "from": "-1h", "limit": 100}`; schema `GET /search/eql/records/schema` | From ExtraHop's tested allow-list (26.4) |
| Metrics | `POST /metrics`, `POST /metrics/total`, `POST /metrics/totalbyobject`; catalog `GET /metrics/catalog` | Time series per device/network/app |
| Packets (PCAP) | `GET /packets/search?from=-10m&until=0&ip1=10.1.2.3&port1=443&output=pcap&limit_bytes=50MB` or `POST /packets/search` | Binary response; `bpf`, `ip2`, `port2`; `output=pcapng&include_secrets=true` embeds TLS secrets (sensitive) |
| Appliance info | `GET /extrahop`, `GET /networks` | Platform, version |

## Response / write endpoints (tier R*/C — approval or audit required)

| Action | Capability | Tier | Method + path |
|---|---|---|---|
| Update detection (status, resolution, assignee, ticket) | `siem.update_alert` | R* | `PATCH /detections/{id}` body `{"status": "in_progress"|"closed"|"acknowledged"|"new", "resolution": "action_taken"|"no_action_taken", "assignee": "...", "ticket_id": "..."}` |
| Add detection note | `siem.update_alert` | R* | `PUT /detections/{id}/notes` |
| Create / update investigation | `case.create` / `case.update` | R* | `POST /investigations`, `PATCH /investigations/{id}` |
| Tag a device | — (annotation) | R* | `POST /tags/{tag_id}/devices` body `{"assign": [<device_id>]}` (`TODO-verify` body) or `POST /devices/{id}/tags/{tag_id}` |
| Add device to watchlist / remove | — (annotation) | R* | `POST /watchlist/device/{id}` / `DELETE /watchlist/device/{id}` |
| Create tuning (hiding) rule | `siem.deploy_rule` | C | `POST /detections/rules/hiding` (delete: `DELETE /detections/rules/hiding/{id}`) |
| Upload threat collection (STIX) | — | C | `POST /threatcollections` (multipart; RevealX 360) |
| Delete investigation | — | D | `DELETE /investigations/{id}` |

There is **no blocking or isolation endpoint**: ExtraHop is passive. Containment goes through the EDR/firewall
packs (or ExtraHop's own integrations, configured in the console).

## Pagination

- Detections, devices, investigations: `offset` + `limit` in the body; loop until fewer than `limit` returned.
- Records: first `POST /records/search` with `context_ttl`; response has `cursor` (and `total`); continue with
  `POST /records/cursor` until no records are returned or the cursor expires.

## Rate limits

General limits are not publicly documented (`TODO-verify`). **Record queries** are limited to about one per 10 s
(HTTP 429 "maximum number of record queries... refresh period is 10 seconds", per ExtraHop's tested agent skill):
wait at least 10 s and retry; a 429 is not "no data". Never run unfiltered 24 h+ aggregations over `~http`,
`~flow` or `~ssl_open` (ExtraHop reports this returned 503 and stalled a console). The script backs off on 429. Packet searches are bounded by
`limit_bytes` (default 100MB) and `limit_search_duration` (default 5m).

## curl examples

```bash
# Open high-risk detections, last 24 h
curl -s -X POST "https://$EXTRAHOP_HOST/api/v1/detections/search" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"from": -86400000, "until": 0, "limit": 200, "filter": {"risk_score_min": 60, "status": [".none", "new", "in_progress"]}}'

# Device by IP
curl -s -X POST "https://$EXTRAHOP_HOST/api/v1/devices/search" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"filter": {"field": "ipaddr", "operand": "10.1.2.3", "operator": "="}, "limit": 10}'

# DNS records for a domain, last 7 days
curl -s -X POST "https://$EXTRAHOP_HOST/api/v1/records/search" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"from": "-7d", "until": 0, "types": ["~dns_request"], "filter": {"field": "qname", "operator": "=", "operand": "evil.example"}, "limit": 500}'

# PCAP for one host pair, last 10 minutes (sensitive)
curl -s -G "https://$EXTRAHOP_HOST/api/v1/packets/search" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode from=-10m --data-urlencode until=0 --data-urlencode ip1=10.1.2.3 \
  --data-urlencode ip2=198.51.100.7 --data-urlencode output=pcap -o case-123.pcap
```

Record filters: `{field, operator, operand}` or `{"operator": "and"|"or"|"not", "rules": [...]}`; `operand` must
be a string; `in` takes only object operands (device group, locality), so use an `or` of `=` rules for value lists;
add `"aggregations": {"fields": [...]}` to group (then `limit` caps the number of groups). Field names are
record-type specific: `~http` `host`, `uri`, `userAgent`, `clientAddr`, `serverAddr`, `serverPort`; `~ssl_open`
`host` (SNI), `ja4Fingerprint`, `certificateIsSelfSigned`; `~flow` `senderAddr`, `receiverAddr`, `receiverPort`,
`bytes`, `ex.isSuspicious`. DNS field names (`qname` above) are `TODO-verify`: read
`GET /search/eql/records/schema?record_types=~dns_request` first.

## Script

`scripts/extrahop_api.py` wraps the read endpoints (`detections`, `detection`, `devices`, `device`, `records`,
`eql`, `investigations`, `pcap`) and two gated write actions (`update-detection`, `watchlist-add`) that only run
with `--execute --confirm <id>`. Works with RevealX 360 (client credentials) or Enterprise (API key). Standard
library only; not tested against a live console.
