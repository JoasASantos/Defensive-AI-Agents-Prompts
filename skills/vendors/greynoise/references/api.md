# GreyNoise API v3 reference (for the agent)

Docs: https://docs.greynoise.io/docs/using-the-greynoise-api, GNQL reference https://docs.greynoise.io/reference/gnqlv3query,
v2→v3 matrix https://docs.greynoise.io/docs/v2-v3-api-migration-matrix. Checked 2026-12.

## Auth
- API key in a header named `key` (case-insensitive): `key: $GREYNOISE_API_KEY`. Also send `Accept: application/json`.
- Base URL: `https://api.greynoise.io` (single global endpoint; no regional clouds documented).
- Keys are per user; there are no OAuth scopes. Entitlements depend on the plan (Enterprise, Community, add-ons
  such as BSI, Callback, Sessions). A 403 usually means the entitlement is missing.

## Read endpoints (confirmed)
| Use case | Method + path | Notes |
|---|---|---|
| Single IP context (scanner + business service) | `GET /v3/ip/{ip}` | `?quick=true` → classification / trust level only |
| Multi IP lookup | `POST /v3/ip` | Body `{"ips": ["1.1.1.1", ...]}`, up to 10,000; `?quick=true` supported; `request_metadata.ips_not_found` lists misses |
| GNQL search | `GET /v3/gnql` | Params: `query` (required), `size` (1–10000), `scroll`, `quick`, `format` (`json`/`csv`), `exclude`, `datasets`, `observed_by` |
| GNQL metadata (faster, no raw data) | `/v3/gnql/metadata` | Method TODO-verify (GET in SDKs) |
| GNQL stats (aggregations) | `/v3/gnql/stats` | Method TODO-verify (GET with `query`, `count`) |
| Tags | `/v3/tags` | Method and params TODO-verify |
| CVE search | `/v3/cves` | Method and params TODO-verify |
| IP timeline | `/v3/noise/ips/{ip}/timeline` | Listed as "unchanged" in the matrix; params (`days`, `field`) TODO-verify |
| Community lookup | `GET /v3/community/{ip}` | Free tier, weekly quota, reduced fields; replaced by `/v3/ip/{ip}` for paid plans |
| Health | `/ping` | Checks the key |

Deprecated (do not use): all `/v2/*` endpoints, `/v3/similarity/*`.

## Response actions
None in the public API documented for this pack. GreyNoise blocklists and alert rules exist (the official MCP
server exposes `create-blocklist`, `update-blocklist`, `delete-blocklist`, `create-alert` …), but their REST
endpoints are **TODO-verify** and the script does not implement them. Treat any blocklist change as tier C
(`fw.block_indicator`) and delete as tier D.

## Pagination
GNQL: response `request_metadata` holds `scroll` and `complete`. Repeat the same `query` with `scroll=<token>`
until `complete` is true. A **206** status means partial results due to plan limits. `format=csv` cannot use `scroll`.

## Rate limits
Not published; plan-dependent. Community endpoints follow weekly free limits. Handle HTTP 429 with backoff
(the script honours `Retry-After`). Use multi lookup for bulk instead of looping.

## curl examples
```bash
curl -s -H "key: $GREYNOISE_API_KEY" -H "Accept: application/json" \
  "https://api.greynoise.io/v3/ip/203.0.113.7"

curl -s -X POST -H "key: $GREYNOISE_API_KEY" -H "Content-Type: application/json" \
  "https://api.greynoise.io/v3/ip?quick=true" -d '{"ips":["203.0.113.7","198.51.100.9"]}'

curl -s -G -H "key: $GREYNOISE_API_KEY" "https://api.greynoise.io/v3/gnql" \
  --data-urlencode 'query=cve:CVE-2024-3400 last_seen:7d' --data-urlencode 'size=1000'
```

## Script
`scripts/greynoise_api.py` (stdlib only, read-only): `ip`, `multi`, `gnql`, `stats`, `timeline`, `community`, `ping`.
Subcommands that hit TODO-verify endpoints (`stats`, `timeline`) say so in their help text; confirm on first use.
