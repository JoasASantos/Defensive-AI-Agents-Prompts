# Proofpoint API reference (TAP v2, TRAP, Isolation)

Checked: 2026-12. Only endpoints confirmed in the official TAP API documentation are listed; everything else is `TODO-verify`.
Docs index: https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation

## Authentication

| Item | Value |
|---|---|
| Base URL | `https://tap-api-v2.proofpoint.com` (single global host for TAP v2) |
| Auth | HTTP Basic: TAP service principal as user, secret as password, over TLS |
| Credential | TAP Dashboard → Settings → Connected Applications → create a service credential |
| Scope | TAP credentials are read-only. There are no per-endpoint scopes |
| Env vars (script) | `PROOFPOINT_SERVICE_PRINCIPAL`, `PROOFPOINT_SERVICE_SECRET`, optional `PROOFPOINT_BASE_URL` |

```bash
curl -s --user "$PROOFPOINT_SERVICE_PRINCIPAL:$PROOFPOINT_SERVICE_SECRET" \
  "https://tap-api-v2.proofpoint.com/v2/siem/clicks/permitted?format=JSON&sinceSeconds=3600"
```

## Read endpoints (tier R / E)

| Use case | Method + path | Key params | Rate limit (rolling 24 h) | Doc |
|---|---|---|---|---|
| All threat messages + clicks | `GET /v2/siem/all` | one of `interval` (ISO 8601, 30 s–1 h), `sinceSeconds`, `sinceTime`; `format=JSON`; `threatType` (`url`,`attachment`,`messageText`); `threatStatus` (`active`,`cleared`,`falsePositive`) | 1,800 (shared pool, see below) | SIEM_API |
| Permitted clicks + delivered messages | `GET /v2/siem/issues` | same | 1,800 | SIEM_API |
| Delivered threat messages | `GET /v2/siem/messages/delivered` | same | 1,800 | SIEM_API |
| Blocked threat messages | `GET /v2/siem/messages/blocked` | same | 1,800 | SIEM_API |
| Permitted clicks | `GET /v2/siem/clicks/permitted` | same | 1,800 (own pool) | SIEM_API |
| Blocked clicks | `GET /v2/siem/clicks/blocked` | same | 1,800 | SIEM_API |
| Forensics (sandbox evidence) | `GET /v2/forensics` | `threatId` **or** `campaignId`; `includeCampaignForensics=true` (threat only) | 50 per `threatId` (single-threat); 1,800 for campaign-level | Forensics_API |
| Campaign IDs in a window | `GET /v2/campaign/ids` | `interval` (30 s–1 day), `size` (≤200, default 100), `page` | 50 | Campaign_API |
| Campaign details | `GET /v2/campaign/{campaignId}` | none | unthrottled | Campaign_API |
| Threat summary | `GET /v2/threat/summary/{threatId}` | none | unthrottled | Threat_API |
| Very Attacked People | `GET /v2/people/vap` | `window` = 14/30/90 (required), `size` (default 1000), `page` | 50 | People_API |
| Top clickers | `GET /v2/people/top-clickers` | `window` = 14/30/90, `size` (default 100, max 200), `page` | 50 | People_API |
| Decode URL Defense links | `POST /v2/url/decode` body `{"urls": [...]}` | auth optional (fewer fields without it) | 1,800 per credential | URL_Decoder_API |

Doc pages: `https://help.proofpoint.com/Threat_Insight_Dashboard/API_Documentation/<SIEM_API|Forensics_API|Campaign_API|Threat_API|People_API|URL_Decoder_API>`.
Other documented TAP APIs not wrapped by the script: Reports API, Email Bomb Events API, Supplier Threat Protection API (`TODO-verify` paths).

### SIEM API behaviour
- Response JSON always contains `queryEndTime`, `messagesDelivered`, `messagesBlocked`, `clicksPermitted`, `clicksBlocked` (arrays can be empty).
- **No pagination.** One call returns everything in its window; windows are at most 1 hour; lookback is 7 days.
  Walk longer ranges in consecutive 1 h `interval`s, and save `queryEndTime` as the next start when polling.
- Default `threatStatus` is `active` + `cleared`. Add `threatStatus=falsePositive` to see FP-reclassified threats.
- `format` defaults to `syslog`; always pass `format=JSON`.
- Status codes: 200, 204 (syslog only, no data), 400, 401, 403, 429, 500.

### Pagination (other APIs)
`/v2/campaign/ids` and `/v2/people/*` page with `size` + `page` (page counts in multiples of `size`). Stop when a page
returns fewer than `size` items. Response list keys (`campaigns`, `users`) are as observed in common integrations:
`TODO-verify` against your tenant.

### Rate limits and 429
Throttles are rolling 24 h windows; after a 429 the API keeps refusing until the oldest counted request is 24 h old.
Do not hammer: the script backs off a few times and then exits with an error. Budget calls for long SIEM backfills
(7 days = 168 calls per endpoint) and per-threat forensics (50 per `threatId`).

## Response actions (tier C/D)

TAP has **no** response endpoints. Response is done in other Proofpoint products:

| Action | Capability | Tier | Product / API | Status |
|---|---|---|---|---|
| Pull delivered messages from mailboxes | `email.purge` | D | TRAP (Threat Response Auto-Pull) | API guide behind Proofpoint community login: `TODO-verify` endpoints. Use the TRAP console or a validated SOAR connector |
| Add sender/domain/URL to a block list | `email.block_sender` | C | PPS/PoD sender lists, TRAP lists, or Essentials policy | `TODO-verify` |
| Release or delete quarantined mail | (no contract capability for release; delete = `email.purge`) | C / D | Essentials quarantine (community MCP wraps it) | `TODO-verify` endpoints |
| Isolate a URL/user browsing session | n/a | C | Proofpoint Isolation | No public API reference found: `manual` |

**Script:** `scripts/proofpoint_api.py` covers every confirmed TAP read endpoint above. It contains no response
subcommands, because none are documented publicly.

## curl examples (env-var placeholders)

```bash
AUTH="$PROOFPOINT_SERVICE_PRINCIPAL:$PROOFPOINT_SERVICE_SECRET"
B=https://tap-api-v2.proofpoint.com

# Delivered threat messages in a fixed hour
curl -s --user "$AUTH" "$B/v2/siem/messages/delivered?format=JSON&interval=2026-12-01T10:00:00Z/2026-12-01T11:00:00Z"

# Forensics for a threat, including its campaign
curl -s --user "$AUTH" "$B/v2/forensics?threatId=$THREAT_ID&includeCampaignForensics=true"

# Threat summary and campaign
curl -s --user "$AUTH" "$B/v2/threat/summary/$THREAT_ID"
curl -s --user "$AUTH" "$B/v2/campaign/$CAMPAIGN_ID"

# Very Attacked People, last 30 days
curl -s --user "$AUTH" "$B/v2/people/vap?window=30&size=100&page=1"

# Decode rewritten links
curl -s --user "$AUTH" -H 'Content-Type: application/json' \
  -d '{"urls":["https://urldefense.com/v3/__https://example.com__;!!ABC!xyz$"]}' "$B/v2/url/decode"
```
