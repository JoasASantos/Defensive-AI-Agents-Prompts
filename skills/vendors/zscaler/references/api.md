# Zscaler OneAPI reference (blue-team subset)

Checked: 2026-12. Sources:
- Zscaler Automation Hub (OneAPI): https://automate.zscaler.com/docs/getting-started/getting-started
- Official Python SDK (paths below copied from its source): https://github.com/zscaler/zscaler-sdk-python
  (`zscaler/oneapi_oauth_client.py`, `zscaler/zia/*.py`, `zscaler/zdx/*.py`, `zscaler/zpa/*.py`)
- ZIA API reference: https://help.zscaler.com/zia/api (legacy API, same resource paths after `/api/v1`)

## Authentication (OneAPI, ZIdentity)
OAuth 2.0 client credentials.
```
POST https://<vanity_domain>.zslogin.net/oauth2/v1/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=...&client_secret=...&audience=https://api.zscaler.com
```
- Private-key (JWT) clients send `client_assertion` instead of `client_secret`.
- Government: `https://<vanity>.zidentitygov.net/oauth2/v1/token` (gov), `.zidentitygov.us` (govus).
- Call APIs with `Authorization: Bearer <access_token>`.

**Base URL:** `https://api.zsapi.net` (production). Other clouds: `https://api.<cloud>.zsapi.net`;
gov: `https://api.zscalergov.net`, `https://api.zscalergov.us`.

| Product | Prefix |
|---|---|
| ZIA | `/zia/api/v1` |
| ZPA | `/zpa/mgmtconfig/v1/admin/customers/{customerId}` |
| ZDX | `/zdx/v1` |

Tenants not yet on ZIdentity use the legacy APIs (ZIA: `https://zsapi.<cloud>.net/api/v1` with an
obfuscated API key session; ZPA/ZDX legacy client credentials). Legacy auth is not implemented in the script: `TODO-verify`.

**Scopes / roles:** OneAPI clients get access through API resources and admin roles assigned in ZIdentity.
Read client: view-only ZIA/ZPA/ZDX roles. Response client: ZIA role allowed to edit Advanced Threat
Protection policy and activate. Exact permission names: `TODO-verify` in your console.

## Read endpoints (tier R / E)

| Use case | Method + path | Notes |
|---|---|---|
| Activation status | `GET /zia/api/v1/status` | `ACTIVE` or `PENDING` |
| ZIA users | `GET /zia/api/v1/users` / `/users/{id}` | `page`, `pageSize` (SDK passes params as given; `TODO-verify` casing), `search` |
| Groups / departments | `GET /zia/api/v1/groups`, `/departments` | `search`, `page`, `pageSize` |
| URL categories | `GET /zia/api/v1/urlCategories` | Custom + predefined |
| URL quota | `GET /zia/api/v1/urlCategories/urlQuota` | |
| URL lookup | `POST /zia/api/v1/urlLookup` body `["evil.example","1.2.3.4"]` | ≤100 URLs per call (SDK chunking); tier E only in the sense of classification |
| Cloud firewall rules | `GET /zia/api/v1/firewallFilteringRules` / `/{id}` | |
| ATP malicious URL denylist | `GET /zia/api/v1/security/advanced` | `blacklistUrls` array |
| Allowlist (security exceptions) | `GET /zia/api/v1/security` | `whitelistUrls` |
| Sandbox report | `GET /zia/api/v1/sandbox/report/{md5}?details=summary` (or `full`) | |
| Sandbox quota | `GET /zia/api/v1/sandbox/report/quota` | |
| Admin audit log | `POST /zia/api/v1/auditlogEntryReport` body `{"startTime": <epoch ms>, "endTime": <epoch ms>}` → poll `GET /zia/api/v1/auditlogEntryReport` → `GET /zia/api/v1/auditlogEntryReport/download` (CSV) | Epoch unit: ms per legacy ZIA docs, `TODO-verify` |
| ZDX ongoing alerts | `GET /zdx/v1/alerts/ongoing` | `since` (hours, default 2), `offset`, `limit`; paginate with `next_offset` |
| ZDX historical alerts | `GET /zdx/v1/alerts/historical` | same |
| ZDX alert / affected devices | `GET /zdx/v1/alerts/{id}`, `/zdx/v1/alerts/{id}/affected_devices` | |
| ZDX devices | `GET /zdx/v1/devices` / `/devices/{id}` | `emails`, `user_ids`, `private_ipv4`, `mac_address`, `since`, `offset` |
| ZPA application segments | `GET /zpa/mgmtconfig/v1/admin/customers/{customerId}/application` | `page`, `pagesize` (max 500), `search` |

Raw web, firewall and DNS transactions are not available over REST: use NSS/Cloud NSS in the SIEM.

## Response endpoints (tier C, approval required)

| Action | Method + path | Body |
|---|---|---|
| Add to ATP malicious URL denylist | `POST /zia/api/v1/security/advanced/blacklistUrls?action=ADD_TO_LIST` | `{"blacklistUrls": ["evil.example"]}` |
| Remove from denylist (rollback) | `POST /zia/api/v1/security/advanced/blacklistUrls?action=REMOVE_FROM_LIST` | same |
| Add URLs to a custom category | `PUT /zia/api/v1/urlCategories/{categoryId}?action=ADD_TO_LIST` | category object with `urls` (`TODO-verify` minimal body) |
| Activate pending changes | `POST /zia/api/v1/status/activate` | none; activates **all** pending changes |

Never use `PUT /zia/api/v1/security/advanced` (replaces the whole denylist; an empty list erases it: tier D).

## Pagination and rate limits
- ZIA lists: `page` + `pageSize`; stop when fewer items than `pageSize` return.
- ZDX: `offset` = previous response `next_offset`; stop when null.
- 429: OneAPI sends `x-ratelimit-reset` (seconds); legacy ZIA sends `Retry-After`. The script sleeps for
  that value (capped) and retries.

## curl examples
```bash
TOKEN=$(curl -s -X POST "https://${ZSCALER_VANITY_DOMAIN}.zslogin.net/oauth2/v1/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode client_id="${ZSCALER_CLIENT_ID}" \
  --data-urlencode client_secret="${ZSCALER_CLIENT_SECRET}" \
  --data-urlencode audience=https://api.zscaler.com | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

curl -s -X POST https://api.zsapi.net/zia/api/v1/urlLookup -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '["evil.example"]'
curl -s "https://api.zsapi.net/zia/api/v1/sandbox/report/${MD5}?details=summary" -H "Authorization: Bearer $TOKEN"
curl -s "https://api.zsapi.net/zdx/v1/alerts/ongoing?since=24" -H "Authorization: Bearer $TOKEN"
# tier C (approval): add to denylist, then activate
curl -s -X POST "https://api.zsapi.net/zia/api/v1/security/advanced/blacklistUrls?action=ADD_TO_LIST" \
  -H "Authorization: Bearer $RESPONSE_TOKEN" -H 'Content-Type: application/json' -d '{"blacklistUrls":["evil.example"]}'
curl -s -X POST https://api.zsapi.net/zia/api/v1/status/activate -H "Authorization: Bearer $RESPONSE_TOKEN"
```

## Script
`scripts/zscaler_api.py`: subcommands `status`, `users`, `url-categories`, `url-lookup`, `firewall-rules`,
`denylist`, `sandbox-report`, `audit`, `zdx-alerts`, `zdx-devices`, `zpa-segments`, and tier C
`block-url` / `unblock-url` (dry run unless `--execute --confirm <url>`). Not tested against a live tenant.
