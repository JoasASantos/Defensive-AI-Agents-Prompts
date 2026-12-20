# Cisco Duo Admin API reference (blue-team subset)

Source: https://duo.com/docs/adminapi (checked 2026-12). Script: `../scripts/cisco_duo_api.py`
(standard library only, read-only by default).

## Authentication (request signing)
- Base URL: `https://api-XXXXXXXX.duosecurity.com` (your **API hostname** from the Admin Panel, used verbatim).
- Every request carries `Date` (or `X-Duo-Date`, RFC 2822) and `Authorization: Basic base64(ikey:signature)`.
- **v5 signing (recommended):** `signature = hex(HMAC-SHA512(skey, canon))` where `canon` is these lines joined by `\n`:
  1. date (same string as the header), 2. method uppercase, 3. host lowercase, 4. path,
  5. URL-encoded query params sorted by key (blank line if none; RFC 3986 unreserved kept, upper-case hex),
  6. SHA-512 hex of the body (JSON for POST with `Content-Type: application/json`; empty string for GET/DELETE),
  7. SHA-512 hex of the canonicalised `X-Duo-*` headers (empty string if none).
- v2 signing (HMAC-SHA1, form-encoded POST bodies) is legacy. Some endpoints require v5.
- Duo's official clients: https://github.com/duosecurity/duo_client_python (and Go, Java, .NET).

```bash
# curl cannot sign by itself; use the script or duo_client_python. Example with the script:
export DUO_IKEY=... DUO_SKEY=... DUO_API_HOST=api-XXXXXXXX.duosecurity.com
python3 cisco_duo_api.py raw GET /admin/v1/users --param username=jdoe
```

## Read endpoints
| Use case | Method + path | Permission | Paging / limits |
|---|---|---|---|
| Authentication logs v2 | `GET /admin/v2/logs/authentication` | Grant read log | `mintime`, `maxtime` (ms, required), `limit` ≤ 1000 (default 100), `next_offset` = `"<ms>,<txid>"`, `sort` `ts:asc|ts:desc`; filters `users`, `applications`, `results`, `reasons`, `factors`, `event_types`, `groups`, `phone_numbers`, `tokens`, `assessment`, `detections`. 180 days back, 2-min delay |
| Activity logs v2 | `GET /admin/v2/logs/activity` | Grant read log | `mintime`/`maxtime` ms (max 180 d), `limit` ≤ 1000, `next_offset` |
| Authorization logs v2 | `GET /admin/v2/logs/authorization` | Grant read log | as above (`TODO-verify` plan availability) |
| Telephony logs v2 | `GET /admin/v2/logs/telephony` | Grant read log | as above |
| Administrator logs | `GET /admin/v1/logs/administrator` | Grant read log | `mintime` in **seconds** (optional) |
| Trust Monitor events | `GET /admin/v1/trust_monitor/events` | `TODO-verify` (read log) | `mintime`, `maxtime` (ms, required), `limit` ≤ 200 (default 50), `offset`, `type` (`auth`, `bypass_status_enabled`, `device_registration`), `formatter=1` → OCSF (beta) |
| Users | `GET /admin/v1/users` (`username`, `email` filters) | Grant resource - Read | `limit` ≤ 300, `offset`, `metadata.next_offset` |
| User | `GET /admin/v1/users/{user_id}` | Grant resource - Read | |
| User phones / tokens / WebAuthn / groups | `GET /admin/v1/users/{user_id}/phones`, `/tokens`, `/webauthncredentials`, `/groups` | Grant resource - Read | `limit` ≤ 500 |
| Bypass codes (metadata, no codes) | `GET /admin/v1/users/{user_id}/bypass_codes`, `GET /admin/v1/bypass_codes` | Grant resource - Read | `limit` ≤ 500 |
| Phones | `GET /admin/v1/phones`, `/phones/{phone_id}` | Grant resource - Read | |
| Endpoints (device posture) | `GET /admin/v1/endpoints`, `/endpoints/{epkey}` | Grant resource - Read | default 100 per page |

Response envelope: `{"stat": "OK", "response": ..., "metadata": {...}}` for v1; v2 logs return
`response.authlogs` (auth) or `response.items` (activity) with `response.metadata.next_offset`.

## Response endpoints (tier C — approval required, separate Admin API application)
| Action | Method + path | Permission | Notes |
|---|---|---|---|
| Lock / disable / re-enable user | `POST /admin/v1/users/{user_id}` with `status` = `locked out` / `disabled` / `active` | Grant resource - Write | `disabled` cannot be set via API for AD- or Entra-synced users; `locked out` shows reason "Admin API disabled" |
| Remove a phone from a user | `DELETE /admin/v1/users/{user_id}/phones/{phone_id}` | Grant resource - Write | Disassociates; `DELETE /admin/v1/phones/{phone_id}` deletes the phone object |
| Remove hardware token from user | `DELETE /admin/v1/users/{user_id}/tokens/{token_id}` | Grant resource - Write | |
| Delete bypass code | `DELETE /admin/v1/bypass_codes/{bypass_code_id}` | Grant resource - Write | |
| Create bypass codes | `POST /admin/v1/users/{user_id}/bypass_codes` | Grant resource - Write | **MFA bypass. Never from an agent.** Listed so it can be denied |
| Delete user | `DELETE /admin/v1/users/{user_id}` | Grant resource - Write | Tier D (moves to Trash) |

## Rate limits and errors
- 429 with code `42901` ("too many requests of this type recently"); back off and retry.
- Bulk endpoints: 50 calls/min shared. Exact per-endpoint log limits: `TODO-verify` (poll logs ≈ once a minute).
- 400 for invalid paging / `mintime >= maxtime`; 403 `40301` when the plan or permission lacks the feature.
