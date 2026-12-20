# Cloudflare API reference for agents (checked 2026-12)

Script: `scripts/cloudflare_api.py` (stdlib only, read-only by default). Docs index: https://developers.cloudflare.com/api/

## Authentication
- **API token (use this):** `Authorization: Bearer ${CLOUDFLARE_API_TOKEN_READ}`. Create in Dashboard → My Profile /
  Account → API Tokens with the minimum permissions (see `integrations/cloudflare/README.md`).
- Legacy Global API Key (`X-Auth-Email` + `X-Auth-Key`): do not use for agents (full account power).
- Base URL: `https://api.cloudflare.com/client/v4` (single global endpoint; no regional hosts).
- GraphQL Analytics: `POST https://api.cloudflare.com/client/v4/graphql` with the same bearer token.

## Read endpoints (tier R)

| Use case | Method + path | Permission | Doc |
|---|---|---|---|
| List zones | `GET /zones` (`name`, `page`, `per_page`) | Zone Read | https://developers.cloudflare.com/api/resources/zones/methods/list/ |
| DNS records | `GET /zones/{zone_id}/dns_records` | DNS Read | https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/ |
| WAF / rulesets of a zone | `GET /zones/{zone_id}/rulesets` | Firewall Services Read | https://developers.cloudflare.com/api/resources/rulesets/methods/list/ |
| Security events | GraphQL dataset `firewallEventsAdaptive` (filter `datetime_geq`, `datetime_leq`, plus field filters) | Analytics Read | https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/ |
| Account Lists | `GET /accounts/{account_id}/rules/lists` | Account Filter Lists Read | https://developers.cloudflare.com/api/resources/rules/subresources/lists/methods/list/ |
| Account audit logs | `GET /accounts/{account_id}/audit_logs` (`since`, `before`, `actor.email`, `action.type`, `per_page` ≤ 1000, `page`, `direction`) | Account Settings Read | https://developers.cloudflare.com/api/resources/audit_logs/methods/list/ |
| Access login logs | `GET /accounts/{account_id}/access/logs/access_requests` (`since`, `until`, `email`, `email_exact`, `per_page`, `page`, `direction`) | Access: Audit Logs Read or Zero Trust Read | https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/logs/subresources/access_requests/methods/list/ |
| Gateway policies | `GET /accounts/{account_id}/gateway/rules` | Zero Trust Read | https://developers.cloudflare.com/api/resources/zero_trust/subresources/gateway/subresources/rules/methods/list/ |
| Gateway DNS/HTTP/Network raw logs | Logpush jobs to your SIEM or storage (no pull API for raw rows) | Logs Read | https://developers.cloudflare.com/logs/ |
| Radar (domain/IP/ASN context) | `GET /radar/...` (`TODO-verify` exact paths) | Radar read (`TODO-verify`) | https://developers.cloudflare.com/radar/ |
| Security Center / Intel (domain, IP) | `TODO-verify` | `TODO-verify` | https://developers.cloudflare.com/security-center/ |

GraphQL example (fields `action`, `clientAsn`, `clientCountryName`, `clientIP`, `clientRequestPath`,
`clientRequestQuery`, `datetime`, `source`, `userAgent` are from the doc example; the script also requests
`ruleId`, `description`, `rayName`, `clientRequestHTTPHost`, `clientRequestHTTPMethodName`,
`edgeResponseStatus`, `clientASNDescription`: `TODO-verify` with schema introspection if a field errors):

```bash
curl -s https://api.cloudflare.com/client/v4/graphql \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN_READ}" -H "Content-Type: application/json" \
  --data '{"query":"query($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject){viewer{zones(filter:{zoneTag:$zoneTag}){firewallEventsAdaptive(filter:$filter,limit:100,orderBy:[datetime_DESC]){datetime action source clientIP clientAsn clientCountryName clientRequestPath clientRequestQuery userAgent}}}}","variables":{"zoneTag":"'"${CF_ZONE_ID}"'","filter":{"datetime_geq":"2026-12-20T10:00:00Z","datetime_leq":"2026-12-20T11:00:00Z"}}}'
```
Limits: read `settings { firewallEventsAdaptive { maxDuration maxPageSize notOlderThan } }`; data older than
about 31 days fails (`cannot request data older than 2678400s`).

```bash
curl -s "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/audit_logs?since=2026-12-19T00:00:00Z&per_page=100" \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN_READ}"
```

## Response endpoints (tier C: approval required)

| Action | Method + path | Body | Permission | Doc |
|---|---|---|---|---|
| Add IP/CIDR to a List (referenced by a WAF custom rule `ip.src in $list` → block) | `POST /accounts/{account_id}/rules/lists/{list_id}/items` | `[{"ip": "203.0.113.7", "comment": "IR-123"}]` | Account Filter Lists Edit | https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/create/ |
| IP Access rule (block / challenge) | `POST /accounts/{account_id}/firewall/access_rules/rules` or `POST /zones/{zone_id}/firewall/access_rules/rules` | `{"mode":"block","configuration":{"target":"ip","value":"203.0.113.7"},"notes":"IR-123"}`; `target` ∈ `ip`, `ip6`, `ip_range` (/16, /24; v6 /32,/48,/64), `asn`, `country` | Account Firewall Access Rules Write (zone: Firewall Services Write) | https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/methods/create/ |
| Revoke a user's Access sessions | `POST /accounts/{account_id}/access/organizations/revoke_user` | `{"email": "user@example.com"}` (optional device/WARP flags: `TODO-verify`) | Access: Organizations, Identity Providers, and Groups Write | https://developers.cloudflare.com/api/resources/zero_trust/subresources/organizations/methods/revoke_users |
| Change a WAF custom rule / ruleset | rulesets update endpoints (`TODO-verify` per phase entrypoint) | n/a | Firewall Services Write | https://developers.cloudflare.com/ruleset-engine/rulesets-api/ |
| Delete an Access user (removes seat + tokens) | `DELETE /accounts/{account_id}/access/users/{user_id}` | n/a | Zero Trust Write | tier **D**-like (removes the user record); prefer revoke |

**Rollback:** delete the List item (`DELETE /accounts/{account_id}/rules/lists/{list_id}/items` with item IDs,
`TODO-verify` body) or the IP Access rule (`DELETE .../firewall/access_rules/rules/{rule_id}`, `TODO-verify`).
**Verification:** re-read the List, then query `firewallEventsAdaptive` filtered on `clientIP` and check
`action = block`. List item writes are **asynchronous** (`result.operation_id`); only one bulk operation may be
pending per account.

## Pagination
- REST v4: `page` + `per_page`; the response carries `result_info` (`page`, `per_page`, `total_pages`, `count`).
  Audit logs accept `per_page` up to 1000.
- GraphQL: `limit` + `orderBy` + narrowing the time filter (no cursor); loop by moving `datetime_leq` back.

## Rate limits
- 1,200 requests / 5 min per user across dashboard, keys and tokens; exceed → HTTP 429 for 5 min with
  `retry-after` (seconds). GraphQL: cost-based, max 320 queries / 5 min.
  Doc: https://developers.cloudflare.com/fundamentals/api/reference/limits/

## Script usage
```bash
export CLOUDFLARE_API_TOKEN_READ=...   # from your secret manager
python3 scripts/cloudflare_api.py zones
python3 scripts/cloudflare_api.py waf-events --zone-id "$CF_ZONE_ID" --since 6h --ip 203.0.113.7
python3 scripts/cloudflare_api.py audit-logs --since 72h --actor-email admin@example.com
python3 scripts/cloudflare_api.py access-logs --since 24h --email jdoe@example.com
python3 scripts/cloudflare_api.py block-ip 203.0.113.7 --list-id "$LIST_ID"          # dry run, prints plan
CLOUDFLARE_API_TOKEN_RESPONSE=... python3 scripts/cloudflare_api.py block-ip 203.0.113.7 --list-id "$LIST_ID" \
  --execute --confirm 203.0.113.7
```
