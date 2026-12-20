# Akamai API reference for agents (checked 2026-12)

Script: `scripts/akamai_api.py` (stdlib only, EdgeGrid signing built in, read-only by default).

## Authentication: EdgeGrid (EG1-HMAC-SHA256)
Doc: https://techdocs.akamai.com/developer/docs/authenticate-with-edgegrid
- Create an API client in **Identity & Access Management** (Control Center). You get `host`
  (`akab-xxxx.luna.akamaiapis.net`), `client_token`, `client_secret`, `access_token` (store in `.edgerc` or env vars
  `AKAMAI_HOST`, `AKAMAI_CLIENT_TOKEN`, `AKAMAI_CLIENT_SECRET`, `AKAMAI_ACCESS_TOKEN`; `AKAMAI_ACCOUNT_KEY` for
  account switching).
- Each request carries
  `Authorization: EG1-HMAC-SHA256 client_token=…;access_token=…;timestamp=yyyyMMddTHH:mm:ss+0000;nonce=…;signature=…`
- `signingKey = base64(HMAC-SHA256(client_secret, timestamp))`; data to sign = tab-joined
  `METHOD, "https", host, path?query, "", contentHash, auth-header-without-signature`;
  `contentHash = base64(SHA-256(body))` for POST bodies (max-body default 131072 bytes), empty otherwise;
  `signature = base64(HMAC-SHA256(signingKey, dataToSign))`. Clock skew must be < 30 s.
- Prefer the official `httpie-edgegrid` or `akamai` CLI for manual curl-like calls; plain curl cannot sign EdgeGrid.
- Base URL: `https://{AKAMAI_HOST}` (per-client host; no regional variants).

## Read endpoints (tier R)

| Use case | Method + path | Grant | Doc |
|---|---|---|---|
| Security events (WAF, bot, rate, account protector) | `GET /siem/v1/configs/{configId}` with **offset mode** (`offset`, `limit`) or **time mode** (`from`, `to` epoch s, `limit`) | SIEM READ-ONLY | https://techdocs.akamai.com/siem-integration/reference/api, query modes: https://techdocs.akamai.com/siem-integration/reference/query-parameter-combinations |
| List security configurations | `GET /appsec/v1/configs` | Application Security READ-ONLY | https://techdocs.akamai.com/application-security/reference/api-summary |
| Configuration versions | `GET /appsec/v1/configs/{configId}/versions` | same | same |
| Security policies | `GET /appsec/v1/configs/{configId}/versions/{versionNumber}/security-policies` | same | same |
| Rate policies | `GET /appsec/v1/configs/{configId}/versions/{versionNumber}/rate-policies` | same | same |
| Full export of a config version | `GET /appsec/v1/export/configs/{configId}/versions/{versionNumber}` (async variant `POST .../export`) | same | same |
| Activation history | `GET /appsec/v1/configs/{configId}/activations` | same | same |
| Network lists | `GET /network-list/v2/network-lists` (`search`, `includeElements`: `TODO-verify` param names) | Network Lists READ-ONLY | https://techdocs.akamai.com/network-lists/reference/api-summary |
| One network list | `GET /network-list/v2/network-lists/{networkListId}` | same | same |
| List activation status | `GET /network-list/v2/network-lists/{networkListId}/environments/{environment}/status` | same | same |
| Guardicore, Bot Manager detail, Account Protector, Edge DNS | `TODO-verify` (separate APIs; or official MCP toolsets) | | https://techdocs.akamai.com/ |

The base paths `/siem/v1`, `/appsec/v1`, `/network-list/v2` are prefixed to the operation paths shown in the API
summaries (the SIEM summary lists only `GET /configs/{configId}`; `/siem/v1` prefix also appears in SIEM
connector docs).

### SIEM response format
- One JSON object per line (one security event each), then a final **offset context** line:
  `{"offset": "…", "total": N, "limit": N}`. Pass `offset` to the next call to resume.
- `attackData`: `configId`, `policyId`, `clientIP` (plain); `rules`, `ruleVersions`, `ruleMessages`, `ruleTags`,
  `ruleData`, `ruleSelectors`, `ruleActions` are URL-encoded, `;`-separated, base64 chunks (the script's
  `--decode` decodes them). Doc: https://techdocs.akamai.com/siem-integration/reference/configuration-rule
- Replay window: last **12 hours**. No enforced rate limit; stay ≤ 1 request/s, poll every 60 s.

## Response endpoints (tier C: approval required)

| Action | Method + path | Body | Grant |
|---|---|---|---|
| Add an IP/CIDR to a network list | `POST /network-list/v2/network-lists/{networkListId}/append` | `{"list": ["203.0.113.7"]}` (`TODO-verify` body shape) | Network Lists READ-WRITE |
| Activate the list | `POST /network-list/v2/network-lists/{networkListId}/environments/{environment}/activate` (`STAGING` / `PRODUCTION`) | `{"comments": "…", "notificationRecipients": []}` (`TODO-verify`) | Network Lists READ-WRITE |
| Remove elements (rollback) | `DELETE /network-list/v2/network-lists/{networkListId}/elements` (query `element=`: `TODO-verify`) then activate | | same |
| Replace a list | `PUT /network-list/v2/network-lists/{networkListId}` | full list | same (risky: overwrites) |
| Activate a WAF config version | `POST /appsec/v1/activations` | config, version, network, notes | Application Security READ-WRITE (change-managed) |
| Delete a network list | `DELETE /network-list/v2/network-lists/{networkListId}` | | tier **D** |

Activation is asynchronous: poll `GET /network-list/v2/activations/{activationId}` or the status endpoint.
Verify by searching SIEM events for the IP with `ruleActions` = deny after activation.

## Pagination
- SIEM: offset tokens (above). AppSec / Network Lists: full collections, no paging needed for typical sizes.

## Examples
```bash
python3 scripts/akamai_api.py siem-events 12345 --since 2h --limit 20000 --decode > events.json
python3 scripts/akamai_api.py siem-events 12345 --offset "$(jq -r .offsetContext.offset events.json)"
python3 scripts/akamai_api.py appsec-configs
python3 scripts/akamai_api.py export-config 12345 17 > config-v17.json
python3 scripts/akamai_api.py network-lists --search IR_BLOCK
python3 scripts/akamai_api.py append-network-list 98765_IRBLOCK 203.0.113.7            # dry run
python3 scripts/akamai_api.py append-network-list 98765_IRBLOCK 203.0.113.7 --execute --confirm 203.0.113.7
python3 scripts/akamai_api.py activate-network-list 98765_IRBLOCK --env STAGING --execute --confirm 98765_IRBLOCK
```
With the Akamai CLI / httpie-edgegrid instead:
```bash
http --auth-type edgegrid -a default: ":/siem/v1/configs/12345?from=$(date -u -d '-1 hour' +%s)&limit=1000"
```
