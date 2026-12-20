# Recorded Future API reference (for the agent)

Docs: https://docs.recordedfuture.com/reference/get-started (index https://docs.recordedfuture.com/llms.txt),
Alert API OpenAPI https://api.recordedfuture.com/alert/openapi. Checked 2026-12.

## Auth
- API token in header **`X-RFToken: $RF_API_TOKEN`** (security scheme `ApiKeyAuth` in the Alert API OpenAPI).
- Only an **Enterprise Administrator** can generate tokens (support article "Obtain a Recorded Future API Token and
  oAuth Credentials"). Data and endpoint entitlements follow your licensed modules (Threat Intelligence,
  Vulnerability, Identity, Brand…): a 401/403 usually means the module or API is not entitled for that token.
- OAuth client credentials exist for the MCP server / integration users; the REST examples here use the token.
- No OAuth scopes on tokens: request **separate tokens** for read automation and for Lists writes.

## Base URLs
| Surface | Base URL |
|---|---|
| Most endpoints | `https://api.recordedfuture.com` |
| Connect / enrichment (v2 entities) | `https://api.recordedfuture.com/v2` |
| Alerts (classic) | `https://api.recordedfuture.com/alert` (legacy proxy `/v3/alerts`) |
| Playbook Alerts | `https://api.recordedfuture.com/playbook-alert` |
| SOAR | `https://api.recordedfuture.com/soar/v3` |
| Payment Fraud Intelligence | `https://pfi.regemini.com/api/v1` (out of scope) |

No regional clouds are documented.

## Read endpoints (confirmed in docs.recordedfuture.com)
| Use case | Method + path | Notes |
|---|---|---|
| IP enrichment | `GET /v2/ip/{id}` | `id` = `ip:1.2.3.4`; `fields=entity,risk,aiInsights,links,intelCard,location` (+ `dnsPortCert`, `scanner`, `riskyCIDRIPs`) |
| Domain enrichment | `GET /v2/domain/{id}` | `id` = `idn:example.com` |
| Hash enrichment | `GET /v2/hash/{id}` | `id` = `hash:<value>` |
| URL enrichment | `GET /v2/url/{id}` | `id` = `url:https://…` URL-encoded as a whole path segment |
| Vulnerability enrichment | `GET /v2/vulnerability/{id}` | Opaque RF ID; CVE IDs as `{id}`: TODO-verify (docs say vulnerabilities use opaque IDs; use `vulnerability/search` to resolve) |
| Valid field names | `GET /v2/{type}/fields` | Per entity type |
| Entity search by risk | `GET /v2/{ip,domain,hash,url,vulnerability}/search` | e.g. `riskScore=[90,99]`, `limit`, `fields` |
| Risk rules catalog | `GET /v2/{type}/riskrules` | Path per "List … risk rules" pages: TODO-verify exact suffix |
| Batch enrichment (≤ 1,000 IOCs) | `POST /soar/v3/enrichment` | Body `{"ip":[…],"domain":[…],"hash":[…],"url":[…],"vulnerability":[…]}` |
| Batch triage verdict | `POST /soar/v3/triage/contexts/{context_name}` | `context_name` = `malware`, `phishing` or `c2`; contexts listed by "Lookup all available risk contexts" |
| Classic alerts search | `GET /alert/v3` | Params `triggered` (`[2026-12-19,2026-12-20]`), `statusInPortal`, `alertRule`, `assignee`, `freetext`, `limit`, `from`, `orderby`, `direction`, `fields`, `taggedText` |
| Classic alert by ID | `GET /alert/v3/{alert_id}` | `fields` optional (all by default) |
| Alert hits only | `GET /alert/v3/hits?ids=<id1,id2>` | |
| Alert rules | `GET /alert/rule` | Search alert rules |
| Playbook Alerts search | `POST /playbook-alert/search` | Body: `statuses` (`New`,`InProgress`,`Dismissed`,`Resolved`), `priority` (`High`,`Moderate`,`Informational`), `category`, `entity`, `assignee`, `created_range`/`updated_range` `{"from","until"}` (ISO 8601), `limit`, `order_by` (`created`/`modified`), `direction`, `offset` |
| Playbook Alert preview | `GET /playbook-alert/common/{playbook_alert_id}` | Common properties |
| Playbook Alert enumerations | `GET /playbook-alert/metadata/common` (path per docs page "Enumerations"; TODO-verify) | Categories: `domain_abuse`, `malicious_sites`, `cyber_vulnerability`, `code_repo_leakage`, `third_party_risk`, `identity_novel_exposures`, `geopolitics_facility`, `dark_web`, `socmed_impersonation` |
| Identity: credentials search | `POST /identity/credentials/search` | Body `domains` (≤ 100), `domain_types`, `filter` (`first_downloaded_gte`, `latest_downloaded_gte`, `malware_families`…), `limit`, `offset` |
| Identity: lookup subjects | `POST /identity/credentials/lookup` | Full exposure history for emails/usernames |
| Identity: detections | `POST /identity/detections` | `filter` (`novel_only`, `malware_only`, `domains`, `created {gte, lt}`), `limit`, `offset` |
| Lists: search | `POST /list/search` | Body `name`, `type`, `limit` |
| Lists: info / entities | `GET /list/{listId}/info`, `GET /list/{listId}/entities` | `entities` is not paginated |

## Write / response endpoints
| Action | Method + path | Tier |
|---|---|---|
| Classic alert status/assignee/note | `POST /alert/v2/update` (legacy proxy `/v2/alert/update`) | R* (record a reason) |
| Playbook Alert status/priority/assignee/log | `PUT /playbook-alert/common/{playbook_alert_id}` | R* |
| Add entity to a list | `POST /list/{listId}/entity/add` body `{"entity":{"id":"idn:evil.example"},"context":{…}}` | R*, **C** if the list drives blocking |
| Remove entity from a list | `POST /list/{listId}/entity/remove` | same as add (also the rollback) |
| Create Malicious Sites Playbook Alert, create list | documented, **not used by the agent** | deny |

The script implements `list-add` / `list-remove` only as dry runs unless `--execute --confirm <entity-id>` is given.
Alert updates are left to the MCP server or the analyst (body schema `AlertUpdateData`: TODO-verify field names).

## Pagination
- `/v2/*/search`: `limit` + `from` (TODO-verify maximums).
- `/alert/v3`: `limit` + `from`; **`limit + from` ≤ 1,000**. Narrow `triggered` for more.
- `/playbook-alert/search`: `offset` = previous `next_offset` (`from` is deprecated); `from + limit` ≤ 10,000.
- Identity endpoints: `offset` / `next_offset`.
- SOAR: no pagination, ≤ 1,000 IOCs per call.

## Rate limits
Per token and contract; not published in the public reference (TODO-verify with RF). Handle HTTP 429 with backoff
(the script honours `Retry-After`) and prefer SOAR batch calls over loops of single lookups.

## Docs MCP (not a data MCP)
RF also publishes a **documentation** MCP at `https://docs.recordedfuture.com/mcp` (streamable HTTP, no credentials to
connect) that lists endpoints, reads schemas and can execute test requests if you add `X-RFToken` in the client
header config. Useful for checking a schema; do not give it a production token from the agent.

## curl examples
```bash
curl -s -H "X-RFToken: $RF_API_TOKEN" \
  "https://api.recordedfuture.com/v2/ip/ip:203.0.113.7?fields=entity,risk,aiInsights,links,intelCard,location"

curl -s -H "X-RFToken: $RF_API_TOKEN" -H "Content-Type: application/json" \
  -X POST "https://api.recordedfuture.com/soar/v3/enrichment" \
  -d '{"ip":["203.0.113.7"],"domain":["evil.example"]}'

curl -s -G -H "X-RFToken: $RF_API_TOKEN" "https://api.recordedfuture.com/alert/v3" \
  --data-urlencode 'triggered=[2026-12-19,2026-12-20]' --data-urlencode 'statusInPortal=New' --data-urlencode 'limit=100'

curl -s -H "X-RFToken: $RF_API_TOKEN" -H "Content-Type: application/json" \
  -X POST "https://api.recordedfuture.com/playbook-alert/search" \
  -d '{"statuses":["New"],"category":["domain_abuse"],"limit":50,"order_by":"created","direction":"desc"}'
```

## Script
`scripts/recorded_future_api.py` (stdlib only): `lookup`, `search`, `enrich`, `triage`, `alerts`, `alert`,
`playbook-alerts`, `playbook-alert`, `identity`, `lists`, `list-add`, `list-remove` (the last two are dry runs
unless `--execute --confirm`). Env: `RF_API_TOKEN`, optional `RF_API_BASE`.
