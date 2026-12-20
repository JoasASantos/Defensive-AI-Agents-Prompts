# Netskope REST API v2 reference (blue-team subset)

Checked: 2026-12. Sources:
- REST API v2 tokens: https://docs.netskope.com/en/api-tokens-2/
- Datasearch endpoint: https://docs.netskope.com/en/using-the-rest-ap-v2-datasearch-endpoint
- Dataexport iterator endpoints: https://docs.netskope.com/en/using-the-rest-api-v2-dataexport-iterator-endpoints
- Endpoint list used by integrations: https://docs.netskope.com/en/netskope-tenant-plugin and
  https://www.elastic.co/docs/reference/kibana/connectors-kibana/netskope-action-type
- In-tenant Swagger: `https://<tenant>.goskope.com/apidocs/` (authoritative for your tenant version)

## Authentication
- Token created in **Settings → Tools → REST API v2**, scoped to specific endpoints with Read or Read+Write.
- Header: `Netskope-Api-Token: <token>`.
- Base URL: `https://<tenant>.goskope.com` (regional/Gov tenants differ: use your console hostname).

## Read endpoints (tier R)

| Use case | Method + path | Notes |
|---|---|---|
| Ad hoc event search | `GET /api/v2/events/datasearch/{type}` | `type`: `alert`, `application`, `page`, `network`, `incident`, `audit`, `infrastructure` (verify the list in your Swagger). Params: `query`, `starttime`, `endtime` (Unix s), `limit`, `offset`, `fields`, `groupbys`, `orderby`, `timeout` (default 180) |
| Alerts (by type) | `GET /api/v2/events/datasearch/alert?query=alert_type eq 'DLP'` | Or iterator `GET /api/v2/events/dataexport/alerts/{type}` |
| Events (iterator, bulk) | `GET /api/v2/events/dataexport/events/{type}?index=<name>&operation=next` | `type`: page, application, audit, infrastructure, network, incident, endpoint. `operation` = `next`, `head`, `tail`, `resend` or an epoch to start from. Single-threaded per index |
| Alerts (iterator, bulk) | `GET /api/v2/events/dataexport/alerts/{type}?index=<name>&operation=next` | `type`: dlp, malware, remediation, securityassessment, ctep, malsite, policy, quarantine, uba, watchlist, device, content, compromisedcredential |
| DLP incident forensics | `GET /api/v2/incidents/dlpincidents/{dlp_incident_id}/forensics` | Sensitive content |
| URL lists | `GET /api/v2/policy/urllist` / `GET /api/v2/policy/urllist/{id}` | |
| SCIM users | `GET /api/v2/scim/Users?filter=userName eq "..."` | SCIM 2.0 filter syntax |

## Response / state-change endpoints

| Action | Tier | Method + path | Notes |
|---|---|---|---|
| Append URLs to a URL list | C | `PATCH /api/v2/policy/urllist/{id}/append` (`TODO-verify` method and path in your Swagger) | Body `{"name": "<list>", "data": {"urls": ["evil.example"], "type": "exact"}}` (`TODO-verify`) |
| Replace a URL list | C | `PUT /api/v2/policy/urllist/{id}` | Replaces all entries: use for rollback only |
| Deploy pending URL list changes | C | `POST /api/v2/policy/urllist/deploy` | Applies all pending URL list changes |
| Update DLP incident | R* | `/api/v2/incidents/update` (method/body `TODO-verify`) | Status, assignee, severity |
| SCIM group membership | C | `PATCH /api/v2/scim/Groups/{id}` | Usually managed by the IdP; avoid |

## Pagination and rate limits
- Datasearch: `limit` + `offset`; stop when fewer than `limit` records return.
- Dataexport: iterator `operation=next` until the response is empty; honour `wait_time` in the response.
- Rate limit: **4 requests/second per endpoint** per tenant. 429 body `{"message": "API rate limit exceeded"}`;
  headers `ratelimit-remaining`, `ratelimit-reset` (seconds). The script sleeps `ratelimit-reset` and retries.

## curl examples
```bash
H="Netskope-Api-Token: ${NETSKOPE_API_TOKEN}"
B="https://${NETSKOPE_TENANT}"
NOW=$(date +%s); START=$((NOW-86400))
curl -s -G "$B/api/v2/events/datasearch/alert" -H "$H" \
  --data-urlencode "query=alert_type eq 'DLP'" --data-urlencode starttime=$START --data-urlencode endtime=$NOW \
  --data-urlencode limit=100
curl -s -G "$B/api/v2/events/datasearch/application" -H "$H" \
  --data-urlencode "query=user eq 'jdoe@corp.example' and activity eq 'Upload'" \
  --data-urlencode starttime=$START --data-urlencode endtime=$NOW
curl -s "$B/api/v2/incidents/dlpincidents/${INCIDENT_ID}/forensics" -H "$H"
curl -s "$B/api/v2/policy/urllist" -H "$H"
# tier C (approval; response token)
curl -s -X POST "$B/api/v2/policy/urllist/deploy" -H "Netskope-Api-Token: ${NETSKOPE_RESPONSE_API_TOKEN}"
```

## Script
`scripts/netskope_api.py`: `events <type>`, `alerts`, `forensics`, `urllists`, `scim-users`, and tier C
`block-url <list_id> <url>` (append + deploy; dry run unless `--execute --confirm <url>`). Not tested against a live tenant.
