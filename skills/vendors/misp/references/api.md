# MISP REST API reference (for the agent)

Docs: OpenAPI spec https://www.misp-project.org/openapi/ (YAML:
https://raw.githubusercontent.com/MISP/MISP/develop/app/webroot/doc/openapi.yaml), MISP book
https://www.circl.lu/doc/misp/automation/. Checked 2026-12. Your instance also serves its own spec at `/api/openapi`.

## Auth
- Header `Authorization: <auth key>` (the raw key, no `Bearer` prefix). Always send `Accept: application/json`
  and `Content-Type: application/json`.
- Base URL: your instance, `$MISP_URL` (self-hosted; no vendor cloud regions).
- Permissions come from the key owner's role (see the integration README). Advanced auth keys can be read-only,
  IP-restricted and expiring.

## Read endpoints (confirmed in the OpenAPI spec)
| Use case | Method + path | Notes |
|---|---|---|
| Search attributes (IOCs) | `POST /attributes/restSearch` | Recommended attribute search; filters in the body; `page`, `limit` |
| Search events | `POST /events/restSearch` | Recommended event search; `metadata: true` for headers only |
| Event index (light list) | `POST /events/index` | Filters such as `searchinfo`, `searchtag`, `searchdatefrom` (TODO-verify names in your version) |
| Get one event | `GET /events/view/{eventId}` | ID or UUID |
| Warninglist check | `POST /warninglists/checkValue` | Body: JSON array of strings |
| Attribute types | `GET /attributes/describeTypes` | Valid `type`/`category` pairs |
| Tags | `GET /tags`, `GET /tags/search/{tagSearchTerm}` | |
| Version / health | `GET /servers/getVersion` | Cheap key check |

## Write endpoints (state changes; not used by default)
| Action | Method + path | Tier | Notes |
|---|---|---|---|
| Add sighting by value | `POST /sightings/add` | R* | Body `{"values": ["…"], "timestamp": …, "filters": {…}}`; `type` (0 seen, 1 FP) and `source` keys are accepted by MISP but not shown in the spec schema (TODO-verify for your version) |
| Add sighting to one attribute | `POST /sightings/add/{attributeId}` | R* | |
| Add attribute | `POST /attributes/add/{eventId}` | C | Body: `type`, `category`, `value`, `to_ids`, `comment`, `distribution` |
| Edit attribute (e.g. `to_ids=false` rollback) | `PUT /attributes/edit/{attributeId}` | C | MISP also accepts POST on this route (TODO-verify) |
| Publish event | `POST /events/publish/{eventId}` | C | Triggers sync, feeds, e-mail alerts. Human / playbook only |
| Tag attribute / event | `POST /attributes/addTag/{attributeId}/{tagId}/local:{local}`, `POST /events/addTag/{eventId}/{tagId}/local:{local}` | R* (local) / C (global, shared) | |
| Delete | `/attributes/delete/{id}`, `/events/delete/{id}` | D | Not implemented in the script |

The script implements only `sighting` and `add-attribute`, both dry-run unless `--execute --confirm <value>`.

## Pagination
`restSearch`: `page` (1-based) + `limit`. Keep requesting until a page returns fewer than `limit` results.
Without `limit`, MISP returns everything that matches: never do that on a large instance.

## Rate limits
None built in by default; the admin may set per-key rate limits (`Security.rest_client_*` / auth key settings,
TODO-verify). Large restSearch calls are expensive server-side: keep time filters tight. The script retries on 429/503.

## curl examples
```bash
curl -s -X POST "$MISP_URL/attributes/restSearch" \
  -H "Authorization: $MISP_API_KEY" -H "Accept: application/json" -H "Content-Type: application/json" \
  -d '{"value":"evil.example","includeEventTags":true,"limit":50,"page":1}'

curl -s "$MISP_URL/events/view/1234" -H "Authorization: $MISP_API_KEY" -H "Accept: application/json"

curl -s -X POST "$MISP_URL/warninglists/checkValue" -H "Authorization: $MISP_API_KEY" \
  -H "Accept: application/json" -H "Content-Type: application/json" -d '["8.8.8.8","evil.example"]'
```
