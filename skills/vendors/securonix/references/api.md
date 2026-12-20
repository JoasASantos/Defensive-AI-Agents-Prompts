# Securonix REST API reference (for the agent)

Checked 2026-12. The full official reference lives in the Securonix documentation portal (customer login). Public
sources used:
- Token generation: Securonix public docs, https://documentation-securonix.github.io/doc/docs/example/Web-Services/REST_api/
- Incident, Spotter, watchlist and whitelist paths and parameters: the vendor-maintained Cortex XSOAR integration
  (https://github.com/demisto/content/blob/master/Packs/Securonix/Integrations/Securonix/Securonix.py) and the
  Swimlane connector doc (https://docs.swimlane.com/connectors/securonix-snypr).
Treat every path below other than token generation as **confirmed-by-integration, verify in your tenant's API
docs** before building long-lived automation.

## Base URL
- Cloud: `https://<tenant>.securonix.net/Snypr/ws/`
- On-prem: `https://<host>/Snypr/ws/` (host and port per deployment)

## Authentication (token)
```bash
SECURONIX_TOKEN=$(curl -sS "$SECURONIX_BASE_URL/token/generate" \
  -H "username: $SECURONIX_USERNAME" -H "password: $SECURONIX_PASSWORD" -H "validity: 1")
```
- `GET /token/generate` with headers `username`, `password`, `validity` (days). Response body is the token
  string (UUID format).
- Send it on every request in a header named **`token`** (`-H "token: $SECURONIX_TOKEN"`).
- Validate and renew operations exist (`/token/validate`, `/token/renew`: paths `TODO-verify`).
- Since SNYPR 6.3.1 every web service requires token authentication.

## Read endpoints

| Use | Method + path | Key parameters |
|---|---|---|
| List incidents | `GET /incident/get` | `type=list`, `from`, `to` (epoch ms), `rangeType=opened\|updated\|closed`, `max`, `offset`, `order=asc`; header `Accept: application/vnd.snypr.app-v6.0+json` |
| Incident details | `GET /incident/get` | `type=metaInfo`, `incidentId` (same Accept header) |
| Incident status / workflow | `GET /incident/get` | `type=status` or `type=workflow`, `incidentId` |
| Allowed actions on an incident | `GET /incident/get` | `type=actions`, `incidentId` |
| Workflows, threat actions | `GET /incident/get` | `type=workflows`, `type=threatActions` |
| Incident attachments | `GET /incident/attachments` | `incidentId`, `attachmenttype=csv,pdf,txt`, `datefrom`, `dateto` |
| Activity search (Spotter) | `GET /spotter/index/search` | `query` (e.g. `index=activity AND …`), `eventtime_from`, `eventtime_to` (`MM/dd/yyyy HH:mm:ss`), `max`, `queryId`, `prettyJson=true` |
| Violation search | `GET /spotter/index/search` | `query=index=violation AND …`, `generationtime_from`, `generationtime_to`, `queryId`, `max` |
| List watchlists | `GET /incident/listWatchlist` | |
| Is entity watchlisted | `GET /incident/checkIfWatchlisted` | `entityId`, `watchlistname` |
| Whitelists | `GET /incident/getlistofWhitelist`, `GET /incident/listWhitelistEntities` | `tenantname`, `whitelistname` (`TODO-verify`) |
| Users (XML) | `GET /list/allUsers` | Returns XML |

Responses: incident list → `result.data.totalIncidents`, `result.data.incidentItems[]`; Spotter →
`events[]`, `totalDocuments`, `queryId`.

```bash
H=(-H "token: $SECURONIX_TOKEN")
# open incidents in the last 24 h
FROM=$(( ($(date +%s) - 86400) * 1000 )); TO=$(( $(date +%s) * 1000 ))
curl -sS "${H[@]}" -H 'Accept: application/vnd.snypr.app-v6.0+json' \
  "$SECURONIX_BASE_URL/incident/get?type=list&from=$FROM&to=$TO&rangeType=opened&max=100&offset=0&order=asc"
# Spotter activity search
curl -sS -G "${H[@]}" "$SECURONIX_BASE_URL/spotter/index/search" \
  --data-urlencode 'query=index=activity AND accountname = "jdoe"' \
  --data-urlencode 'eventtime_from=12/19/2026 00:00:00' --data-urlencode 'eventtime_to=12/20/2026 00:00:00' \
  --data-urlencode 'max=500' --data-urlencode 'prettyJson=true'
```

## Write / response endpoints (gate them)

| Action | Tier | Method + path | Parameters |
|---|---|---|---|
| Comment on incident | R* | `POST /incident/actions` | `incidentId`, `actionName=comment`, `comment` |
| Workflow action (claim, close, reassign…) | R* (closure: approval) | `POST /incident/actions` | `type=actionInfo`, `incidentId`, `actionName` + action parameters; check allowed actions first with `type=actions` |
| Create incident | R* | `POST /incident/actions` | `violationName`, `datasourceName`, `resourceName`, `entityType`, `entityName`, `actionName`, … |
| Create watchlist / add to watchlist | C | `POST /incident/createWatchlist`, `POST /incident/addToWatchlist` | `watchlistname`, `entityType`, `entityId`, `expirydays`, `resourcegroupid` |
| Add to whitelist / create global whitelist | C | `POST /incident/addToWhitelist`, `POST /incident/createGlobalWhitelist` | suppresses detections |
| Remove from whitelist | C | `GET /incident/removeFromWhitelist` | state change via GET: block it in client permissions too |
| Containment (isolate, disable, block) | C | Securonix SOAR playbooks: `TODO-verify` / manual | |

The bundled script implements **no write calls**.

## Pagination
- Incidents: `max` + `offset` (the script loops until fewer than `max` items return).
- Spotter: response `queryId`; pass it back as `queryId` to fetch the next page until `events` is empty.

## Rate limits and errors
Not published publicly (`TODO-verify`). Back off on HTTP 429/5xx; regenerate the token on 401/403 caused by
expiry. Errors may return HTTP 200 with an `error` field: always check the body.

## Required permissions
A dedicated API user with read access to Spotter and incident management; incidents are only visible to users in
the incident's workflow unless "Show Incidents To All Users" is enabled. Role names `TODO-verify`.
