# Sysdig Secure API reference (blue-team subset)

Checked: 2026-12. Sources:
- Sysdig API overview, regions and auth: https://docs.sysdig.com/en/developer-tools/sysdig-api/
- Per-region API reference (Next Gen): `https://<ui-host>/apidocs/secure?_product=SDS` (e.g. https://secure.sysdig.com/apidocs/secure?_product=SDS)
- Endpoint paths and parameters below were confirmed from Sysdig's official `@sysdig/secure-mcp-server` (npm v0.0.9,
  README tool table and source), which calls them with the same Bearer token: https://www.npmjs.com/package/@sysdig/secure-mcp-server
- MCP docs (permissions, rate limits): https://docs.sysdig.com/en/sysdig-secure/secure-ai/sysdig-mcp-server/

## Authentication
- `Authorization: Bearer <token>` where the token is a **team-based service account**, a **global service account**
  or a user API token. Prefer a team-based service account scoped to the zones the agent may see.
- Env vars used here: `SYSDIG_SECURE_URL` (host) and `SYSDIG_SECURE_API_TOKEN` (read). Keep a separate
  `SYSDIG_RESPONSE_API_TOKEN` for Response Actions.

## Base URLs
- **App/UI host** (what the official MCP server calls; works for every path below): US East `https://secure.sysdig.com`,
  US West AWS `https://us2.app.sysdig.com`, US West GCP `https://app.us4.sysdig.com`, others per the
  "SaaS Regions and IP Ranges" page.
- **Public API host** (documented for the Next Gen public API, `/secure/...` and `/platform/...` paths):
  `https://api.us1.sysdig.com`, `api.us2`, `api.us3`, `api.us4`, `api.eu1`, `api.eu2`, `api.au1`, `api.me2`, `api.in1`.
  On-prem: `https://api.<sysdig.dnsName>`. Whether `/api/v1/...` internal paths are served on the public API host: TODO-verify.

## Read endpoints

| Use case | Method + path | Key parameters |
|---|---|---|
| Runtime events (Falco + ML) | `GET /secure/events/v1/events` | `from`, `to` (ns epoch), `filter`, `limit`, `cursor` (cursor ignores from/to) |
| One event | `GET /secure/events/v1/events/{event_id}` | |
| Distinct field values | `GET /secure/events/v2/eventFields/{field}` | `from`, `to`, `filter` |
| Event count histogram | `GET /api/v1/secureEvents/count` | `from`, `to`, `filter`; window ≤ 14 days |
| Event timeseries | `GET /api/v1/secureEvents/timeseriesBy` | `from`, `to`, field, `limit`, `filter`; window ≤ 14 days |
| Process tree | `GET /api/process-tree/v1/process-branches/{event_id}` and `GET /api/process-tree/v1/process-trees/{event_id}` | |
| Threat groups | `GET /api/v1/threatsEngine/groups`, `/groups/{groupId}`, `/groups/{groupId}/threats`, `/rules`, `/resources` | `limit`, `offset`, filters |
| Threat | `GET /api/v1/threatsEngine/threats/{threatId}` | |
| Runtime vuln scan results | `GET /secure/vulnerability/v1/runtime-results` | `cursor`, `limit` (≤1000), `filter`, `sort`, `order` |
| Full scan result | `GET /secure/vulnerability/v1/results/{resultId}` | |
| Vulnerability findings | `GET /api/secure/analytics/v1/data/vulnerabilities/findings` (also `/by-image`, `/by-resource`) | `severity_in`, `hasFix`, `hasExploit`, `hasException`, `limit`, `zoneId_in` |
| Posture/identity findings | `POST /api/platform/analytics/v1/data/query` | Saved query ids (posture 211/215, identity 110–112) per MCP source; body format TODO-verify, prefer MCP |
| Posture controls / policies | `GET /api/cspm/v1/policy/controls/search`, `GET /api/cspm/v1/policy/policies/list` | |
| SysQL | `GET /api/sysql/v2/query` | `q` (ends with `;`), `limit`, `offset` |
| NL → SysQL | `GET /api/sage/sysql/generate` | `question` |
| Cloud accounts | `GET /api/cloudauth/v1/accounts` | Do not request decrypted credentials |
| Zones | `GET /api/v2/zones` | |
| Threat intel feed | `GET /api/secure/threat-center/v1/articles` | |
| Who am I / permissions | `GET /api/users/me`, `GET /api/users/me/permissions` | Use as a connection pre-check |

## Response endpoints (tier C/D)

| Action | Method + path | Tier |
|---|---|---|
| List available actions and parameter schemas | `GET /secure/response-actions/v1alpha1/actions` (optional `context_event_id`) | R |
| Submit action | `POST /secure/response-actions/v1alpha1/action-executions` body `{"actionType": "...", "parameters": {...}, "callerId": "..."}` | C (`ISOLATE_NETWORK`, `PAUSE_CONTAINER`, `KILL_PROCESS`), D (`KILL_CONTAINER`, `DELETE_POD`) |
| Execution status | `GET /secure/response-actions/v1alpha1/action-executions/{id}` | R |
| List executions | `GET /secure/response-actions/v1alpha1/action-executions` | R |
| Undo (reversible types only) | `DELETE /secure/response-actions/v1alpha1/action-executions/{id}` | C |
| Capture storage pre-check | `GET /platform/v1/configuration/capture-storage` | R |

Action type names other than those listed (file quarantine, capture, get logs, file acquire): read them from the
`actions` list in your tenant; do not hardcode. `v1alpha1` means the API can change.

## Pagination
- Events and runtime results: opaque `cursor`. The next cursor is returned in the response page object
  (`page.next` in current responses: TODO-verify; the script also checks `next`/`nextCursor`).
- Threats Engine, SysQL: `limit` + `offset`.

## Rate limits
- Hosted MCP: 20 requests / 10 s and 5 concurrent per customer (documented). REST API limits are not published
  in the pages checked: TODO-verify. The script backs off on HTTP 429 using `Retry-After`.

## Required permissions
- Events feed: `policy-events.read`. SysQL: `sage.exec`, `risks.read` (documented on the MCP page).
- Vulnerabilities, posture, Threats Engine, Response Actions: TODO-verify exact permission names in the role editor.

## curl examples
```bash
H="Authorization: Bearer ${SYSDIG_SECURE_API_TOKEN}"
NOW=$(($(date +%s)*1000000000)); FROM=$((NOW-86400*1000000000))
curl -sG -H "$H" "${SYSDIG_SECURE_URL}/secure/events/v1/events" \
  --data-urlencode "from=${FROM}" --data-urlencode "to=${NOW}" --data-urlencode "limit=100" \
  --data-urlencode 'filter=severity in ("0","1","2","3")'
curl -s -H "$H" "${SYSDIG_SECURE_URL}/secure/events/v1/events/${EVENT_ID}"
curl -s -H "$H" "${SYSDIG_SECURE_URL}/api/process-tree/v1/process-trees/${EVENT_ID}"
curl -sG -H "$H" "${SYSDIG_SECURE_URL}/secure/vulnerability/v1/runtime-results" \
  --data-urlencode 'filter=kubernetes.cluster.name="production" and hasRunningVulns="true"' --data-urlencode "limit=100"
curl -sG -H "$H" "${SYSDIG_SECURE_URL}/api/sysql/v2/query" --data-urlencode "q=MATCH KubeWorkload RETURN KubeWorkload LIMIT 5;"
# Tier C, only after approval, with the response token:
curl -s -X POST -H "Authorization: Bearer ${SYSDIG_RESPONSE_API_TOKEN}" -H "Content-Type: application/json" \
  "${SYSDIG_SECURE_URL}/secure/response-actions/v1alpha1/action-executions" \
  -d '{"actionType":"ISOLATE_NETWORK","parameters":{},"callerId":"blue-team-agent"}'
```

## Script
`scripts/sysdig_api.py` (stdlib only): `whoami`, `events`, `event`, `event-fields`, `process-tree`, `threat-groups`,
`threat-group`, `runtime-results`, `scan-result`, `vulns`, `sysql`, `actions`, `executions`; and gated `respond` / `undo`.
