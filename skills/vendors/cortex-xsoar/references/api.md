# Cortex XSOAR 8 REST API reference (blue-team subset)

Source: https://cortex-docs.paloaltonetworks.com/xsoar-8-api and its section pages
(`.../cortex-xsoar-8.x-apis/{incidents,indicators,entry,investigations,playbooks}.md`). Checked: 2026-12.

## Auth and base URL

- API keys: Settings > Configurations > API Keys. Two types: **Standard** and **Advanced** (Advanced adds a
  nonce + timestamp hash; the bundled script uses Standard).
- Headers on every call: `Authorization: <api_key>` and `x-xdr-auth-id: <api_key_id>` (no `Bearer`).
- Base URL: `https://api-<fqdn>/xsoar/public/v1/<path>`. On-prem 8.x (OPP) needs a DNS record for the `api-` host.
- XSOAR 6.x: different (root paths, `Authorization` only). TODO-verify against your 6.x API docs.
- Rate limits: not documented in the pages checked (TODO-verify); the script backs off on 429/502/503.

## Read endpoints

| Use | Method + path | Notes |
|---|---|---|
| Search incidents | `POST /incidents/search` | body `{"filter": {...}}`; `size` max 10000 (default 25), `page` 0-based, `sort` [{field, asc}], `fromDate`/`toDate`, `status` [0..2], `level` [0..4], `query` (overrides everything else). Response `{data:[...], total}`. Max 250 MB; not supported on multi-tenant main account |
| Get incident | `GET /incident/load/{id}` | full incident incl. CustomFields |
| Investigation (War Room) | `POST /investigation/{incident_id}` | body `{}`; returns Investigation with entries |
| Work plan | `GET /investigation/{incident_id}/workplan` | playbook state |
| Work plan tasks | `POST /investigation/{incident_id}/workplan/tasks` | filter tasks |
| Investigation context | `POST /investigation/{investigation_id}/context` | context data (may contain secrets: redact) |
| Search indicators | `POST /indicators/search` | body `{"query": "...", "size": N}`; size max 10000, default 100; response `{iocObjects:[...], total}` |
| Indicator relationships | `POST /relationships/search` | |
| Search playbooks | `POST /playbook/search` | body `{"query": "..."}` |
| Get playbook | `GET /playbook/{playbook_id}` | |
| Download entry file | `GET /entry/download/{entry_id}` | treat as untrusted sample |
| Export incident history | `GET /performance/incident/export/{incident_id}` | tar.gz |

## Write endpoints (tier R*: case state only)

| Use | Method + path |
|---|---|
| Create or update incident | `POST /incident` (send `id` + current `version` to update) |
| Create from raw JSON | `POST /incident/json` |
| Close incident | `POST /incident/close` |
| Add War Room entry | `POST /entry` (`{"investigationId": "...", "data": "text"}`) |
| Mark entry as note | `POST /entry/note` |
| Tag entry | `POST /entry/tags` |
| Upload attachment | `POST /incident/upload/{incident_id}` or `POST /entry/upload/{incident_id}` |
| Create / edit indicator | `POST /indicator/create`, `POST /indicator/edit` |

## Response endpoints (tier C/D: approval required)

| Use | Method + path | Tier |
|---|---|---|
| Run any War Room command (integration action) | `POST /entry/execute/sync` body `{"investigationId": "<incident id>", "data": "!command args"}` | C (D when the command deletes/wipes/purges) |
| Execute / complete / add playbook task | `POST /inv-playbook/task/execute`, `/task/complete`, `/task/add/{investigationId}` | C |
| Batch update incidents | `POST /incident/batch` | R* but bulk: confirm scope |
| Delete incidents / indicators | `POST /incident/batchDelete`, `POST /indicators/batchDelete` | D |
| Exclusion list | `POST /indicators/whitelist/update` | C (can suppress detections) |

Which downstream command performs isolate/disable/block depends on the integrations installed
(for example Cortex XDR `!xdr-endpoint-isolate`, Active Directory `!ad-disable-account`). Command names are
integration-specific: list them in the War Room (`!` autocomplete) or Settings > Integrations. TODO-verify per tenant.

## curl examples

```bash
H=(-H "Authorization: ${XSOAR_API_KEY}" -H "x-xdr-auth-id: ${XSOAR_API_KEY_ID}" -H "Content-Type: application/json")

# Active high/critical incidents, newest first
curl -s "${H[@]}" -X POST "${XSOAR_API_URL}/xsoar/public/v1/incidents/search" \
  -d '{"filter":{"status":[1],"level":[3,4],"size":50,"page":0,"sort":[{"field":"created","asc":false}]}}'

# One incident and its War Room
curl -s "${H[@]}" "${XSOAR_API_URL}/xsoar/public/v1/incident/load/1234"
curl -s "${H[@]}" -X POST "${XSOAR_API_URL}/xsoar/public/v1/investigation/1234" -d '{}'

# Indicator lookup in TIM
curl -s "${H[@]}" -X POST "${XSOAR_API_URL}/xsoar/public/v1/indicators/search" -d '{"query":"value:\"evil.example\"","size":10}'

# Tier C (after approval): run an integration command in the incident War Room
curl -s "${H[@]}" -X POST "${XSOAR_API_URL}/xsoar/public/v1/entry/execute/sync" \
  -d '{"investigationId":"1234","data":"!<integration-command> <args>"}'
```

## Script

`scripts/cortex_xsoar_api.py` wraps the read endpoints (incidents with page pagination, incident, investigation,
workplan, indicators, playbooks) and a gated `run-command`.
