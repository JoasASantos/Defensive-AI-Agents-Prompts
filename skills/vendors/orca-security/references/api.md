# Orca Security API reference (agent use)

**No script ships for Orca.** Orca's REST API documentation (`https://docs.orcasecurity.io/...`) is behind the Orca
login (it redirects to region selection), so endpoints cannot be confirmed from official public docs as this brief
requires. Use the **official Orca MCP Server** instead; it covers alerts, assets, attack paths, discovery and
documentation search with the same token. Checked 2026-12.

## Confirmed (from Orca's public MCP docs, https://mcp-docs.orca.security/)

| Item | Value |
|---|---|
| Token header | `Authorization: Token <ORCA_API_TOKEN>` |
| Regional API hosts | US `https://api.orcasecurity.io`, EU `https://api.eu.orcasecurity.io`, AU `https://api.au.orcasecurity.io`, IN `https://api.in.orcasecurity.io`, SA `https://api.sa.orcasecurity.io` |
| MCP endpoints (token) | `<regional host>/mcp` |
| MCP endpoint (OAuth) | `https://mcp.orcasecurity.io` (no token auth) |
| Token creation | Orca console (*Settings → API / Integrations*, `TODO-verify` menu path); tokens carry the creating user's or assigned role's permissions |

## Reported by third-party integrations (TODO-verify in the Orca docs after login)

These come from integration guides (Torq KB, Google SecOps marketplace, Praetorian, Brinqa), not from Orca's public
docs. Do not automate against them until verified in your tenant's API reference.

| Use case | Reported endpoint | Notes |
|---|---|---|
| Query alerts / assets (Serving Layer) | `POST /api/serving-layer/query` | JSON body with a `query` object on a model (e.g. `Alert`, `AwsEc2Instance`), filters with `operator`/`values`, `select`, `order_by` (e.g. `-OrcaScore`), `limit`, `start_at_index`, `get_results_and_count`. Reported page size up to 1000. Orca deprecated several older REST calls in favour of this endpoint |
| Validate a token | a session endpoint (`TODO-verify` path) | Used by connectors as a health check |

Illustrative request (shape only, `TODO-verify` every field):

```bash
curl -s -X POST "$ORCA_API_HOST/api/serving-layer/query" \
  -H "Authorization: Token $ORCA_API_TOKEN" -H 'Content-Type: application/json' \
  -d '{"query":{"models":["Alert"],"type":"object_set","with":{"type":"operation","operator":"and","values":[{"key":"RiskLevel","values":["critical","high"],"type":"str","operator":"in"},{"key":"Status","values":["open","in_progress"],"type":"str","operator":"in"}]}},"limit":100,"start_at_index":0,"order_by[]":["-OrcaScore"],"select":["AlertId","Title","OrcaScore","RiskLevel","Status"]}'
```

## Response actions

Orca does not isolate hosts or change cloud resources. The only state changes are alert-level (status, snooze,
score, comment): use MCP `update_alert_status` (confirmed) on the gated `orca-response` server entry. Containment goes
through the cloud provider pack (`aws-security`, `microsoft-defender-for-cloud`, `google-security-command-center`).

## Pagination and rate limits

MCP `discovery_search` returns up to 10 results plus an `app_url`. REST pagination (`start_at_index` / `limit`) and
rate limits are `TODO-verify`; Orca does not publish a fixed per-key rate limit. Back off on HTTP 429.

## When to add a script

After an engineer with Orca access confirms the Serving Layer schema in the in-app API docs, add
`scripts/orca_security_api.py` following the repository pattern (stdlib only, read-only by default,
`--execute --confirm` for alert status changes) and update this file with the doc reference.
