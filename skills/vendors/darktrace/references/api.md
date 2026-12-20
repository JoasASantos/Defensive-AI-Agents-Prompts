# Darktrace API notes

**No script ships for Darktrace.** The Threat Visualizer API guide (endpoints, parameters, signing details) is in the
Darktrace Customer Portal behind a login (Product Guides), so we could not confirm endpoints from official docs
(checked 2026-12). Use the official MCP Server (see `integrations/darktrace/README.md`) or confirm the items below
in your portal before writing automation.

## Auth (TODO-verify against the official API guide)
Described consistently by third-party integration docs (SOAR connectors, Microsoft Tech Community examples):
- A token pair created on the appliance/console: **public token** and **private token**.
- Each request carries headers `DTAPI-Token: <public>`, `DTAPI-Date: <UTC time, e.g. YYYYMMDDTHHMMSS>`,
  `DTAPI-Signature: <HMAC-SHA1 hex>`.
- The signature is HMAC-SHA1 keyed with the private token over the request path (with query string), the public
  token and the date, joined by newlines. Clock skew causes failures: keep NTP in sync.
- `TODO-verify`: exact date format, whether the query string is signed, and token permission granularity.

Sketch to adapt after verification (read-only GET):
```bash
DATE=$(date -u +%Y%m%dT%H%M%S); PATH_Q="TODO-verify-endpoint?param=value"
SIG=$(printf '%s\n%s\n%s' "$PATH_Q" "$DARKTRACE_PUBLIC_TOKEN" "$DATE" | openssl dgst -sha1 -hmac "$DARKTRACE_PRIVATE_TOKEN" | awk '{print $2}')
curl -s -H "DTAPI-Token: $DARKTRACE_PUBLIC_TOKEN" -H "DTAPI-Date: $DATE" -H "DTAPI-Signature: $SIG" "$DARKTRACE_URL$PATH_Q"
```

## Endpoints (all TODO-verify)
Third-party connectors expose these operations; map them to endpoints only after checking the official guide:
| Use case | Tier | Endpoint |
|---|---|---|
| Model breaches (list, details, comments) | R | `TODO-verify` |
| Acknowledge / unacknowledge breach | R* | `TODO-verify` |
| AI Analyst incidents / incident events | R | `TODO-verify` |
| Devices, device info, similar devices | R | `TODO-verify` |
| Advanced Search query | R | `TODO-verify` |
| Models, components, enums | R | `TODO-verify` |
| Autonomous Response (Antigena) list / summary | R | `TODO-verify` |
| Create / update Autonomous Response action | C | `TODO-verify` |
| Watched domains add/remove | C | `TODO-verify` |

## How to confirm
1. Customer Portal → Product Guides → API guide for your Threat Visualizer version.
2. Or connect the MCP Server and list tools (`/mcp`, `tools/list`): prefer MCP over hand-signed calls.
3. Record the confirmed endpoint and doc version here, then consider adding `scripts/darktrace_api.py`
   (stdlib only, read-only by default, gated actions with `--execute --confirm`).

Rate limits, pagination and regional URLs: `TODO-verify` (appliance or SaaS instance URL is customer-specific).
