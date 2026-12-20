# Aqua Platform API reference (blue-team subset)

Checked: 2026-12. Aqua's official API reference (docs.aquasec.com) requires a customer login, so it could not be
read for this pack. Endpoints below were confirmed from Aqua-authored public sources:
- Aqua Terraform provider source: https://github.com/aquasecurity/terraform-provider-aquasec (`client/*.go`, `consts/consts.go`)
- Aqua support article "How to authenticate to the Enterprise API in the CSPM platform" (marked deprecated, superseded by docs.aquasec.com):
  https://support.aquasec.com/support/solutions/articles/16000127855-how-to-authenticate-to-the-enterprise-api-in-the-cspm-platform
Anything else is `TODO-verify`. Customers should check each path against their tenant's API reference.

## Authentication (SaaS)
1. **Token (API key, recommended):** `POST {token_url}/v2/tokens`
   - Headers: `X-API-Key: <key>`, `X-Timestamp: <unix seconds>`, `X-Signature: hex(HMAC_SHA256(secret, timestamp + "POST" + "/v2/tokens" + body))`
   - Body: `{"validity": <minutes 1-1500>, "allowed_endpoints": [...], "csp_roles": [...]}`; `allowed_endpoints` are
     "API methods the token has access to" (e.g. `["GET"]` for read-only; exact accepted values TODO-verify).
   - Response: `{"data": "<token>"}`.
2. **Token (user, legacy):** `POST {token_url}/v2/signin` body `{"email": "...", "password": "..."}` → `data.token`.
   Not for SSO-enforced users. Avoid: it needs a password in the environment.
3. **Tenant URL:** `GET {prov_url}/v1/envs` with `Authorization: Bearer <token>` → `data.ese_url`; Workload Protection
   base URL is `https://<ese_url>` (looks like `https://<env-id>.cloud.aquasec.com`).
4. All Workload Protection calls: `Authorization: Bearer <token>`, `Accept: application/json`.
Self-hosted Aqua: `POST <console>/api/v1/login` (not covered by the script).

| Console (`AQUA_URL`) | Token URL | Provisioning URL |
|---|---|---|
| `https://cloud.aquasec.com` | `https://api.cloudsploit.com` | `https://prov.cloud.aquasec.com` |
| `https://eu-1.cloud.aquasec.com` | `https://eu-1.api.cloudsploit.com` | `https://prov-eu-1.cloud.aquasec.com` |
| `https://asia-1.cloud.aquasec.com` | `https://asia-1.api.cloudsploit.com` | `https://prov-asia-1.cloud.aquasec.com` |
| `https://asia-2.cloud.aquasec.com` | `https://asia-2.api.cloudsploit.com` | `https://prov-asia-2.cloud.aquasec.com` |
| `https://ap-2.cloud.aquasec.com` | `https://ap-2.api.cloudsploit.com` | `https://prov-ap-2.cloud.aquasec.com` |

## Read endpoints (on `https://<ese_url>`)
| Use case | Method + path | Notes |
|---|---|---|
| Registries | `GET /api/v1/registries` | Connection check |
| One image | `GET /api/v2/images/{registry}/{repository}/{tag}` | `disallowed`, `scan_status`, vuln counts, `assurance_results`, `malware`, `sensitive_data` |
| Vulnerability risks | `GET /api/v2/risks/vulnerabilities` | `page`, `pagesize`, `include_vpatch_info`, `show_negligible`, `hide_base_image`, `image_name=<repo>:<tag>`, `registry_name`; response `count`, `page`, `pagesize`, `result[]` |
| Acknowledged risks | `GET /api/v2/risks/acknowledge?order_by=date` | Risk acceptance records |
| Enforcer groups | `GET /api/v1/hostsbatch`, `GET /api/v1/hostsbatch/{name}` | `enforce`, protections |
| Runtime policy | `GET /api/v2/runtime_policies/{name}` | Drift prevention, blocking, exec controls |
| Incidents / audit events | TODO-verify | Use console export or SIEM forwarding |
| Hosts / workloads inventory | TODO-verify | |
| CSPM findings (CloudSploit API on `api.cloudsploit.com`) | TODO-verify | |

## Response endpoints (tier C/D)
| Action | Method + path | Tier | Rollback |
|---|---|---|---|
| Disallow image (block new containers from it) | `POST /api/v1/images/disallow` body `{"comment": "...", "images": [{"registry": "...", "repository": "...", "tag": "..."}]}` | C | `POST /api/v1/images/allow` same body |
| Change runtime policy | `PUT /api/v2/runtime_policies/{name}` (full policy JSON) | C | PUT the saved previous JSON |
| Create / delete runtime policy | `POST /api/v2/runtime_policies`, `DELETE /api/v2/runtime_policies/{name}` | C / D | |
| Change enforcer group | `PUT /api/v1/hostsbatch?update_enforcers=true`, `DELETE /api/v1/hostsbatch/{name}?delete_related=true` | C / D | |
| Acknowledge (accept) risks | `POST /api/v2/risks/acknowledge`; remove: `DELETE /api/v2/risks/acknowledge/multiple` | R* (needs approval per vuln policy) | |
| Rescan image | `POST /api/v1/images/rescan` | R* | |
| Remove image from inventory | `DELETE /api/v2/images/{registry}/{repository}/{tag}` | D | re-register |
| Pod isolation / generated runtime policy (Aqua Compass) | TODO-verify | C | |

The script implements only `disallow-image` / `allow-image` (gated). Runtime policy edits are done in the console
or with a reviewed manual call because the full policy JSON must be round-tripped.

## Pagination and limits
- `page` (1-based) + `pagesize`; stop when `page * pagesize >= count` or `result` is empty.
- Rate limits: not public: TODO-verify. The Terraform provider applies a client-side limiter; the script backs off on 429.

## curl examples
```bash
TS=$(date +%s); BODY='{"validity":30,"allowed_endpoints":["GET"]}'
SIG=$(printf '%s' "${TS}POST/v2/tokens${BODY}" | openssl dgst -sha256 -hmac "${AQUA_API_SECRET}" -hex | sed 's/^.* //')
TOKEN=$(curl -s -X POST "https://api.cloudsploit.com/v2/tokens" -H "Content-Type: application/json" \
  -H "X-API-Key: ${AQUA_API_KEY}" -H "X-Timestamp: ${TS}" -H "X-Signature: ${SIG}" -d "${BODY}" | jq -r .data)
ESE=$(curl -s "https://prov.cloud.aquasec.com/v1/envs" -H "Authorization: Bearer ${TOKEN}" | jq -r .data.ese_url)
curl -s "https://${ESE}/api/v1/registries" -H "Authorization: Bearer ${TOKEN}"
curl -sG "https://${ESE}/api/v2/risks/vulnerabilities" -H "Authorization: Bearer ${TOKEN}" \
  --data-urlencode "page=1" --data-urlencode "pagesize=100" --data-urlencode "image_name=library/nginx:1.25" \
  --data-urlencode "registry_name=Docker Hub"
# Tier C, only after approval, with the response key's token:
curl -s -X POST "https://${ESE}/api/v1/images/disallow" -H "Authorization: Bearer ${RESPONSE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"comment":"IR-123","images":[{"registry":"Docker Hub","repository":"library/nginx","tag":"1.25"}]}'
```

## Script
`scripts/aqua_security_api.py`: `whoami-env`, `registries`, `image`, `vulns`, `enforcer-groups`, `runtime-policy`,
`acks`; gated `disallow-image` / `allow-image` (dry run unless `--execute --confirm "<registry>/<repo>:<tag>"`,
uses `AQUA_RESPONSE_API_KEY`/`AQUA_RESPONSE_API_SECRET`).
