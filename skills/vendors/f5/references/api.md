# F5 BIG-IP / Distributed Cloud API reference (for agents)

Sources (checked 2026-12):
- iControl REST user guide and API reference: https://clouddocs.f5.com/api/icontrol-rest/
- Token auth: https://community.f5.com/kb/technicalarticles/demystifying-icontrol-rest-part-6-token-based-authentication/286793
- Query parameters (`$filter`, `$select`, `$top`, `$skip`): https://community.f5.com/kb/technicalarticles/demystifying-icontrol-rest-part-3---how-to-pass-query-parameters-and-tmsh-option/286957
- AFM address-list: https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_security_firewall_address-list.html
- ASM request log via REST (community threads, not an official reference):
  https://community.f5.com/discussions/technicalforum/rest---retrieve-asm-log-by-support-id/103639
- Distributed Cloud API: https://docs.cloud.f5.com/docs/api ; security events query:
  https://docs.cloud.f5.com/docs/reference/api-ref/ves-io-schema-app_security-appsecuritymonitoringapi-securityeventsquery ;
  event fields: https://docs.cloud.f5.com/docs/reference/security-events-reference

Anything not confirmed in those sources is marked `TODO-verify`.

## BIG-IP authentication (token)

```bash
TOKEN=$(curl -s --cacert "$F5_CA_BUNDLE" -X POST "$F5_HOST/mgmt/shared/authn/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"$F5_USER\",\"password\":\"$F5_PASS\",\"loginProviderName\":\"tmos\"}" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"]["token"])')
```
- Send `X-F5-Auth-Token: $TOKEN`. Default lifetime 1200 s (`TODO-verify` on your version); delete with
  `DELETE /mgmt/shared/authz/tokens/<token>` when done.
- Remote auth (LDAP/RADIUS/TACACS+): set `loginProviderName` to the provider name (`F5_LOGIN_PROVIDER` in the script).
- Basic auth also works on most versions but is discouraged; the script uses tokens.

## BIG-IP read endpoints (tiers R/E)

| Use case | Method + path | Role | Notes |
|---|---|---|---|
| Version | `GET /mgmt/tm/sys/version` | Guest/Auditor | Sanity check |
| Virtual servers | `GET /mgmt/tm/ltm/virtual[?expandSubcollections=true]` | Guest/Auditor | `destination`, `pool`, `policiesReference`, `profilesReference` |
| Pools and members | `GET /mgmt/tm/ltm/pool`, `GET /mgmt/tm/ltm/pool/~Common~<pool>/members` | Guest/Auditor | Back-end hosts |
| ASM policies | `GET /mgmt/tm/asm/policies?$select=id,name,fullPath,enforcementMode,active,virtualServers,versionDatetime` | Auditor (`TODO-verify` minimum ASM role) | `id` is a hash used in sub-paths |
| ASM request log | `GET /mgmt/tm/asm/events/requests?$filter=...&$top=N` | Auditor / Application Security Operations (`TODO-verify`) | Community-documented, not in the official reference |
| One request by support ID | `GET /mgmt/tm/asm/events/requests/<support_id>` | same | Reported as more reliable than `$filter=id eq` |
| AFM address lists | `GET /mgmt/tm/security/firewall/address-list[/~<partition>~<name>]` | Auditor | |
| AFM policies / rules | `GET /mgmt/tm/security/firewall/policy` (+ `/rules`) | Auditor | `TODO-verify` sub-collection names |

ASM `$filter` notes (community reports, version-dependent): `requestDatetime gt '<ISO>'` works,
`requestPolicy/name eq '<policy full path>'` works; `clientIp eq '<ip>'` is `TODO-verify` (if ignored, filter
client-side). `$select` can list `clientIp`, `enforcementState`, `requestDatetime`, etc.

## BIG-IP response endpoints (tier C: human approval required)

| Action | Capability | Method + path | Role |
|---|---|---|---|
| Add IP to AFM address list | `fw.block_indicator`, `waf.block` | `PATCH /mgmt/tm/security/firewall/address-list/~Common~<name>` body `{"addresses": [{"name": "203.0.113.7"}, ...]}` — **replaces** the array: read-modify-write | Firewall Manager (partition-scoped) |
| Remove IP (rollback) | — | same `PATCH` without the address | same |
| ASM IP exception with block flag | `waf.block` | `POST /mgmt/tm/asm/policies/<id>/whitelist-ips` (`blockRequests: "always"`) then `POST /mgmt/tm/asm/tasks/apply-policy` body `{"policyReference": {"link": ".../policies/<id>"}}` | Application Security Editor (`TODO-verify` body fields) |
| Config sync (HA) | — | `POST /mgmt/tm/cm` body `{"command": "run", "utilCmdArgs": "config-sync to-group <group>"}` (`TODO-verify`) | Administrator-level: leave to operators |

The script implements only the AFM address-list add, gated by `--execute --confirm <ip>`.

## Distributed Cloud (XC)

- Base URL: `https://<tenant>.console.ves.volterra.io`; header `Authorization: APIToken $F5XC_API_TOKEN`
  (tokens inherit the creating user's RBAC; create one for a read-only role).
- Namespaces: `GET /api/web/namespaces` (script `xc-namespaces`).
- Security events: `POST /api/data/namespaces/<ns>/app_security/events` (`SecurityEventsQuery`; the reference shows
  `--uri /public/namespaces/<ns>/app_security/events`, so the exact public prefix is `TODO-verify`); body with
  `query` (filter expression such as `{vh_name="ves-io-http-loadbalancer-app"}`), `start_time`, `end_time`,
  `scroll`, `limit` (`TODO-verify` field names). Not implemented in the script.
- Retention: security events 30 days by default, access logs 7 days; export with the **Global Log Receiver**.
- Response (tier C) in XC = editing service policies / WAF exclusions / app firewall objects: do it in the
  console or reviewed IaC, not through this skill.

## Pagination
- iControl REST collections: `$top` + `$skip`; the response may include `nextLink` (often with host `localhost`:
  rewrite to your management host, as the script does), `totalItems`, `currentItemCount`.
- XC security events: scroll-based (`TODO-verify`).

## Rate limits
BIG-IP has no documented per-client REST rate limit, but restjavad is single-instance and heavy ASM log queries
can time out or return 503: keep `$top` small and windows short. The script backs off on 429/503.
XC API limits: `TODO-verify`.

## curl examples

```bash
H="X-F5-Auth-Token: $TOKEN"
curl -s --cacert "$F5_CA_BUNDLE" -H "$H" "$F5_HOST/mgmt/tm/asm/policies?\$select=name,fullPath,enforcementMode,active"
curl -s --cacert "$F5_CA_BUNDLE" -H "$H" -G "$F5_HOST/mgmt/tm/asm/events/requests" \
  --data-urlencode "\$filter=requestDatetime gt '2026-12-19T00:00:00Z'" --data-urlencode "\$top=100"
curl -s --cacert "$F5_CA_BUNDLE" -H "$H" "$F5_HOST/mgmt/tm/asm/events/requests/<support_id>"
curl -s --cacert "$F5_CA_BUNDLE" -H "$H" "$F5_HOST/mgmt/tm/security/firewall/address-list/~Common~IR_BLOCKLIST"
# Tier C (ONLY after approval, response account): full list incl. existing entries
curl -s --cacert "$F5_CA_BUNDLE" -H "X-F5-Auth-Token: $RESP_TOKEN" -H "Content-Type: application/json" -X PATCH \
  "$F5_HOST/mgmt/tm/security/firewall/address-list/~Common~IR_BLOCKLIST" \
  -d '{"addresses":[{"name":"198.51.100.9"},{"name":"203.0.113.7"}]}'
# XC namespaces
curl -s -H "Authorization: APIToken $F5XC_API_TOKEN" "$F5XC_API_URL/api/web/namespaces"
```

## Script
`scripts/f5_api.py`: `version`, `virtuals`, `pools`, `asm-policies`, `asm-events`, `address-lists`,
`xc-namespaces`, and the gated tier C `block-ip`. Standard library only; not tested against a live device.
