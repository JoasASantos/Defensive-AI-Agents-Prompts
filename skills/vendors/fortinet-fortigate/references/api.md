# FortiOS REST API and FortiAnalyzer JSON-RPC (blue-team subset)

Checked: 2026-12. The complete FortiOS, FortiAnalyzer and FortiManager API references are on the **Fortinet
Developer Network (FNDN, login required)**. Endpoints below were confirmed in public Fortinet docs / KB articles
or in the reviewed source of the community MCP servers (which cite their FNDN paths); anything else is `TODO-verify`.

## FortiOS REST API (FortiGate)

### Auth
- Create a **REST API Admin** (System → Administrators → Create New → REST API Admin), assign an admin profile,
  set **Trusted Hosts**, store the generated token. Docs: FortiOS Administration Guide, *Using APIs*:
  https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/940602
- Send `Authorization: Bearer <token>`. The `access_token=` URL parameter needs `rest-api-key-url-query` enabled on
  older releases and was removed in FortiOS 8.0 (Fortinet community KB); do not use it.
- Base URL: `https://<fortigate>[:<admin-port>]/api/v2/`. Add `?vdom=<name>` for multi-VDOM units.

### Read endpoints (tier R)
| Use case | Endpoint | Source |
|---|---|---|
| System status / version | `GET /api/v2/monitor/system/status` | community server source (FNDN path) |
| Firewall policies | `GET /api/v2/cmdb/firewall/policy` (`/{policyid}` for one) | admin guide examples; server source |
| Address objects / groups | `GET /api/v2/cmdb/firewall/address`, `GET /api/v2/cmdb/firewall/addrgrp` | server source |
| Services | `GET /api/v2/cmdb/firewall.service/custom`, `.../firewall.service/group` | server source |
| Local-in policies | `GET /api/v2/cmdb/firewall/local-in-policy` | server source |
| Admin accounts | `GET /api/v2/cmdb/system/admin` | server source |
| Active sessions | `GET /api/v2/monitor/firewall/session` (filters TODO-verify) | server source |
| ARP / DHCP leases | `GET /api/v2/monitor/network/arp`, `GET /api/v2/monitor/system/dhcp` | server source |
| IPsec tunnels | `GET /api/v2/monitor/vpn/ipsec` | server source |
| Local logs | `GET /api/v2/log/<memory|disk|fortianalyzer|forticloud>/<category>/<subtype>?filter=...` e.g. `/api/v2/log/memory/event/system` | Fortinet KB "Retrieve event logs using an API GET request with specific filters"; other category/subtype combinations (`traffic/forward`, `event/vpn`, `utm/ips`) TODO-verify on FNDN |

Log filter: `filter=_metadata.timestamp>=<epoch-ms>`; multiple `filter=` parameters are ANDed; OR inside one
filter with commas, `filter=srcintf%3D*%22wan1%22,srcintf%3D*%22wan2%22`. Paging parameters `rows` / `start`
are TODO-verify (FNDN); the script uses them and stops when a page comes back short.

### Response endpoints (tier C: approval)
| Action | Endpoint | Source |
|---|---|---|
| Create address object | `POST /api/v2/cmdb/firewall/address` body `{"name": "soc-block-203.0.113.7", "subnet": "203.0.113.7 255.255.255.255", "comment": "..."}` | server source (create_address_object) |
| Add to deny group | `GET` then `PUT /api/v2/cmdb/firewall/addrgrp/<group>` body `{"member": [{"name": "..."}, ...]}` (full list) | cmdb pattern; PUT semantics TODO-verify on FNDN |
| Remove (rollback) | `PUT` group without the member, then `DELETE /api/v2/cmdb/firewall/address/<name>` | same |
| Ban / quarantine IP | `POST /api/v2/monitor/user/banned/add_users` (`ip_addresses`, `expiry`) | **TODO-verify** (only third-party wrappers seen); not in the script |
| Policy create/edit | `POST|PUT /api/v2/cmdb/firewall/policy` | human change process only |

Errors: JSON body with `status`, `http_status`, `error`. Rate limits are not documented publicly; the
community server notes no enforced limit; the script backs off on 429/503 anyway.

## FortiAnalyzer JSON-RPC API

### Auth
- FAZ 7.2.2+ supports **API tokens** for API users (System Settings → Administrators → API user, JSON API access
  Read-Only/Read-Write, trusted hosts). Send `Authorization: Bearer <token>` and no `session` field.
  Older releases: `exec /sys/login/user` → `session` id (not implemented in the script).
- Endpoint: `POST https://<faz>/jsonrpc` with body
  `{"id": 1, "jsonrpc": "2.0", "method": "<get|add|update|delete|exec>", "params": [{"url": "<path>", ...}]}`.

### Read endpoints (tier R; paths as cited by fortianalyzer-mcp from FNDN, apiver 3)
| Use case | Method + URL | Key params |
|---|---|---|
| Start log search | `add /logview/adom/{adom}/logsearch` | `apiver: 3`, `logtype`, `device: [{"devid": "All_FortiGate"}]`, `time-range: {"start": "YYYY-MM-DD HH:MM:SS", "end": "..."}`, `filter`, `limit`, `offset`, `time-order` → returns `tid` |
| Fetch results | `get /logview/adom/{adom}/logsearch/{tid}` | `apiver: 3`, `limit` (≤ 500), `offset`; done when `percentage` = 100 |
| Cancel search | `delete /logview/adom/{adom}/logsearch/{tid}` | |
| Log fields | `get /logview/adom/{adom}/logfields` | `logtype` |
| Alerts | `get /eventmgmt/adom/{adom}/alerts` | `apiver: 3`, `time-range`, `filter`, `limit` (≤ 2000), `offset` |
| Alert logs | `get /eventmgmt/adom/{adom}/alertlogs` | alert ids |
| Incidents | `get /incidentmgmt/adom/{adom}/incidents` | `apiver: 3`, `time-range`, `filter`, `limit`, `offset` |
| Devices | `get /dvmdb/adom/{adom}/device` | |
| FortiView | `add /fortiview/adom/{adom}/{view-name}/run` then `get .../run/{tid}` | |
| PCAP | `get /logview/pcapfile` | |

### Case-state endpoints (R*) and changes
- `update /eventmgmt/adom/{adom}/alerts/ack`, `update /eventmgmt/adom/{adom}/alerts/comment`,
  `update /incidentmgmt/adom/{adom}/incident/{incid}`: allowed `R*`.
- Device add/delete (`exec /dvm/cmd/add/device`, `/dvm/cmd/del/device`): tier D on logging coverage; never automate.

### Paging and limits
Log search: page with `offset` on the fetch call (≤ 500 per fetch) while the task is complete; alerts/incidents:
`offset` + `limit`. FAZ 7.6.5+ exposes per-user API rate limits; back off on errors.

## curl examples
```bash
# FortiGate: policies (read token)
curl -s -H "Authorization: Bearer ${FORTIGATE_API_TOKEN}" "https://${FORTIGATE_HOST}/api/v2/cmdb/firewall/policy?vdom=${FORTIGATE_VDOM:-root}"

# FortiGate: memory event/system logs since an epoch-ms timestamp
curl -s -G -H "Authorization: Bearer ${FORTIGATE_API_TOKEN}" "https://${FORTIGATE_HOST}/api/v2/log/memory/event/system" \
  --data-urlencode "filter=_metadata.timestamp>=1765000000000"

# FortiAnalyzer: start a search, then fetch by tid
curl -s -H "Authorization: Bearer ${FORTIANALYZER_API_TOKEN}" -H "Content-Type: application/json" "https://${FORTIANALYZER_HOST}/jsonrpc" \
  -d '{"id":1,"jsonrpc":"2.0","method":"add","params":[{"url":"/logview/adom/root/logsearch","apiver":3,"logtype":"attack",
       "device":[{"devid":"All_FortiGate"}],"time-range":{"start":"2026-12-19 00:00:00","end":"2026-12-20 00:00:00"},
       "filter":"dstip==203.0.113.7","limit":500,"offset":0,"time-order":"desc"}]}'
curl -s -H "Authorization: Bearer ${FORTIANALYZER_API_TOKEN}" -H "Content-Type: application/json" "https://${FORTIANALYZER_HOST}/jsonrpc" \
  -d '{"id":2,"jsonrpc":"2.0","method":"get","params":[{"url":"/logview/adom/root/logsearch/<tid>","apiver":3,"limit":500,"offset":0}]}'

# Tier C (response token, after approval): create address + append to deny group
curl -s -X POST -H "Authorization: Bearer ${FORTIGATE_RESPONSE_API_TOKEN}" -H "Content-Type: application/json" \
  "https://${FORTIGATE_HOST}/api/v2/cmdb/firewall/address?vdom=root" \
  -d '{"name":"soc-block-203.0.113.7","subnet":"203.0.113.7 255.255.255.255","comment":"INC-123 approved by <approver>"}'
```

## Script
`scripts/fortinet_fortigate_api.py`: `status`, `policies`, `addresses`, `get <cmdb|monitor|log path>` (GET only),
`fgt-logs`, `faz-logs`, `faz-alerts`, `faz-incidents`, and gated `block-ip` (`--execute --confirm <ip>`,
`--unblock` to roll back). Not tested against a live tenant.
