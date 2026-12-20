# PAN-OS XML API reference (blue-team subset)

Docs: https://docs.paloaltonetworks.com/ngfw/api (PAN-OS and Panorama XML API). Checked: 2026-12.
The PAN-OS REST API (`/restapi/v<version>/...`) covers config objects and policies only; logs and op commands
need the XML API, so this pack uses the XML API. Strata Cloud Manager has its own REST API
(https://pan.dev/scm/): OAuth2 client credentials, TODO-verify endpoints before use.

## Auth
- Base URL: `https://<firewall-or-panorama>/api/` (management interface; Panorama for device groups and
  collector logs; add `target=<serial>` to address one managed firewall through Panorama).
- Get a key (once, per dedicated admin): `type=keygen` with `user` and `password` (POST body, never a URL in shell history):
  ```bash
  curl -s -X POST "https://${PANOS_HOST}/api/" --data-urlencode type=keygen \
       --data-urlencode user="${PANOS_USER}" --data-urlencode password="${PANOS_PASSWORD}"
  ```
- Send the key in the **`X-PAN-KEY` header** (keeps it out of URLs and logs). `key=` as a parameter also works but leaks into logs.
- Key lifetime: Device → Setup → Management → Authentication Settings (API key lifetime); rotate keys.
- Roles: see `integrations/palo-alto-ngfw/README.md` (read key vs response key).

## Read endpoints (tier R)
| Use case | Request | Doc |
|---|---|---|
| Logs (create job) | `type=log&log-type=<type>&query=<filter>&nlogs=<1-5000>&skip=<n>&dir=backward` | Retrieve Logs: https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/retrieve-logs |
| Logs (get result) | `type=log&action=get&job-id=<id>` (poll until `<status>FIN</status>`; `<log>` absent while pending) | same |
| Logs (cancel job) | `type=log&action=finish&job-id=<id>` | same |
| Running config | `type=config&action=show&xpath=<xpath>` | Configuration API (PAN-OS XML API request types) |
| Candidate config | `type=config&action=get&xpath=<xpath>` | same (includes uncommitted changes) |
| Operational (read) | `type=op&cmd=<xml>` with `<show>…</show>` or `<test><security-policy-match>…` | Run Operational Mode Commands |
| Reports | `type=report&reporttype=dynamic|predefined|custom&reportname=<name>` | Get Reports (TODO-verify names) |

Log types (`log-type`): `traffic`, `threat`, `config`, `system`, `hipmatch`, `globalprotect`, `wildfire`, `url`,
`data`, `corr`, `corr-detail`, `corr-categ`, `userid`, `auth`, `gtp`, `external`, `iptag`, `decryption`.
Defaults: `nlogs` 20 (max 5000), `skip` 0, `dir` backward (newest first).

Useful XPaths (single vsys firewall):
- Security rules: `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules`
- Address objects: `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address`
- Panorama pre-rules: `/config/devices/entry[@name='localhost.localdomain']/device-group/entry[@name='<dg>']/pre-rulebase/security/rules`
- Shared objects: `/config/shared/address`

## Response endpoints (tier C: approval required)
| Action | Request | Doc |
|---|---|---|
| Tag IP for a Dynamic Address Group (block/quarantine) | `type=user-id` with `cmd=<uid-message>…<register><entry ip="x"><tag><member timeout="86400">soc-block</member></tag></entry></register>…` | Apply User-ID Mapping and Populate Dynamic Groups: https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-use-cases/apply-user-id-mapping-and-populate-dynamic-address-groups-api |
| Remove tag (rollback) | same with `<unregister>` | same |
| Config change | `type=config&action=set|edit|delete&xpath=…&element=…` then `type=commit&cmd=<commit></commit>` | Configuration / Commit API. **Human change process only**; not in the script |

`timeout` is 0–2,592,000 seconds (0 = never expires). Payload limits: GET for < 2 KB, POST up to 5 MB.
Optional `vsys=<vsys>` and, via Panorama, `target=<serial>`.

## Pagination and limits
- Logs: one job returns up to `nlogs` (≤ 5000). Page by re-creating the job with `skip += nlogs` until fewer than
  `nlogs` entries come back. Pin the time window in the filter so paging is stable.
- Concurrency: Palo Alto recommends at most five concurrent API requests; log jobs load the management plane.
- No documented HTTP 429 contract; the script still backs off on 429/503.
- Errors come as HTTP 200 with `<response status="error">`; always check `status`.

## curl examples (env placeholders)
```bash
# threat logs for an IP (job), then fetch
curl -s -H "X-PAN-KEY: ${PANOS_API_KEY}" "https://${PANOS_HOST}/api/" -G \
  --data-urlencode type=log --data-urlencode log-type=threat \
  --data-urlencode "query=( addr.dst in 203.0.113.7 )" --data-urlencode nlogs=500
curl -s -H "X-PAN-KEY: ${PANOS_API_KEY}" "https://${PANOS_HOST}/api/?type=log&action=get&job-id=<job>"

# running security rules
curl -s -H "X-PAN-KEY: ${PANOS_API_KEY}" "https://${PANOS_HOST}/api/" -G --data-urlencode type=config \
  --data-urlencode action=show \
  --data-urlencode "xpath=/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/security/rules"

# tier C: tag an IP for 24 h (response key, after approval)
curl -s -X POST -H "X-PAN-KEY: ${PANOS_RESPONSE_API_KEY}" "https://${PANOS_HOST}/api/" \
  --data-urlencode type=user-id \
  --data-urlencode 'cmd=<uid-message><version>1.0</version><type>update</type><payload><register><entry ip="203.0.113.7"><tag><member timeout="86400">soc-block</member></tag></entry></register></payload></uid-message>'
```

## Script
`scripts/palo_alto_ngfw_api.py`: `logs`, `rules`, `config`, `op` (only `<show>` and `<test><security-policy-match>`),
`registered-ips`, and gated `tag-ip` (`--execute --confirm <ip>`, `--unregister` for rollback). Not tested against a live device.
