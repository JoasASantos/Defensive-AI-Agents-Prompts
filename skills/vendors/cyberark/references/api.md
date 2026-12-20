# CyberArk PasswordVault REST API reference (blue-team subset)

Applies to **Privilege Cloud** (Shared Services) and **PAM Self-Hosted** (PVWA). Same paths under
`/PasswordVault/API`; authentication differs.

Sources (checked 2026-12):
- CyberArk docs (now Idira-branded): https://docs.cyberark.com/ → Privilege Cloud / PAM Self-Hosted → Developer → REST APIs
  (pages: *Get accounts*, *Get account details*, *Get users*, *Get active sessions* (LiveSessions), *Terminate an active
  session*, *Change credentials immediately*, *Activate user*). Deep links move often: `TODO-verify` the exact URL for your version.
- Platform token: https://api-docs.cyberark.com/create-api-token (Identity Security Platform Shared Services)
- psPAS module (community, useful cross-check of paths): https://github.com/pspete/psPAS

## Authentication

### Privilege Cloud (Shared Services)
1. Create an **Identity service user** (OAuth2 confidential client / "Service user" in Identity Administration)
   and make it a member of the Safes it needs (see Least privilege in `integrations/cyberark/README.md`).
2. Get a platform token:
   `POST https://<identity-tenant-id>.id.cyberark.cloud/oauth2/platformtoken`
   form body `grant_type=client_credentials&client_id=<service-user>&client_secret=<password>`.
   Returns `access_token`, `expires_in` (often 900 s).
3. Call the API with `Authorization: Bearer <access_token>` on
   `https://<subdomain>.privilegecloud.cyberark.cloud/PasswordVault/API/...`.

### PAM Self-Hosted
`POST https://<pvwa>/PasswordVault/API/auth/{CyberArk|LDAP|RADIUS}/Logon` with `{"username":..,"password":..}`
returns a session token used **as-is** in `Authorization: <token>` (no `Bearer`). `POST /auth/Logoff` ends it.
The script does not implement logon (`TODO-verify` for your auth method); pass the token via `CYBERARK_SESSION_TOKEN`.

## Read endpoints (tier R)

| Use | Method + path | Permission | Notes |
|---|---|---|---|
| List / search accounts | `GET /Accounts?search=&filter=&offset=&limit=&sort=` | Safe member: *List accounts* | `filter=safeName eq X`, `modificationTime gte <epoch>`; `limit` ≤ 1000 (default 50); `nextLink` in response |
| Account details | `GET /Accounts/{id}` | *List accounts* | platform, safe, address, userName, `secretManagement` (automatic management, last change/verify status) |
| Account activity | `GET /Accounts/{id}/Activities` | *View audit log* | v10 API; `TODO-verify` availability on Privilege Cloud Gen 3 |
| Vault users | `GET /Users?search=&filter=` | Vault authorization *Audit users* | `filter=userType eq EPVUser`, `componentUser eq false` |
| User details | `GET /Users/{id}` | *Audit users* | `suspended`, `enableUser`, `lastSuccessfulLoginDate`, `vaultAuthorization` |
| Safes | `GET /Safes`, `GET /Safes/{safeUrlId}/Members` | Safe member / *View Safe members* | who can use or retrieve which credentials |
| Active PSM sessions | `GET /LiveSessions?Limit=&Search=&Safe=&FromTime=&ToTime=` | PSM monitoring (Auditors) | `SessionGuid`, user, target, `FromIP`, start time |
| Recorded sessions | `GET /Recordings` | PSM monitoring | `TODO-verify` parameters |
| Platforms | `GET /Platforms` | any authenticated user | |

Vault audit (retrieve password, logon, safe member changes) is **not** exposed as a general REST search: forward
the Vault syslog (CEF) to the SIEM and query there (`references/queries.md`). An Identity Security Platform audit
API exists (`TODO-verify` endpoint and licensing).

## Response endpoints

| Action | Tier | Method + path | Permission |
|---|---|---|---|
| Terminate live PSM session | C | `POST /LiveSessions/{SessionGuid}/Terminate` | caller in *Terminating Live Sessions Users and Groups* (default `PSMLiveSessionTerminators`); `AllowPSMNotifications` enabled |
| Suspend live PSM session | C | `POST /LiveSessions/{SessionGuid}/Suspend` (`/Resume` to undo) | same; `TODO-verify` on Privilege Cloud |
| Rotate credential now (CPM) | C | `POST /Accounts/{id}/Change` body `{"ChangeEntireGroup": false}` | *Initiate CPM account management operations* |
| Reconcile credential | C | `POST /Accounts/{id}/Reconcile` | same |
| Remove Safe member | C | `DELETE /Safes/{safeUrlId}/Members/{memberName}` | *Manage Safe members* (keep out of agent credentials; run by an admin after approval) |
| Re-activate suspended vault user | C | `POST /Users/{id}/Activate` | *Activate users*; only clears a suspension after failed logons |
| Disable a user | C | `TODO-verify` (Identity user disable is in CyberArk Identity admin; vault `PUT /Users/{id}` with `enableUser=false` needs *Manage users*) | |

Tier D (never automate): `DELETE /Accounts/{id}`, `DELETE /Safes/{id}`, `POST /Accounts/{id}/SetNextPassword`,
`POST /Accounts/{id}/Password/Update` (sets a caller-chosen value).

## Pagination and limits
- `GET /Accounts`: `offset` + `limit` (max 1000), plus `nextLink`. Results capped by PVWA `MaxDisplayedRecords`.
- Filter values cannot contain spaces, `+`, `&` or `%`.
- No published numeric rate limit (`TODO-verify`); the script retries on 429/5xx with `Retry-After` or exponential backoff.
- Platform tokens are short-lived: request one per run.

## curl examples
```bash
TOKEN=$(curl -s -X POST "$CYBERARK_IDENTITY_URL/oauth2/platformtoken" \
  -d grant_type=client_credentials --data-urlencode client_id="$CYBERARK_CLIENT_ID" \
  --data-urlencode client_secret="$CYBERARK_CLIENT_SECRET" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# Privileged accounts on one Safe
curl -s "$CYBERARK_PVWA_URL/PasswordVault/API/Accounts?filter=safeName%20eq%20Prod-Windows-Admins&limit=1000" \
  -H "Authorization: Bearer $TOKEN"

# Active PSM sessions
curl -s "$CYBERARK_PVWA_URL/PasswordVault/API/LiveSessions?Limit=100" -H "Authorization: Bearer $TOKEN"

# Tier C (after approval, response service user): terminate a live session
curl -s -X POST "$CYBERARK_PVWA_URL/PasswordVault/API/LiveSessions/<SessionGuid>/Terminate" -H "Authorization: Bearer $RESPONSE_TOKEN"
```
