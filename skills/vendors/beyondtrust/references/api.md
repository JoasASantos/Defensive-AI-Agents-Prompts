# BeyondTrust API reference (blue-team subset)

Sources (checked 2026-12):
- Password Safe / BeyondInsight API v3 usage: https://docs.beyondtrust.com/bips/reference/beyondinsight-and-password-safe-api-usage
- Per-endpoint references: `https://docs.beyondtrust.com/bips/reference/<operation>` (e.g. `get-api-public-v3-sessions`,
  `post-api-public-v3-sessions-sessionid-terminate`, `get-api-public-v3-useraudits`, `get-api-public-v3-users`,
  `get-api-public-v3-managedaccounts`, `get-api-public-v3-requests`, `post-api-public-v3-auth-connect-token`,
  `post-api-public-v3-managedaccounts-managedaccountid-requests-terminate`,
  `post-api-public-v3-managedaccounts-managedaccountid-credentials-change`)
- PRA Reporting API: https://docs.beyondtrust.com/pra/v1/reference/reporting-api
- PRA Command API v2 terminate: https://docs.beyondtrust.com/pra/reference/apicommandv2sessionterminate
- PRA Configuration API (vault account users): https://docs.beyondtrust.com/pra/reference/apiconfigvaultaccountuserindex
- Insights API: https://docs.beyondtrust.com/insights/docs/get-started-with-the-insights-api

## 1. Password Safe / BeyondInsight API v3

Base: `https://<host>/BeyondTrust/api/public/v3` (on-prem or cloud instance URL). TLS required.

### Authentication
1. Get credentials, one of:
   - **OAuth client credentials:** `POST {base}/Auth/connect/token`, form body
     `grant_type=client_credentials&client_id=...&client_secret=...` → `{"access_token","expires_in","token_type":"Bearer"}`.
     Send `Authorization: Bearer <access_token>`.
   - **PS-Auth API key:** `Authorization: PS-Auth key=<api-key>; runas=<user>; pwd=[<password>];`
     (`pwd` only if the API registration requires it; `challenge` added on a second call when 2FA returns 401 with
     `WWW-Authenticate-2FA`).
2. `POST {base}/Auth/SignAppin` → session cookie; send the cookie on every call. Idle timeout 20 minutes.
3. `POST {base}/Auth/Signout` when done.

### Read endpoints (tier R)
| Use | Method + path | Permission | Notes |
|---|---|---|---|
| Requestable managed accounts | `GET /ManagedAccounts` | Requestor, Requestor/Approver, Administrators or ISA | `type`, `systemName`, `accountName`, `workgroupName`, `systemID`, `ipAddress`, `limit` (1000), `offset`; account must be *API enabled* |
| Release requests | `GET /Requests` | Requestor/Approver roles on the account | `status` all/active/pending, `queue` req/app |
| Sessions | `GET /Sessions` | Administrators, ISA, Session Auditor, Recorded/Active Session Reviewer (Read) | `status`, `userID`; fields `SessionID`, `UserID`, `ManagedAccountID`, `AssetName`, `Protocol`, `StartTime`, `EndTime`, `Status`, `RequestID`, `RecordKey`; max 100,000 results |
| User audits | `GET /UserAudits` | User Audits (Read) | `username`, `actionType`, `section`, `startDate`, `endDate`, `limit` (1000), `offset`; returns `{Data, TotalCount}` |
| Users | `GET /Users` | User Accounts Management (Read) | `username` (name, `domain\user` or UPN), `includeInactive`; fields incl. `IsQuarantined`, `LastLoginDate`, `LastLoginAuthenticationType` |

Not used by agents: `POST /Requests` + `GET /Credentials/{requestId}` (retrieves a password: secret exposure).

### Response endpoints (tier C: approval required, separate credentials)
| Action | Method + path | Permission |
|---|---|---|
| Terminate an active session | `POST /Sessions/{sessionID}/terminate` | Password Safe API Global Quarantine (Full control), Administrators, ISA or Active Session Reviewer |
| Terminate all active requests for an account | `POST /ManagedAccounts/{managedAccountID}/Requests/terminate` | Password Safe API Global Quarantine (Full control) |
| Rotate credential | `POST /ManagedAccounts/{managedAccountID}/Credentials/change` body `{}` (random password; `UpdateSystem` default true; `Queue` false) | Password Safe Account Management (Full control) |
| Quarantine / disable BeyondInsight user | `TODO-verify` (not found in the v3 reference) | — |

### Pagination and rate limits
`limit` / `offset` on list endpoints that support it (`ManagedAccounts`, `UserAudits`); `UserAudits` returns `TotalCount`.
Rate limits are not documented (`TODO-verify`); the script backs off on 429/503.

## 2. Privileged Remote Access (PRA)

Site base: `https://<access-site>` (cloud `*.beyondtrustcloud.com` or appliance hostname).

### Authentication
`POST https://<site>/oauth2/token` with `Authorization: Basic base64(client_id:client_secret)` and body
`grant_type=client_credentials` → bearer token, `expires_in` 3600, max 30 valid tokens per API account.
API accounts are created at `/login → Management → API Configuration`.

### Read endpoints (tier R)
| Use | Method + path | Notes |
|---|---|---|
| Session listing | `GET /api/reporting?generate_report=AccessSessionListing&start_time=<epoch>&duration=<s>` | XML; API account needs Reporting API |
| Session detail (events, commands, file transfers) | `GET /api/reporting?generate_report=AccessSession&lsid=<lsid>` (or `lsids=a,b`) | XML |
| Session summary | `generate_report=AccessSessionSummary` | XML |
| Vault account activity | `generate_report=VaultAccountActivity` | XML |
| Jump items | `generate_report=JumpItem` | XML |
| Users granted a Vault account | `GET /api/config/v1/vault/account/{id}/user` | JSON; `per_page` (≤100), `current_page`; follow `Link rel="next"`; `X-BT-Pagination-*` headers |

Time params: `start_time`/`end_time` UNIX epoch UTC with `duration` in seconds, or `start_date`/`end_date` (`YYYY-MM-DD`)
with `duration` in days; `duration=0` means until now. Recording downloads (`AccessSessionRecording`,
`CommandShellRecording`) also need permission to view recordings.

### Response endpoint (tier C)
| Action | Method + path | Permission |
|---|---|---|
| Terminate session | `DELETE /api/command/v2/session/{lsid}` (`lsid` = 32 hex chars), header `Accept: application/json` → 204 | API account with Command API access |

### Rate limits
Configuration API: 20 requests/s and 15,000/h per API account (`X-RateLimit-Limit`, `X-RateLimit-Remaining`).
Reporting API limits `TODO-verify`. Close the connection after each reporting call.

## 3. Identity Security Insights

Base: `https://api.beyondtrust.io/sites/<site-id>/insights`. Auth: `Authorization: Bearer <PAT or workload identity token>`,
`Accept: application/json`. PAT expiry 30/60/90 days or custom; actions are logged under the PAT owner.

| Use | Method + path | Notes |
|---|---|---|
| Identities | `GET /v1/identities` | confirmed with example |
| Detections | `/v1/detections` | listed in the reference; method (likely GET), filters, pagination `TODO-verify` |
| Recommendations, accounts, privileges, finding status update | `TODO-verify` | Mentioned in docs without paths |

Rate limits and pagination: `TODO-verify`.

## curl examples
```bash
# Password Safe: OAuth token, sign in, user audits for the last day
TOKEN=$(curl -s -X POST "$BT_PS_URL/BeyondTrust/api/public/v3/Auth/connect/token" \
  -d "grant_type=client_credentials&client_id=$BT_PS_CLIENT_ID&client_secret=$BT_PS_CLIENT_SECRET" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -s -c jar -b jar -X POST "$BT_PS_URL/BeyondTrust/api/public/v3/Auth/SignAppin" -H "Authorization: Bearer $TOKEN" -H "Content-Length: 0"
curl -s -b jar -G "$BT_PS_URL/BeyondTrust/api/public/v3/UserAudits" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "startDate=2026-12-19T00:00:00Z" --data-urlencode "endDate=2026-12-20T00:00:00Z" --data-urlencode "limit=1000"
curl -s -b jar -X POST "$BT_PS_URL/BeyondTrust/api/public/v3/Auth/Signout" -H "Authorization: Bearer $TOKEN" -H "Content-Length: 0"

# PRA: token and session listing for the last 24 h
PRA_TOKEN=$(curl -s -u "$BT_PRA_CLIENT_ID:$BT_PRA_CLIENT_SECRET" -d grant_type=client_credentials "$BT_PRA_URL/oauth2/token" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -s "$BT_PRA_URL/api/reporting?generate_report=AccessSessionListing&start_time=$(( $(date +%s) - 86400 ))&duration=0" -H "Authorization: Bearer $PRA_TOKEN"

# Tier C (after approval, response credential): terminate a PRA session
curl -s -X DELETE "$BT_PRA_URL/api/command/v2/session/0123456789abcdef0123456789abcdef" -H "Authorization: Bearer $PRA_RESPONSE_TOKEN" -H "Accept: application/json"
```
