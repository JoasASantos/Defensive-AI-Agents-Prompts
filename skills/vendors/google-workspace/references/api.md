# Google Workspace Admin APIs (blue-team subset)

Sources (checked 2026-12):
- Reports activities.list: https://developers.google.com/workspace/admin/reports/v1/reference/activities/list
- Directory users: https://developers.google.com/workspace/admin/directory/reference/rest/v1/users
- users.signOut: https://developers.google.com/workspace/admin/directory/reference/rest/v1/users/signOut
- Tokens: https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens
- Alert Center alerts.list: https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list
- Domain-wide delegation: https://developers.google.com/workspace/guides/create-credentials#optional_set_up_domain-wide_delegation_for_a_service_account

## Authentication
Service account with domain-wide delegation: sign a JWT (RS256) with `sub` = the delegated audit admin and
exchange it at `https://oauth2.googleapis.com/token` (grant type `urn:ietf:params:oauth:grant-type:jwt-bearer`).
The stdlib script cannot sign RS256, so provide the resulting bearer token in `GWS_ACCESS_TOKEN` (mint it with
your secret broker, the Google auth libraries, or `oauth2l`; `TODO-verify` the exact `oauth2l` impersonation flag).
Tokens last about 1 hour.

Hosts: `https://admin.googleapis.com` (Reports and Directory), `https://alertcenter.googleapis.com` (Alert Center).
No regional endpoints.

## Read endpoints (tier R)

| Use | Method + path | Scope |
|---|---|---|
| Audit activity | `GET /admin/reports/v1/activity/users/{userKey or all}/applications/{applicationName}` | `admin.reports.audit.readonly` |
| Get user | `GET /admin/directory/v1/users/{userKey}` | `admin.directory.user.readonly` |
| List users (admins) | `GET /admin/directory/v1/users?customer=my_customer&query=isAdmin=true` | `admin.directory.user.readonly` |
| User OAuth tokens | `GET /admin/directory/v1/users/{userKey}/tokens` | `admin.directory.user.security` |
| Alerts | `GET /v1beta1/alerts` (`filter`, `orderBy`, `pageSize`, `pageToken`, `customerId`) | `apps.alerts` |
| Alert detail | `GET /v1beta1/alerts/{alertId}` | `apps.alerts` |

Valid `applicationName` values include `access_transparency`, `admin`, `calendar`, `chat`, `drive`, `gcp`,
`gmail`, `groups`, `groups_enterprise`, `login`, `meet`, `mobile`, `rules`, `saml`, `token`, `user_accounts`,
`context_aware_access`, `chrome`, `data_studio`, `keep`, `vault`, `gemini_in_workspace_apps`, `takeout` and more
(full list in the activities.list doc).

Reports parameters: `startTime`, `endTime` (RFC 3339), `eventName`, `filters`, `actorIpAddress`,
`maxResults` (default and max 1000), `pageToken`.

## Response endpoints (tier C: approval required)

| Action | Method + path | Scope |
|---|---|---|
| Sign out all sessions | `POST /admin/directory/v1/users/{userKey}/signOut` | `admin.directory.user.security` |
| Suspend / unsuspend | `PATCH /admin/directory/v1/users/{userKey}` `{"suspended": true|false}` | `admin.directory.user` |
| Force password change | `PATCH /admin/directory/v1/users/{userKey}` `{"changePasswordAtNextLogin": true}` | `admin.directory.user` |
| Revoke an OAuth grant | `DELETE /admin/directory/v1/users/{userKey}/tokens/{clientId}` | `admin.directory.user.security` |

Tier D (never automate): `DELETE /admin/directory/v1/users/{userKey}`, Gmail message deletion, Drive file deletion.

## Pagination and limits
`nextPageToken` → pass as `pageToken`. Quota errors return HTTP 429 or 403 with reason `rateLimitExceeded` /
`userRateLimitExceeded`: back off exponentially. Quotas are per project (`TODO-verify` current values in the
Cloud console quotas page).

## curl examples
```bash
curl -sG "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/login" \
  -H "Authorization: Bearer $GWS_ACCESS_TOKEN" \
  --data-urlencode "eventName=login_failure" --data-urlencode "startTime=2026-12-19T00:00:00Z" --data-urlencode "maxResults=1000"

curl -sG "https://alertcenter.googleapis.com/v1beta1/alerts" -H "Authorization: Bearer $GWS_ACCESS_TOKEN" \
  --data-urlencode 'filter=createTime >= "2026-12-13T00:00:00Z"' --data-urlencode "orderBy=createTime desc"

# Tier C (after approval, response token)
curl -s -X POST "https://admin.googleapis.com/admin/directory/v1/users/jdoe@example.com/signOut" -H "Authorization: Bearer $GWS_RESPONSE_ACCESS_TOKEN"
```
