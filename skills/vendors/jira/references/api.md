# Jira Cloud REST API v3 reference (for the agent)

Docs: intro https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/ · issue search
https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/ · rate limiting
https://developer.atlassian.com/cloud/jira/platform/rate-limiting/ · scopes
https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/ · JQL
https://support.atlassian.com/jira-software-cloud/docs/use-advanced-search-with-jira-query-language-jql/. Checked 2026-12.

## Auth
- **API token (Basic):** `Authorization: Basic base64(<email>:<api_token>)` against the site URL
  `https://<site>.atlassian.net`. Tokens are created at https://id.atlassian.com/manage-profile/security/api-tokens and
  inherit the user's permissions (classic tokens) or the scopes chosen at creation (scoped tokens). Env:
  `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`.
- **OAuth 2.0 (3LO):** call through `https://api.atlassian.com/ex/jira/{cloudId}/rest/api/3/...` with a Bearer token;
  get `cloudId` from `GET https://api.atlassian.com/oauth/token/accessible-resources`.
- Separate writer identity (recommended): `JIRA_RESPONSE_EMAIL` / `JIRA_RESPONSE_API_TOKEN`.
- No regional API hosts: the site URL (or `api.atlassian.com` + cloudId) is the only base. Data residency does not change the URL.

## Scopes / permissions
| Use | OAuth / scoped-token scope | Project permission |
|---|---|---|
| Read issues, comments, changelog, search | `read:jira-work` | Browse Projects |
| User lookup (assignee) | `read:jira-user` | Browse users and groups (global) |
| Create, edit, comment, transition | `write:jira-work` | Create Issues, Edit Issues, Add Comments, Transition Issues |
| Never for agents | `manage:jira-project`, `manage:jira-configuration`, Delete Issues / Delete All Comments | |

## Read endpoints (confirmed in the v3 reference)
| Use case | Method + path | Notes |
|---|---|---|
| Current user (auth check) | `GET /rest/api/3/myself` | |
| JQL search | `GET` or `POST /rest/api/3/search/jql` | `jql`, `fields`, `maxResults`, `nextPageToken`, `expand`. Replaces the removed `/rest/api/3/search`. Unbounded JQL (no restriction) is rejected with 400 |
| Approximate count | `POST /rest/api/3/search/approximate-count` | Body `{"jql": "..."}` → `{"count": N}`; an estimate |
| Get issue | `GET /rest/api/3/issue/{issueIdOrKey}` | `fields`, `expand=names,changelog,renderedFields` |
| Comments | `GET /rest/api/3/issue/{issueIdOrKey}/comment` | `startAt`, `maxResults` |
| Changelog | `GET /rest/api/3/issue/{issueIdOrKey}/changelog` | `startAt`, `maxResults`, `isLast` |
| Remote links | `GET /rest/api/3/issue/{issueIdOrKey}/remotelink` | Alert/console URLs |
| Transitions available | `GET /rest/api/3/issue/{issueIdOrKey}/transitions` | IDs are per workflow |
| Create metadata | `GET /rest/api/3/issue/createmeta/{projectIdOrKey}/issuetypes` and `/issuetypes/{issueTypeId}` | Required fields, custom field IDs; response key names (`issueTypes` / `fields` vs `values`) TODO-verify |
| Fields catalogue | `GET /rest/api/3/field` | Map `customfield_NNNNN` to names |
| User search | `GET /rest/api/3/user/search?query=` | Returns `accountId`; email visibility depends on privacy settings |

## Write endpoints (case management, R*)
| Action | Method + path | Notes |
|---|---|---|
| Create issue | `POST /rest/api/3/issue` | `{"fields": {...}}`; `description` is ADF |
| Edit issue | `PUT /rest/api/3/issue/{key}` | `fields` / `update` |
| Add comment | `POST /rest/api/3/issue/{key}/comment` | `{"body": <ADF>}` |
| Transition | `POST /rest/api/3/issue/{key}/transitions` | `{"transition": {"id": "31"}}`, optional `update.comment` |
| Remote link (alert URL) | `POST /rest/api/3/issue/{key}/remotelink` | |
| Delete issue / comment / attachment | `DELETE /rest/api/3/issue/{key}`, `.../comment/{id}`, `/rest/api/3/attachment/{id}` | **Tier D (evidence loss): never from the agent; not in the script** |

Jira has no containment actions (isolate, block, disable): it is the approval and record system. Tier C actions run in
the control-plane pack; Jira stores the request, approver and outcome.

## Pagination
- `/search/jql`: token based. Pass the returned `nextPageToken` until it is absent (`isLast`). No `total` and no
  `startAt`; use `approximate-count` for sizing. Community reports describe tokens that repeat: the script stops if
  the token does not change. Max `maxResults` per page depends on requested fields (TODO-verify; the script asks for 100).
- Other list endpoints: `startAt` + `maxResults`, with `total` / `isLast`.

## Rate limits
HTTP 429 with `Retry-After` (seconds), `RateLimit-Reason` (`jira-quota-global-based`, `jira-quota-tenant-based`,
`jira-burst-based`, `jira-per-issue-on-write`), `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`,
`X-RateLimit-NearLimit`. Per-issue writes: 20 per 2 s and 100 per 30 s. Back off with `Retry-After` as a minimum,
exponential + jitter, retry only idempotent requests (the script never auto-retries writes).

## ADF (Atlassian Document Format)
v3 `description` and comment `body` are ADF JSON. Minimal paragraph:
`{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"..."}]}]}`.
v2 (`/rest/api/2/...`) still accepts wiki-markup strings if you need them.

## curl examples
```bash
AUTH=$(printf '%s:%s' "$JIRA_EMAIL" "$JIRA_API_TOKEN" | base64)

curl -s -G -H "Authorization: Basic $AUTH" -H "Accept: application/json" \
  "$JIRA_BASE_URL/rest/api/3/search/jql" \
  --data-urlencode 'jql=project = SEC AND statusCategory != Done ORDER BY priority DESC' \
  --data-urlencode 'fields=summary,status,priority,assignee,created' --data-urlencode 'maxResults=100'

curl -s -X POST -H "Authorization: Basic $AUTH" -H "Content-Type: application/json" \
  "$JIRA_BASE_URL/rest/api/3/search/approximate-count" -d '{"jql":"project = SEC AND created >= -7d"}'

curl -s -H "Authorization: Basic $AUTH" "$JIRA_BASE_URL/rest/api/3/issue/SEC-1234/transitions"

# R* write, after approval of the text, with the writer identity
curl -s -X POST -H "Authorization: Basic $WRITER_AUTH" -H "Content-Type: application/json" \
  "$JIRA_BASE_URL/rest/api/3/issue/SEC-1234/comment" \
  -d '{"body":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"Host isolated 2026-12-20T10:02Z"}]}]}}'
```

## Script
`scripts/jira_api.py` (stdlib only, not tested against a live tenant). Read: `myself`, `search`, `count`, `get`,
`comments`, `changelog`, `transitions`, `fields`, `user-search`. Gated R* writes (dry run unless
`--execute --confirm <KEY|PROJECT>`): `comment`, `create`, `transition`. No deletes.
