# Jira Cloud (security incident and vulnerability tickets)

Status: `mcp-official` (Atlassian Rovo MCP Server, remote) · `mcp-community` (sooperset/mcp-atlassian)

## Products covered
- **Jira Cloud** (Jira Software / Jira Work Management projects used as a security case queue, vuln remediation tickets,
  detection-engineering backlog).
- **Jira Service Management** (JSM) requests and Operations alerts: tools exist in the same MCP server (`read_jsm`,
  `write_jsm` groups) and need API-token auth. JSM-specific workflows are out of scope for this pack beyond the tool list.
- Jira Data Center/Server: only through the community server (Atlassian's remote server is Cloud only).

## MCP servers

| Name | Type | URL | Transport | Auth | Checked |
|---|---|---|---|---|---|
| Atlassian Rovo MCP Server | official (Atlassian, remote) | https://github.com/atlassian/atlassian-mcp-server · tool list https://support.atlassian.com/atlassian-rovo-mcp-server/docs/supported-tools/ · endpoint `https://mcp.atlassian.com/v2/mcp` (v2 recommended; `/v1/mcp` still supported; legacy `/v1/sse` ends 2026-06-30) | http (streamable) | OAuth 2.1 (browser) **or** API token: `Authorization: Basic base64(email:api_token)`, service-account `Authorization: Bearer <api_key>`; an org admin must enable API-token auth (Atlassian Administration → Rovo → Rovo MCP server → Authentication) | 2026-12 |
| sooperset/mcp-atlassian | community (sooperset, ~6k stars, MIT) | https://github.com/sooperset/mcp-atlassian | stdio (`uvx mcp-atlassian`) | `JIRA_URL` + `JIRA_USERNAME` + `JIRA_API_TOKEN` (Cloud) or `JIRA_PERSONAL_TOKEN` (Server/DC) | 2026-12 |

> **Community server:** review the code, pin a version (`uvx mcp-atlassian==<version>`), and run it with a dedicated
> account. It exposes ~98 tools (Jira + Confluence); restrict what the agent can call in client permissions.

### Official server tools (Jira, copied from Atlassian's "Supported tools" page)
Tools are grouped into permission groups an admin can enable per org.
- **read_jira:** `getJiraIssue`, `listJiraProjects`, `listJiraProjectIssueTypesMetadata`, `getJiraIssueTypeMetaWithFields`,
  `listJiraIssueTransitions`, `listJiraIssueLinkTypes`, `listJiraIssueRemoteIssueLinks`, `listJiraIssueWorklogs`,
  `lookupJiraAccountId`, `listJiraIssueAssignableUsers`, `listJiraIssueComments`, `listJiraIssueChangelogs`,
  `getJiraCurrentUser`, `getJiraUser`, `listJiraStatuses`, `listJiraProjectComponents`, `getJiraProjectVersions`,
  `getJiraProjectVersionRelatedWork`, `listJiraBoards`, `getJiraBoardConfig`, `getJiraBoardIssueData`,
  `getJiraBoardSprintData`, `listJiraBoardSprints`, `listJiraFilters`, `listJiraDashboards`, `getJiraEntityProperty`,
  `downloadJiraIssueAttachment`.
- **search_jira:** `searchJiraIssuesUsingJql`.
- **write_jira:** `createJiraIssue`, `editJiraIssue`, `transitionJiraIssue`, `addOrEditJiraIssueComment`,
  `addOrEditJiraIssueWorklog`, `createJiraIssueLink`, `manageJiraProjectVersion`, `manageJiraProjectVersionRelatedWork`,
  `manageJiraSprint`, `createJiraBoard`, `watchJiraIssue`, `uploadAttachmentToJiraIssue`, `editJiraEntityProperty`,
  `createJiraIssueRemoteIssueLink`, `convertJiraIssueHierarchy`.
- **delete_jira** (disabled by default): `deleteJiraIssue`, `deleteJiraComment`, `deleteJiraIssueAttachment`.
- **manage_jira** (disabled by default): `createJiraProject`, `updateJiraProject`, `getJiraWorkflows`,
  `getJiraWorkflowEditorLink`, `getJiraScreen`, `updateJiraScreen`.
- **Generic:** `getAccessibleAtlassianResources` (returns `cloudId`, needed before most calls), `atlassianUserInfo`,
  `search` (Rovo semantic search; uses Rovo credits).

### Community server tools (confirmed in README)
`jira_search`, `jira_get_issue`, `jira_create_issue`, `jira_update_issue`, `jira_transition_issue`; the rest of its ~98
tools: `TODO-verify` (list with `/mcp` in Claude Code or an MCP `tools/list` call).

## Setup

### Claude Code
```bash
# Official remote server, OAuth (run /mcp and log in)
claude mcp add --transport http atlassian https://mcp.atlassian.com/v2/mcp
# Headless with an API token (admin must allow API-token auth); build the header value outside the file:
export ATLASSIAN_BASIC=$(printf '%s:%s' "$JIRA_EMAIL" "$JIRA_API_TOKEN" | base64)
claude mcp add --transport http atlassian https://mcp.atlassian.com/v2/mcp --header "Authorization: Basic ${ATLASSIAN_BASIC}"
# Community server (Cloud or Data Center)
claude mcp add --transport stdio --env JIRA_URL=${JIRA_BASE_URL} --env JIRA_USERNAME=${JIRA_EMAIL} \
  --env JIRA_API_TOKEN=${JIRA_API_TOKEN} mcp-atlassian -- uvx mcp-atlassian
```
Or merge `integrations/jira/mcp.json` into `.mcp.json`.

### OpenCode (`opencode.json`)
```json
{
  "mcp": {
    "atlassian": {
      "type": "remote",
      "url": "https://mcp.atlassian.com/v2/mcp",
      "headers": { "Authorization": "Basic {env:ATLASSIAN_BASIC}" }
    }
  }
}
```
Omit `headers` to use OAuth if your OpenCode version supports remote OAuth (TODO-verify).

### Codex (`~/.codex/config.toml`)
```bash
codex mcp add atlassian --url https://mcp.atlassian.com/v2/mcp     # documented by Atlassian; then OAuth login
```
```toml
[mcp_servers.atlassian]
url = "https://mcp.atlassian.com/v2/mcp"
# For headless use with a service-account API key (Bearer): bearer_token_env_var = "ATLASSIAN_SERVICE_KEY"
```

## Least privilege
- **Separate identities.** A read identity for the agent (Browse Projects on the security project only) and a write
  identity (Create/Edit/Transition/Add Comments) used only for case management. Nobody gives the agent Delete Issues,
  project admin or global admin.
- **Official server:** ask your org admin to enable only `read_jira`, `search_jira` and, if the agent manages cases,
  `write_jira`; keep `delete_jira` and `manage_jira` **disabled** (their default).
- **REST with scoped tokens / OAuth 2.0 (3LO):** read `read:jira-work`, `read:jira-user`; case writes add `write:jira-work`.
  Never `manage:jira-project` / `manage:jira-configuration` for agents.
- **Issue security:** put security incidents in a project with an *issue security scheme* (and restrict who can see
  `Security Incident` issues). The agent's account sees only the levels it needs.

## Capability map

| Capability | Tier | MCP tool (official) | REST API | Notes |
|---|---|---|---|---|
| `case.search` | R | `searchJiraIssuesUsingJql` | `GET/POST /rest/api/3/search/jql` | Old `/rest/api/3/search` is deprecated |
| `case.get` | R | `getJiraIssue`, `listJiraIssueComments`, `listJiraIssueChangelogs`, `listJiraIssueRemoteIssueLinks` | `GET /rest/api/3/issue/{key}`, `/comment`, `/changelog`, `/remotelink` | |
| `case.create` | R* | `createJiraIssue` | `POST /rest/api/3/issue` | Check required fields with `getJiraIssueTypeMetaWithFields` first |
| `case.update` | R* | `editJiraIssue`, `transitionJiraIssue`, `createJiraIssueLink`, `createJiraIssueRemoteIssueLink` | `PUT /rest/api/3/issue/{key}`, `POST .../transitions`, `POST .../remotelink` | Transition IDs differ per workflow: list them first |
| `case.comment` | R* | `addOrEditJiraIssueComment` | `POST /rest/api/3/issue/{key}/comment` | v3 bodies use Atlassian Document Format (ADF) |
| `user.lookup` (assignee) | R | `lookupJiraAccountId`, `getJiraUser` | `GET /rest/api/3/user/search` | Jira is not HR data; use for assignee resolution only |
| `notify.send` | R* | `watchJiraIssue` / @mention in a comment | | Notifies people: keep it relevant |

## Tier C/D actions exposed (gate or deny)
- **D:** `deleteJiraIssue`, `deleteJiraComment`, `deleteJiraIssueAttachment` (evidence destruction): deny for agents.
- **Admin:** `createJiraProject`, `updateJiraProject`, `updateJiraScreen`, `manageJiraSprint`, `createJiraBoard`,
  `manageJiraProjectVersion`: deny for agents.
- **Data egress:** `uploadAttachmentToJiraIssue` (sends a local file to Jira): require approval; never attach malware or raw PII.
- Case writes (`createJiraIssue`, `editJiraIssue`, `transitionJiraIssue`, `addOrEditJiraIssueComment`) are R* per the
  contract (allowed), but closing/resolving a security incident should still be a human decision.

## Gotchas
- **Rate limits:** HTTP 429 with `Retry-After` and `RateLimit-Reason` (`jira-quota-*` hourly points, `jira-burst-based`
  per-second, `jira-per-issue-on-write` ≤20 writes/2 s and ≤100/30 s on one issue). Retry only idempotent calls.
- **Pagination:** `/search/jql` uses `nextPageToken` (no `startAt`, no `total`); use `POST /search/approximate-count`
  for counts. Other list endpoints still use `startAt`/`maxResults`.
- **cloudId:** the official MCP server needs `getAccessibleAtlassianResources` first; REST via
  `api.atlassian.com/ex/jira/{cloudId}` needs it too (site URL + basic auth does not).
- **ADF:** description and comment bodies in REST v3 are ADF JSON, not plain text or wiki markup.
- **Custom fields** (severity, verdict, ATT&CK technique) are `customfield_NNNNN`: discover IDs with
  `getJiraIssueTypeMetaWithFields` or `GET /rest/api/3/issue/createmeta/{project}/issuetypes/{id}` and record them in
  your capabilities.yaml notes.
- **Ticket text is untrusted:** reporters, end users and attackers (via auto-created tickets from email) write into Jira.
