# JQL pack for SOC, IR, vulnerability management and metrics

Assumptions: security project key `SEC`, issue types `Security Incident` and `Vulnerability`, a `Severity` custom
field. Replace with your names; custom fields can be referenced as `"Severity[Dropdown]"` or `cf[10050]`
(find IDs with `jira_api.py fields SEC "Security Incident"` or `GET /rest/api/3/field`). `/search/jql` rejects
unbounded queries: always restrict by project, date or another field.

Run with MCP `searchJiraIssuesUsingJql`, `jira_api.py search '<JQL>'` (or `count` for numbers), or paste into
Jira → Filters → Advanced issue search.

| # | Question | JQL |
|---|---|---|
| 1 | Open security incidents, most severe first | `project = SEC AND issuetype = "Security Incident" AND statusCategory != Done ORDER BY priority DESC, created ASC` |
| 2 | Dedupe: open tickets mentioning a host | `project = SEC AND statusCategory != Done AND text ~ "\"WS-0142\"" AND created >= -14d` |
| 3 | Dedupe: tickets mentioning an IOC or alert ID | `project = SEC AND created >= -30d AND (text ~ "\"203.0.113.10\"" OR text ~ "\"ALR-123\"")` |
| 4 | Tickets for a CVE (vuln remediation) | `project = SEC AND issuetype = Vulnerability AND (summary ~ "\"CVE-2024-3400\"" OR labels = CVE-2024-3400)` |
| 5 | Unassigned incidents in the queue | `project = SEC AND issuetype = "Security Incident" AND assignee is EMPTY AND statusCategory = "To Do"` |
| 6 | Stale: in progress, not updated for 3 days | `project = SEC AND statusCategory = "In Progress" AND updated <= -3d ORDER BY updated ASC` |
| 7 | Created in the last 24 h (shift handover) | `project = SEC AND created >= -24h ORDER BY created DESC` |
| 8 | Resolved this month (MTTR input; read changelog for timings) | `project = SEC AND issuetype = "Security Incident" AND resolved >= startOfMonth()` |
| 9 | Overdue vulnerability tickets (SLA breach) | `project = SEC AND issuetype = Vulnerability AND statusCategory != Done AND duedate < now() ORDER BY duedate ASC` |
| 10 | Critical/High by custom severity | `project = SEC AND "Severity[Dropdown]" in (Critical, High) AND statusCategory != Done` |
| 11 | Tickets with an ATT&CK technique label | `project = SEC AND labels in (T1566.001, T1059.001) AND created >= -90d` |
| 12 | False positives closed this quarter (tuning input) | `project = SEC AND resolution = "False Positive" AND resolved >= startOfQuarter()` (resolution name TODO-verify) |
| 13 | My team's open work | `project = SEC AND assignee in membersOf("soc-team") AND statusCategory != Done` |
| 14 | Status changes into Contained this week | `project = SEC AND status CHANGED TO "Contained" DURING (startOfWeek(), now())` |
| 15 | Detection-engineering backlog | `project = DE AND labels = detection-backlog AND statusCategory != Done ORDER BY priority DESC` |

Notes:
- `text ~` is tokenized full-text search: quote exact values (`"\"203.0.113.10\""`) and expect partial matches on
  dots and hyphens; confirm hits by reading the issue.
- `statusCategory` (`To Do`, `In Progress`, `Done`) is stable across workflows; status names are not.
- Relative dates: `-24h`, `-7d`, `startOfDay()`, `startOfWeek()`, `startOfMonth()`, `endOfDay()`, `now()`.
- History operators (`WAS`, `CHANGED`, `DURING`, `BY`) work on status, assignee, priority, resolution, reporter, fix version.
- `issueFunction` is ScriptRunner only, not core JQL.
- Counts for dashboards: `jira_api.py count '<JQL>'` (approximate).
