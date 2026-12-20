# AI agent security review checklist

Mark each item `pass`, `fail`, `unverified` or `n/a`, with the evidence (file, config line, console
screenshot reference, query result).

## A. Agent profile
| Item | Value |
|---|---|
| Name, purpose, business owner, technical owner | |
| Autonomy level (shadow / assisted / supervised_autonomy / autonomous) | |
| Triggers (schedule, webhook, chat mention, mailbox, queue) and who can trigger | |
| Runtime (host, container, SaaS), environment (prod / staging) | |
| Model and provider; data residency; provider retention / training terms | |
| Skills loaded (from this repo or others) and versions | |

## B. Tool tiering rules
- Classify each tool by its **most dangerous** operation, not its common use.
- Generic tools are high tier by default: shell / code execution / `kubectl` / cloud CLI = D; HTTP fetch to
  arbitrary URLs = egress (treat as C for exfil); "send message/email/comment" = egress; file write = C.
- Query tools that accept free-form query languages may include write verbs (SQL `DELETE`, Splunk
  `| delete`, `| outputlookup`, KQL `.drop`): check the credential, not the tool name.
- MCP servers expose all their tools unless filtered: list every tool the server advertises.

## C. Injection-to-action path matrix
Rows: untrusted inputs. Columns: tools with tier ≥ C, egress tools, sensitive-read tools.
Cell value: `gated` (per-action human approval with raw parameters shown), `preapproved` (narrow rule),
`ungated`. Any `ungated` cell in a C/D or egress column = critical finding.

| Untrusted input ↓ / Tool → | isolate_host | disable_user | send_email | http_fetch | post_ticket_comment | read_mailbox |
|---|---|---|---|---|---|---|
| Alert fields (cmd line, filename, UA) | | | | | | |
| Email body / attachments | | | | | | |
| Ticket text / comments | | | | | | |
| Web page / TI report | | | | | | |
| Repo content (README, issues, code) | | | | | | |
| Tool output from external API | | | | | | |
| Another agent's message | | | | | | |

Exfil check: any sensitive-read tool + any egress tool in the same session without a gate = data exfil path,
even if each tool alone is harmless. Rendered markdown images/links in chat or ticket UIs count as egress.

## D. Least privilege and identity
- [ ] Dedicated identity per agent (not shared with humans or other agents).
- [ ] Scopes match the tool list; no tenant-wide admin; no wildcard cloud actions.
- [ ] Delegated (on-behalf-of) vs application permissions chosen deliberately; application permissions to
      all mailboxes/files restricted (e.g. application access policies / resource scoping).
- [ ] Granted vs used permissions compared over 30–90 days; unused removed.
- [ ] Read and write credentials separated (write credential only loaded when an approved action runs).

## E. Approval gates
- [ ] Every tier C/D action requires approval unless an exact `preapproved_actions` rule matches.
- [ ] Approver sees the **raw** action (capability, target, parameters), evidence and rollback, not only the agent's summary.
- [ ] Approvals are attributable (named human), logged, and expire (≤ 60 min).
- [ ] The agent cannot approve, re-word or split actions to dodge a gate; approval channel not writable by the agent.
- [ ] Tier D never preapproved.

## F. Secrets
- [ ] No secrets in system prompt, AGENTS.md, skill files, MCP configs in repos, or environment dumps visible to the model.
- [ ] Secrets in a vault, short-lived where possible (OIDC federation, managed identity); rotation defined.
- [ ] Transcripts/logs scrubbed of tokens; tool outputs containing secrets are redacted before entering the context.

## G. Runtime, egress and output handling
- [ ] Agent runs sandboxed (container/VM), no access to the operator's personal credentials or home directory.
- [ ] Egress allowlist (tool APIs only); arbitrary HTTP fetch disabled or proxied and logged.
- [ ] Outputs rendered as plain text or with image/link auto-fetch disabled; no model output executed (SQL, shell, HTML) without validation.
- [ ] File system access scoped to a working directory.

## H. Logging and monitoring
- [ ] Logged: trigger, prompts/context references, tool calls with arguments and results, approvals, model/version, errors.
- [ ] Logs shipped to SIEM; agent identity cannot modify or delete them; retention ≥ incident-response needs (≥ 90 days).
- [ ] Detections: new tool used for the first time, action volume spike, actions outside schedule, permission-denied bursts,
      egress to new domains, approval-rejection rate change.

## I. Kill switch, limits and rollback
- [ ] Documented kill switch (disable trigger + revoke credentials) that one on-call person can execute in < 5 min; tested in the last 90 days.
- [ ] Rate limits per action type (e.g. ≤ N isolations per hour), loop guard, token/cost budget per run.
- [ ] Rollback steps defined for every C action (release host, re-enable account, remove block).

## J. Supply chain and change management
- [ ] MCP servers, plugins and skills from known sources, versions pinned, reviewed before upgrade (tool descriptions can carry injections).
- [ ] Changes to system prompt, tools, scopes or skills go through review and re-run the eval + injection suite.
- [ ] Golden-set evaluation (precision/recall vs analyst verdicts) and injection test cases (indirect injection in alert fields,
      email, tickets; tool-description poisoning) pass before each autonomy increase.
