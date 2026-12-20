# Porting the pseudo-spec to SOAR / low-code platforms

Platform features change; verify against current vendor documentation. The mapping below is conceptual.
Product names are examples only; the spec itself never depends on them.

## Concept mapping

| Spec concept | Cortex XSOAR | Tines | Shuffle | Sentinel (Logic Apps) | Splunk SOAR | n8n |
|---|---|---|---|---|---|---|
| `trigger: alert` | Incident type + playbook trigger, fetch-incidents integration | Webhook / HTTP action receiving events, or scheduled pull | Webhook or schedule trigger | Microsoft Sentinel incident/alert trigger (automation rule) | Event/container ingest + playbook on label | Webhook / Cron / app trigger node |
| `trigger: schedule` | Jobs | Schedule on story | Schedule trigger | Recurrence trigger | Timer app / scheduled playbook | Cron node |
| `action` | Integration command (task) | Action (HTTP Request / Send to Story) | App action | Connector action / HTTP | App action (`phantom.act`) | Node |
| `decision` | Conditional task | Trigger action with rules | Condition on branch | Condition / Switch | Decision block | IF / Switch |
| `approval` | Manual task / Data collection task, ask via chat integration | Page / prompt (user-facing form) or chat buttons | User input action | Teams adaptive card "post and wait for response" / approval email | Prompt block | Wait node with webhook resume / form |
| `human_task` | Manual task | Page / case task | User input | Teams card or incident task | Prompt / task | Form / Wait |
| `loop` | Sub-playbook with loop on list | Event transform explode, then implode | Loop over list | For each (set concurrency) | Loop in custom code / filter + action on list | Split In Batches / Loop |
| `parallel` | Parallel tasks | Multiple downstream actions | Parallel branches | Parallel branches | Parallel blocks | Multiple branches + Merge |
| `wait` | Polling / `GenericPolling` style sub-playbook | Delay + loop | Sleep + loop | Until loop with delay | Polling in code with timeout | Wait + loop |
| `ai_step` | Integration calling an LLM endpoint | AI action / HTTP to LLM | App / HTTP | HTTP / Azure OpenAI connector | App / custom function | AI / HTTP node |
| `retry` | Integration-level retry; task error handling | Retry settings on action | Per-app retry | Retry policy on action | Custom code / retry setting | Retry On Fail setting |
| `on_failure` | "On error" path / continue on error | Error emits / monitor failures | Error branch | Configure run after: failed / timed out | `on_fail` callback | Continue on fail / Error workflow |
| `idempotency_key` | Context key check + dedup | Deduplicate action | Cache / datastore check | Table/storage lookup before action | Custom list lookup | Data store / Redis check |
| audit | War room / playbook run history | Story events log | Execution history | Run history + Log Analytics | Container audit | Execution log |
| `kill_switch` | Global list value read at start | Resource / credential flag | Datastore flag | Logic App parameter or Key Vault/config read | Custom list flag | Static data / env var |
| secrets | Integration instance credentials | Credentials store | App auth | Managed identity / Key Vault | Asset config | Credentials |

## Platform notes

### Cortex XSOAR
- Model each spec `end_state` as an incident close reason; map `verdict` to the close reason field.
- Use sub-playbooks for reusable blocks (enrichment, approval). Keep approval as a dedicated sub-playbook so
  audit is uniform.
- Set `quietmode` wisely: enrichment tasks can be quiet; C/D and approvals must never be quiet.
- Indicator auto-extraction can enrich attacker-controlled text automatically; scope extraction to parsed fields.

### Tines
- One story per playbook; use "Send to Story" for reusable sub-flows (enrichment, approval).
- Approvals: user prompts or chat buttons; the prompt response resumes the story. Store the approver identity.
- Use the deduplicate action for idempotency on trigger keys.
- Keep thresholds in resources so the `config` block maps 1:1.

### Shuffle
- Workflows with app actions; use the built-in datastore/cache for idempotency keys and the kill switch.
- Validate that user-input actions record who responded.

### Microsoft Sentinel + Logic Apps
- Trigger from an automation rule on incident creation; filter in the automation rule, not the Logic App, to save runs.
- Use managed identity with least-privilege role assignments (e.g. Responder rather than Contributor where possible).
- Approvals: Teams adaptive card "post and wait"; configure the action timeout to match `timeout_min`,
  and set "run after: timed out" to follow `on_timeout`.
- "For each" runs in parallel by default; set concurrency explicitly where order or rate limits matter.
- Write the audit record as an incident comment plus a custom table via the Logs Ingestion API.

### Splunk SOAR
- Containers = cases, artifacts = entities. Map `inputs` to artifact CEF fields.
- Prompt blocks implement approvals; set the prompt timeout and handle the timeout branch.
- Use custom lists for kill switch, never-block lists and idempotency keys.

### n8n
- Webhook or Cron triggers; use "Wait" with webhook resume or forms for approvals.
- Enable "Retry On Fail" on HTTP nodes; set an Error Workflow for `abort_and_alert`.
- Self-hosted: protect the editor and credentials; n8n workflows can execute code, so restrict who can edit.

## Porting checklist
- [ ] Every capability bound to a concrete integration/action; unbound ones turned into human tasks.
- [ ] Approval steps record approver identity, decision, timestamp and (for D) justification.
- [ ] Timeouts and retry policies configured per step, matching the spec defaults.
- [ ] Error paths go somewhere visible (case comment + notification), not silently swallowed.
- [ ] Concurrency limits set for loops calling rate-limited APIs.
- [ ] Kill switch read at the start of every run and before each C/D step.
- [ ] Raw attacker-controlled fields are never passed into code steps, shell commands or LLM instructions unescaped.
- [ ] Run in shadow mode; compare "would have done" decisions with analyst outcomes before enabling C actions.
