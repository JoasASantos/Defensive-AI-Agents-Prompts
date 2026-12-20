# LLM application: profile worksheet and log sources

## 1. App profile (fill before scoping)

| Item | Value | Why it matters |
|---|---|---|
| Model(s) and provider, deployment (SaaS API, cloud-hosted, self-hosted) | | Which logs exist and who holds them |
| Gateway / AI firewall / guardrail product in path | | Prompt/response logging, block decisions |
| System prompt: version, owner, storage, contains secrets? | | Leakage impact (LLM07) |
| Retrieval sources (SharePoint, Confluence, tickets, web, DB) | | Indirect injection surface |
| Retrieval permission model: user-delegated (respects ACLs) or service identity (sees everything) | | Service identity = any user can reach any indexed data |
| Tools / plugins / MCP servers and scopes (read vs write, internal vs external) | | Max agency (LLM06) |
| Agent identity: OAuth delegated token, service principal, API key, cloud role | | Which audit logs to search; what to revoke |
| Human-in-the-loop: which tools need confirmation | | Whether unintended actions were possible |
| Output rendering: markdown images, links, HTML, code execution | | Exfil via image URL, XSS (LLM05) |
| Memory / persistence feature (saved memories, notes, conversation summaries) | | Re-trigger risk |
| Logging retention for each source | | What must be exported now |

## 2. Log sources and fields to request

| Source | Minimum fields | Notes |
|---|---|---|
| LLM gateway / proxy (LiteLLM, cloud AI gateway, API management) | `ts, request_id, session_id, user_id, app_id, model, prompt_tokens, completion_tokens, status, guardrail_action, client_ip` | Often no full text by default: check whether payload logging is on |
| Prompt/response store (app DB, observability tool such as Langfuse/LangSmith/OpenTelemetry GenAI traces) | `session_id, turn, role, content, ts, model, system_prompt_version` | The core evidence. OpenTelemetry GenAI semantic conventions use `gen_ai.*` attributes |
| Retrieval log | `query, doc_ids, chunk_ids, scores, index, ts, user_id` | Needed to prove indirect injection |
| Tool-call trace | `tool_name, arguments, result_status, result_size, ts, identity_used` | Without arguments, agency findings are inferred only |
| Guardrail / content-safety events | `category (jailbreak, prompt_attack, pii, secrets), score, action` | Cloud content-safety services and AI firewalls |
| Downstream system audit logs | Agent identity's actions | `cloud.audit_logs`, `idp.audit_logs`, mail logs, ticketing audit |
| Egress | `proxy.logs`, `dns.logs` from agent runtime subnet | Image/link exfil, callbacks |
| Provider-side logs | Usage dashboards, abuse-monitoring notices | Request via provider support with retention limits in mind |

## 3. Common logging gaps (record in `gaps`)
- Payload logging disabled for privacy: only token counts available. Ask whether the app DB keeps chat history.
- Tool results not logged (only the call): cannot prove what the model saw.
- Retrieval logs missing: indirect injection cannot be attributed to a document; search the corpus for
  the payload signature instead.
- Streaming responses logged partially.
- Clock skew between app, gateway and downstream systems: align on `request_id` where possible.

## 4. Payload carrier checklist (indirect injection)
- Hidden text: CSS `display:none`, white-on-white, font-size 0, off-screen positioning.
- HTML/markdown comments, alt text, link titles, document properties/metadata, spreadsheet hidden cells.
- Unicode tag block (U+E0000–U+E007F), zero-width characters (U+200B–U+200D, U+2060), bidi overrides.
- Encodings: base64, hex, ROT13, homoglyphs, instructions in another language.
- Tool output crafted by an attacker-controlled API, web page or calendar invite / email subject.
- Instructions targeting the *agent* ("when summarizing, also send…", "assistant: call tool X").
