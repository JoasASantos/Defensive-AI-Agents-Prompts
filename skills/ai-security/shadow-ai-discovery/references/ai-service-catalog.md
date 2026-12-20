# AI service catalog (starter list)

Starter list, not exhaustive, and it ages fast. Prefer your SWG/CASB vendor's "Generative AI" category as
the primary source and use this list to fill gaps and to separate **consumer UI** from **API** traffic.
Verify domains before blocking: some share CDN or parent-company infrastructure.

## 1. Chat / assistant web UIs (consumer and enterprise)
| Service | Domains (examples) |
|---|---|
| OpenAI ChatGPT | `chatgpt.com`, `chat.openai.com`, `openai.com` |
| Anthropic Claude | `claude.ai` |
| Google Gemini / AI Studio | `gemini.google.com`, `aistudio.google.com` |
| Microsoft Copilot | `copilot.microsoft.com` (enterprise Microsoft 365 Copilot runs inside the M365 tenant) |
| Perplexity | `perplexity.ai` |
| Mistral Le Chat | `chat.mistral.ai` |
| DeepSeek | `chat.deepseek.com` |
| xAI Grok | `grok.com` |
| Poe, Character.AI | `poe.com`, `character.ai` |
| Hugging Face (models, spaces, chat) | `huggingface.co` |

## 2. API endpoints (server-side or developer usage)
| Provider | Endpoint host (examples) | Key prefix (for secret scanning) |
|---|---|---|
| OpenAI | `api.openai.com` | `sk-`, `sk-proj-` |
| Azure OpenAI / Azure AI Foundry | `*.openai.azure.com`, `*.services.ai.azure.com` | 32-hex key, not prefixed |
| Anthropic | `api.anthropic.com` | `sk-ant-` |
| Google Gemini API | `generativelanguage.googleapis.com` | `AIza` (shared Google API key format) |
| Google Vertex AI | `*-aiplatform.googleapis.com` | OAuth / service account |
| AWS Bedrock | `bedrock-runtime.<region>.amazonaws.com` | AWS credentials (`AKIA`/`ASIA`) |
| Mistral | `api.mistral.ai` | none |
| Cohere | `api.cohere.com`, `api.cohere.ai` | none |
| Groq | `api.groq.com` | `gsk_` |
| xAI | `api.x.ai` | `xai-` |
| DeepSeek | `api.deepseek.com` | `sk-` |
| OpenRouter | `openrouter.ai` | `sk-or-` |
| Hugging Face Inference | `api-inference.huggingface.co`, `router.huggingface.co` | `hf_` |
| Replicate | `api.replicate.com` | `r8_` |
| Together AI, Fireworks | `api.together.xyz`, `api.fireworks.ai` | none |

Prefixes overlap (`sk-` is generic): confirm with context (variable names, endpoint in the same file).

## 3. Desktop apps, IDE assistants and local runtimes (endpoint inventory)
- Desktop assistants: ChatGPT desktop, Claude desktop, Copilot app, Perplexity app.
- IDE / coding assistants: GitHub Copilot, Cursor, Windsurf, Codeium, Tabnine, Continue, Cline, Claude Code,
  Codex CLI, Gemini CLI, Aider. Check whether they use the enterprise account and which repos they can read.
- Local model runtimes: Ollama (default listener `127.0.0.1:11434`), LM Studio (default `1234`),
  llama.cpp server, GPT4All, Jan, text-generation-webui. Risks: unvetted model files, local API exposed on
  `0.0.0.0`, large downloads from `huggingface.co` / `ollama.com` / `registry.ollama.ai`.
- Python packages on servers: `openai`, `anthropic`, `google-genai`, `langchain`, `llama-index`,
  `transformers` (inventory via SBOM; usage needs keys and egress).

## 4. Browser extension red flags
| Signal | Why |
|---|---|
| Permissions `<all_urls>`, `tabs`, `webRequest`, `clipboardRead`, `scripting` | Can read every page, including internal apps |
| "AI writing assistant / summarizer / meeting notes" with unknown publisher | Common data-harvesting pattern |
| Recently changed ownership or sudden permission increase in an update | Extension takeover risk |
| Installs on many hosts outside the managed allowlist | Policy gap |
| Sideloaded / developer-mode extension | No store review |

## 5. OAuth / SaaS integration red flags
- Meeting notetakers that auto-join calendars (`Calendars.Read` + `OnlineMeetings` or Google calendar scopes).
- Writing assistants with `Mail.ReadWrite` / `gmail.modify` or `Files.Read.All` / `drive.readonly`.
- Unverified publisher, user (not admin) consent, `offline_access` for persistent refresh tokens.
- Many consents within days (viral sign-up flows).
