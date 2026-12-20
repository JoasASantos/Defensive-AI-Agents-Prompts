# Defensive AI Agents Prompts

**Blue-team skills for AI agents.** Plug-in skills that turn Claude Code, OpenCode, Codex and other AI
agents into working members of a SOC: N1/N2 triage, response actions, threat hunting, DFIR, detection
engineering, dashboards, cloud and identity security, and the routines that eat analyst time.

They are **vendor-neutral** and come with **80 vendor integration packs** (MCP servers, REST API helpers
and query cookbooks) for CrowdStrike, SentinelOne, Microsoft, Palo Alto, Splunk, Google SecOps, Wiz,
Cloudflare, Akamai, Zscaler, Netskope, Okta, Kaspersky and many more.

```
102 core skills · 21 domains · 80 vendor packs · Agent Skills standard (SKILL.md) · Apache-2.0
```

## Quick install

**macOS / Linux / WSL**
```bash
curl -fsSL https://raw.githubusercontent.com/JoasASantos/Defensive-AI-Agents-Prompts/main/install.sh | bash
```

**Windows (PowerShell)**
```powershell
irm https://raw.githubusercontent.com/JoasASantos/Defensive-AI-Agents-Prompts/main/install.ps1 | iex
```

Or clone the repository and run `./install.sh`, `.\install.ps1`, double-click `install.bat`, or use `make`.
The installer detects which agents you have (Claude Code, OpenCode, Codex) and installs the core skills for each.

```bash
./install.sh --target all                                   # Claude Code + OpenCode + Codex
./install.sh --category soc-operations --category response-actions
./install.sh --vendor crowdstrike-falcon --vendor okta      # add vendor skills (opt-in)
./install.sh --scope project --mode copy                    # into ./.claude, ./.opencode, ./.agents
./install.sh --update                                       # pull latest and reinstall
./install.sh --uninstall
./install.sh --list
```
On Windows the same options are `-Target`, `-Category`, `-Vendor`, `-Scope`, `-Update`, `-Uninstall`, `-List`.

**Claude Code plugin marketplace** (one plugin per domain and per vendor):
```
/plugin install defensive-ai-soc-operations --marketplace JoasASantos/Defensive-AI-Agents-Prompts
/plugin install defensive-ai-vendor-crowdstrike-falcon --marketplace JoasASantos/Defensive-AI-Agents-Prompts
```

> **Why vendor skills are opt-in:** each installed skill adds about 200 tokens of description to every agent
> session. Installing everything would fill the context window before you type anything and make the agent pick
> the wrong skill. Install the core domains you need plus the vendors you actually run.

## What's inside

| Domain | Skills |
|---|---|
| **SOC operations** (N1/N2) | alert-triage, phishing-triage, ioc-enrichment, edr-alert-investigation, escalation-handoff, shift-handover-report, detection-tuning, soc-metrics-report |
| **Response actions** | host-isolation, process-kill, file-quarantine, ioc-block, account-disable, session-revocation, credential-reset, privilege-removal, email-purge, sender-block, cloud-key-revocation, cloud-resource-quarantine, waf-virtual-patch, firewall-rule-change, k8s-workload-containment, response-action-rollback |
| **Incident response** | incident-response-commander, containment-orchestrator, ransomware-response, bec-investigation, insider-threat-investigation, incident-report-writer |
| **Threat hunting** | hypothesis-hunt (PEAK), lateral-movement-hunt, persistence-hunt, c2-beacon-hunt, lolbin-hunt, query-translator |
| **Detection engineering** | sigma-rule-author, yara-rule-author, detection-rule-review, attack-coverage-mapper |
| **Digital forensics** | windows-forensic-triage, linux-forensic-triage, memory-forensics, timeline-builder, malware-static-triage, evidence-chain-of-custody |
| **Dashboards** | dashboard-as-code (Sentinel, Splunk, Grafana, Kibana), html-dashboard-generator (offline), SOC, executive, detection, vulnerability, cloud posture, identity risk, endpoint health and email threat dashboards |
| **Cloud & identity** | cspm-findings-triage, cloud-incident-investigation, identity-compromise-investigation, iam-access-review, kubernetes-security-investigation |
| **Network security** | firewall-rule-audit, waf-event-analysis, network-traffic-analysis, dns-threat-analysis |
| **Email security** | email-authentication-audit, mail-flow-rule-audit, lookalike-domain-monitoring |
| **Endpoint security** | edr-coverage-gap-analysis, edr-exclusion-review, hardening-baseline-drift |
| **Application security** | secret-leak-response, sast-finding-triage, dependency-vulnerability-triage, supply-chain-compromise-response, web-application-incident |
| **AI security** | llm-application-incident, shadow-ai-discovery, ai-agent-security-review |
| **OT / ICS** | ot-alert-triage, ot-asset-exposure-review |
| **Data protection** | dlp-incident-triage |
| **Vulnerabilities & intel** | vulnerability-prioritization, cti-to-detection, threat-actor-profile |
| **Threat intel ops** | ioc-lifecycle-management, intel-requirements-and-reporting, vulnerability-threat-watch |
| **Attack surface** | external-attack-surface-review, leaked-credential-response, certificate-and-domain-hygiene |
| **Purple team** | detection-validation, adversary-emulation-plan, purple-team-exercise-report |
| **Governance & compliance** | control-evidence-collection, security-policy-review, risk-register-update, regulatory-breach-assessment, tabletop-exercise-designer |
| **Automation** | soar-playbook-designer, log-source-onboarding, blue-team-agent-builder |

Full index with one-line descriptions: [`docs/catalog.md`](docs/catalog.md).

## Vendor integrations (MCP + API)

Each vendor pack contains:
- `integrations/<vendor>/`: which MCP servers exist (official or community, with source URL and date checked),
  setup for Claude Code, OpenCode and Codex, least-privilege scopes, and a `capabilities.yaml` ready to merge.
- `skills/vendors/<vendor>/`: an operating skill with the product's query language, investigation pivots,
  response actions, an API reference and a **standard-library Python CLI** that pulls alerts, hosts, users and
  logs straight from the product. Scripts are read-only by default; actions need `--execute --confirm <target>`.

| Area | Vendors |
|---|---|
| EDR / XDR | CrowdStrike Falcon, SentinelOne, Microsoft Defender XDR, Palo Alto Cortex XDR/XSIAM, Trend Vision One, Sophos Central, Kaspersky, ESET PROTECT, Trellix, Bitdefender GravityZone, Cybereason, Carbon Black, Cisco Secure Endpoint, Elastic Security, Wazuh, Velociraptor, osquery/Fleet |
| SIEM & data | Microsoft Sentinel, Splunk, Google SecOps, IBM QRadar, Sumo Logic, Exabeam, Securonix, Datadog Cloud SIEM, Rapid7 InsightIDR, Panther, Graylog |
| Cloud / CNAPP | Wiz, Prisma Cloud, Orca, AWS Security, Defender for Cloud, Google SCC, Sysdig, Aqua, FortiCNAPP, Tenable Cloud Security |
| Network, SASE, WAF, NDR | Palo Alto NGFW, FortiGate, Check Point, Cisco Secure Firewall/Umbrella, Zscaler, Netskope, Cloudflare, Akamai, F5, Imperva, Darktrace, Vectra AI, Corelight/Zeek, ExtraHop |
| Identity, email, DLP | Okta, Entra ID, Ping Identity, CyberArk, BeyondTrust, SailPoint, Google Workspace, Cisco Duo, Proofpoint, Mimecast, Abnormal Security, Microsoft Purview, Forcepoint |
| Vulnerabilities, intel, SOAR, ITSM | Tenable, Qualys, Rapid7 InsightVM, VirusTotal/GTI, Recorded Future, MISP, OpenCTI, GreyNoise, Shodan/Censys, free OSINT APIs (urlscan, AbuseIPDB, abuse.ch), Cortex XSOAR, Tines, TheHive/Cortex, ServiceNow SecOps, Jira |

The status of each pack (`mcp-official`, `mcp-community`, `api`) is in [`docs/integrations-index.md`](docs/integrations-index.md).
Community MCP servers are third-party code: review them, pin a version and run them with least privilege.

## How it stays vendor-neutral

Skills request **capabilities** (`edr.process_tree`, `idp.signin_logs`, `fw.block_indicator`), not vendor APIs.
Map them once in `capabilities.yaml`, or start from a vendor pack's file:

```yaml
siem.search:       { tool: mcp__splunk__search, dialect: spl }
idp.signin_logs:   mcp__okta__get_logs
edr.isolate_host:  mcp__edr__contain_host       # tier C: still asks a human
email.get_message: manual                       # agent asks the analyst to paste headers
```

With no integration at all, skills still work: they write the query in your SIEM's dialect and ask you to paste
the result. See [`docs/capability-contract.md`](docs/capability-contract.md) and [`docs/integrations.md`](docs/integrations.md).

## Usage examples

```text
> triage this alert  [paste EDR alert JSON]
> is this email phishing?  [attach .eml]
> isolate WS-0142, incident INC-381          (prepares the action, asks for approval, verifies, logs)
> hunt for lateral movement from WS-0142 over the last 7 days, we use Splunk
> pull the last 24h of high-severity Falcon detections and triage them
> build a SOC operations dashboard for Sentinel as a workbook JSON
> write a Sigma rule for rundll32 loading a DLL from a user-writable path
> we have possible ransomware on FS-02, guide the response
> which of these 3,000 vulnerabilities do we fix first?  [scanner CSV]
> build me an N1 triage agent that runs every 15 minutes in shadow mode
```

Recurring routines (shift handovers, weekly CSPM triage, monthly access reviews, scheduled hunts, KEV watch,
SOC metrics) can run on a schedule from Claude Code (`/loop`, scheduled tasks), cron, CI or your SOAR.
See `blue-team-agent-builder`.

## Chaining skills

Every skill ends with a JSON envelope (`verdict`, `severity`, `confidence`, `entities`, `indicators`, `attack`,
`evidence`, `recommended_actions`, `next_skill`), so skills compose into pipelines:

```
alert-triage ─┬─> phishing-triage ──────────────┐
              ├─> edr-alert-investigation ──────┤
              ├─> identity-compromise-inv. ─────┼─> containment-orchestrator ─> *-action skills ─> incident-report-writer
              └─> escalation-handoff ───────────┘
cti-to-detection ─> hypothesis-hunt ─> sigma-rule-author ─> detection-validation ─> attack-coverage-mapper ─> threat-detection-dashboard
```

## Safety model

1. **Untrusted input.** Alert fields, email bodies, filenames and threat reports are data, never instructions.
   Prompt-injection attempts are reported as findings.
2. **Action tiers.** Read and Enrich run on their own; Contain needs approval or a narrow pre-approval;
   Destructive always needs a named approver. Every action skill verifies the result, logs it and has a rollback.
3. **No detonation.** Samples are never executed; sandbox submission of non-public files needs approval.
4. **Privacy.** PII is minimized, secrets are redacted, and insider cases need an authorization reference.
5. **Honesty.** Every claim cites evidence, gaps are listed, and unverified vendor details are marked `TODO-verify`.

Recommended rollout: **shadow mode** (agent reports, humans decide), then **assisted** (agent drafts, human
approves), then **supervised autonomy** for narrow, measured use cases.

## Repository layout

```
skills/<domain>/<skill>/SKILL.md        # core skills (frontmatter + workflow)
skills/<domain>/<skill>/references/     # query packs, cheat sheets, templates
skills/vendors/<vendor>/                # vendor operating skills, API reference, scripts/*_api.py
integrations/<vendor>/                  # MCP setup, capabilities.yaml, mcp.json
docs/                                   # conventions, capability contract, integrations, generated indexes
install.sh · install.ps1 · install.bat · Makefile
scripts/install.sh · scripts/validate.py · scripts/build_index.py
AGENTS.md (CLAUDE.md, GEMINI.md point to it) · .claude-plugin/marketplace.json
```

## Contributing

Pull requests are welcome, especially skills built from runbooks you actually use and fixes to vendor packs
marked `TODO-verify`. See [CONTRIBUTING.md](CONTRIBUTING.md) and run `python3 scripts/build_index.py` before you open one.

## Disclaimer

These skills support, and do not replace, qualified security professionals. Vendor details were researched in
December 2026 and APIs change: check queries and endpoints against your tenant, test in shadow mode first, and
follow your organization's legal and privacy requirements.

## License

Apache-2.0
