# Incident severity matrix, escalation triggers and notification clocks

Adapt thresholds to your organization and record the version you used in the decision log. Rule: **the highest
row matched by any single dimension sets the severity.** Record the driving dimension.

## 1. Severity matrix

| Dimension | SEV1 (critical) | SEV2 (high) | SEV3 (medium) | SEV4 (low) |
|---|---|---|---|---|
| **Business / functional impact** | Core business service down or at imminent risk; safety impact; enterprise-wide outage | One critical service degraded, or several non-critical down | Single non-critical service degraded | No service impact |
| **Information impact** | Confirmed exfiltration or destruction of regulated / crown-jewel data (PII at scale, PHI, cardholder, trade secrets, credentials store) | Confirmed unauthorized access to sensitive data, exfiltration not yet confirmed | Access to internal data, low sensitivity | No data accessed |
| **Identity** | Domain / global / cloud-tenant admin, IdP, PAM, CI/CD signing identity compromised; krbtgt or federation trust exposed | Privileged non-tier-0 identity or service account with broad access compromised | Standard user account compromised, contained | Credential exposure without use |
| **Breadth** | ≥ 50 hosts or multiple sites / tenants; spreading | 10–49 hosts, or ≥ 2 business units | 2–9 hosts | 1 host |
| **Attack stage** | Impact (encryption, destruction, fraud executed); active hands-on-keyboard in tier 0 | Lateral movement, credential access at scale, exfiltration in progress | Execution / persistence on limited scope | Initial access blocked or recon only |
| **Financial** | Fraudulent payment executed above the org's materiality threshold, or extortion demand received | Fraudulent payment attempted or pending | Fraud attempt detected before any payment | – |
| **External exposure** | Media, regulator or law-enforcement contact; public leak-site listing; customer-visible impact | Likely external disclosure needed; key customer / partner affected | Limited third-party involvement | Internal only |
| **Recovery** | Not recoverable from backups, or recovery > 72 h | Recovery 24–72 h | Recovery < 24 h | No recovery needed |

Mapping to the repository severity scale: SEV1 = `critical`, SEV2 = `high`, SEV3 = `medium`, SEV4 = `low`.

## 2. Escalation triggers (re-grade immediately)
- Any tier-0 asset touched (domain controller, IdP, PAM vault, backup server, hypervisor management, CI/CD signers).
- Evidence of data staging (archives, `rclone`/sync tools, large outbound transfers) or exfiltration.
- Shadow-copy deletion, backup tampering, security-tool tampering → treat as pre-ransomware: SEV1 until disproved.
- Extortion contact (email, ransom note, leak-site post, call to staff).
- Fraudulent payment instruction acted on by finance.
- New victim business unit, country or tenant (also changes which notification regimes may apply).
- Attacker reacts to the response (new persistence after containment, password changes on IR accounts, deletion of logs).

## 3. Response targets (defaults; tune to your SLA)

| Severity | IC assigned | Initial containment decision | First exec brief | Paging |
|---|---|---|---|---|
| SEV1 | 15 min | 1 h | 1 h | 24/7, page on-call + leadership |
| SEV2 | 30 min | 4 h | 4 h | 24/7 on-call |
| SEV3 | 4 business h | 1 business day | on close | business hours |
| SEV4 | next business day | as needed | – | none |

## 4. Notification clocks (awareness, not legal advice)

Every row is **potentially applicable, verify with legal**. Deadlines, triggers and thresholds change and differ by
jurisdiction, sector and contract. The agent tracks timers; counsel decides applicability and content.

| Regime | Typical trigger | Typical deadline | Notes for the IC |
|---|---|---|---|
| EU / UK GDPR Art. 33 | Personal-data breach likely to result in risk to individuals | 72 h from awareness to supervisory authority | Art. 34: data subjects "without undue delay" if high risk. Phased notification allowed. |
| Brazil LGPD (ANPD Resolution CD/ANPD 15/2024) | Security incident that may cause relevant risk or damage to data subjects | 3 business days to ANPD and data subjects | Business-day calendar: track local holidays. |
| US SEC Form 8-K Item 1.05 (listed companies) | Cybersecurity incident determined to be **material** | 4 business days after materiality determination | Materiality determination itself must happen "without unreasonable delay" after discovery. |
| EU NIS2 (national transpositions) | Significant incident at essential / important entity | Early warning 24 h, notification 72 h, final report 1 month | Check national CSIRT / authority. |
| EU DORA (financial entities) | Major ICT-related incident | Initial ≈ 4 h after classification (≤ 24 h after awareness), intermediate 72 h, final 1 month | Classification criteria in the RTS; verify current text. |
| US HIPAA Breach Notification Rule | Breach of unsecured PHI | Individuals ≤ 60 days from discovery; HHS (≥ 500 individuals: ≤ 60 days) and media in some cases | Business associates notify covered entity per BAA. |
| US NYDFS 23 NYCRR 500.17 | Cybersecurity event meeting the rule's criteria | 72 h; extortion payment notice 24 h with justification within 30 days | Applies to DFS-regulated entities. |
| US state breach laws | Personal information as each state defines it | Varies (many "most expedient time", some 30–60 days) | Residence of affected individuals drives applicability. |
| CIRCIA (US critical infrastructure) | Covered cyber incident / ransom payment | 72 h / 24 h once the final rule is in force | Check status of the final rule. |
| PCI DSS / card brands | Suspected cardholder-data compromise | "Immediately" per brand and acquirer rules | Preserve evidence for a PCI Forensic Investigator (PFI). |
| Sector regulators (banking, telecom, energy, health, public sector) | Varies | Often 24–72 h | Examples: central-bank cyber rules, telecom regulators, national CERT obligations. |
| Contracts | Customer DPAs, SLAs, partner agreements | Often 24–72 h | Pull the contract list for affected data or services. |
| Cyber insurance | Policy notice condition | Often "as soon as practicable"; panel-vendor requirements | Notify before engaging non-panel IR firms if the policy requires it. |

**Clock record fields:** `regime`, `trigger_evidence`, `start_time_used` (and why), `deadline_utc`,
`deadline_local`, `owner`, `status` (`not_assessed|legal_reviewing|not_applicable_per_legal|filed|extension`),
`filing_ref`.

## 5. Sanity checks before announcing a severity
- Did you check identity privilege for **every** confirmed account, including service accounts?
- Is any affected host a backup, hypervisor, IdP connector, or management server (often missed in CMDB)?
- Is there an active fraud or payment angle (finance mailboxes, invoice threads)?
- Could the same initial-access vector apply to other business units (shared VPN, shared SaaS tenant)?
