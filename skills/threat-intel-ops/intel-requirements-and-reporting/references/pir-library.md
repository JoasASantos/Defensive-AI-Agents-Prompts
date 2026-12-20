# PIR library and collection map

## 1. Stakeholder interview prompts
Ask each stakeholder (CISO, IR lead, vuln management, detection engineering, fraud, legal/privacy,
business unit heads, IT/cloud platform owners):
1. What security decisions will you make in the next 6–12 months (budget, architecture, vendor, risk acceptance)?
2. What would surprise you most if it happened to us? What keeps you up at night?
3. Which assets, processes or data would hurt most if compromised or unavailable?
4. Which suppliers or SaaS platforms, if breached, would affect us immediately?
5. What format and frequency do you want (1-page weekly, flash only, quarterly deep dive)?
6. How will you tell us whether a product was useful? (feedback loop)

## 2. Starter PIRs (adapt; each must tie to a decision)

| ID | PIR (question) | Typical decision supported |
|---|---|---|
| PIR-1 | Which actively exploited vulnerabilities affect internet-facing products we run, and how fast are they weaponized? | Emergency patching, virtual patching, exposure reduction |
| PIR-2 | Which threat actors are targeting our sector and geography, with what initial-access and impact techniques? | Detection priorities, control investment |
| PIR-3 | Are our credentials, data, brand or executives exposed or targeted (leaks, infostealer logs, impersonation)? | Credential resets, takedowns, exec protection |
| PIR-4 | Which of our critical suppliers / SaaS providers are breached or targeted? | Third-party risk response, contract actions |
| PIR-5 | What ransomware/extortion trends affect organizations of our size and sector (initial access vectors, dwell time, exfil methods)? | Backup, segmentation, IR readiness |
| PIR-6 | What fraud schemes (BEC, payment diversion, account takeover) target our customers or finance processes? | Fraud controls, customer comms |
| PIR-7 | Which geopolitical or regulatory developments change our threat or disclosure obligations? | Risk register, compliance planning |

### Example decomposition
PIR-1 → SIR-1.1 "New CISA KEV entries for vendors in our inventory?" (collection: KEV catalog, `vuln.intel`);
SIR-1.2 "Public exploit/PoC release for CVEs in our stack?" (vendor advisories, exploit DBs);
SIR-1.3 "Mass scanning observed against those products?" (our WAF/FW telemetry, honeypot/ISAC reports).

## 3. Sector hints (only as prompts for stakeholder discussion, not as intelligence)
- Finance: payment fraud, ATM/jackpotting, SWIFT/payments, account takeover, DDoS around events.
- Healthcare: ransomware against clinical operations, medical device exposure, patient data extortion.
- Manufacturing/OT: ransomware into OT, remote access appliances, supplier compromise.
- Retail/e-commerce: web skimming, credential stuffing, bot abuse, loyalty fraud.
- Technology/SaaS: supply chain, CI/CD secrets, OAuth app abuse, customer-tenant compromise.
- Government/public: hacktivist DDoS, espionage, election-related ops.

## 4. Collection source map (fill per org)
| Source type | Examples (fill with what you actually subscribe to) | Covers PIRs | Reliability default |
|---|---|---|---|
| Government advisories | National CERT/CSIRT, CISA advisories and KEV | 1, 2, 5 | A–B |
| Sector ISAC/ISAO | Your ISAC bulletins | 2, 4, 5, 6 | B |
| Vendor advisories | PSIRT pages of vendors in the inventory | 1 | A |
| Commercial TI | Subscribed TIP reports | 2, 3, 5 | B–C |
| Open-source research | Security vendor blogs, researchers | 1, 2, 5 | C |
| News | Trade press | 4, 7 | C–D |
| Internal telemetry | SIEM, EDR, WAF, incidents | all | A (for "what we saw") |

Gaps where a SIR has no source → `no_collection`; propose a source and cost to the stakeholder.
