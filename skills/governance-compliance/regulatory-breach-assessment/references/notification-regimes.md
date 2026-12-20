# Notification regimes: triggers and indicative clocks

**Indicative only. Verify the current legal text, national transpositions and regulator guidance with
counsel before relying on any entry.** Laws, implementing rules and thresholds change; this table is a
checklist for gathering facts, not legal advice.

| Regime | Applies when (simplified) | Trigger | Indicative clock | Recipient | Facts counsel will ask for |
|---|---|---|---|---|---|
| GDPR Art. 33 (EU) | Personal data of individuals, controller/processor subject to GDPR | Personal data breach (confidentiality, integrity or availability) unless unlikely to result in risk | Without undue delay, where feasible within **72 h** of awareness; reasons for delay if later; phased reporting allowed | Lead / competent supervisory authority | Awareness time, categories, approx. number of subjects and records, likely consequences, measures taken, DPO contact |
| GDPR Art. 33(2) | Org is processor | Breach at processor | Without undue delay to the controller | Controller (customer) | Same facts; check the DPA for a fixed hour clock |
| GDPR Art. 34 | Breach likely to result in **high** risk | High risk to rights and freedoms | Without undue delay | Data subjects | Harm analysis; exceptions (encryption, subsequent measures, disproportionate effort) |
| UK GDPR | UK data subjects / UK establishment | As GDPR | **72 h** to the ICO (indicative) | ICO, data subjects if high risk | As GDPR |
| LGPD Art. 48 (Brazil) | Personal data processed in Brazil / of individuals in Brazil | Security incident that may cause relevant risk or damage to data subjects | **3 business days** per ANPD Resolution CD/ANPD No. 15/2024 (verify) | ANPD and data subjects | Nature of data, subjects, measures, risks, reasons for delay |
| HIPAA Breach Notification Rule (US) | Covered entity or business associate; unsecured PHI | Breach presumed unless low probability of compromise per the 4-factor risk assessment | Individuals: without unreasonable delay, no later than **60 calendar days** from discovery. HHS: same timing if ≥ 500 individuals; < 500 logged and reported within 60 days after the end of the calendar year. Media if > 500 residents of a state/jurisdiction. BA → CE: no later than 60 days | Individuals, HHS OCR, media; BA notifies CE | PHI elements, encryption per HHS guidance, 4-factor assessment facts, discovery date |
| SEC Form 8-K Item 1.05 (US) | SEC registrant | Cybersecurity incident determined to be **material** | **Four business days** after the materiality determination; determination must be made without unreasonable delay after discovery; limited delay possible on US Attorney General request | SEC (public filing) | Facts on nature, scope, timing, material impact or reasonably likely impact; who decides materiality and when |
| US federal banking rule (OCC, Fed, FDIC) | US banking organizations and bank service providers | "Notification incident" materially disrupting or degrading operations | Banking org → primary federal regulator as soon as possible, no later than **36 h** after determination; service provider → customer as soon as possible | Primary federal regulator / bank customers | Operational impact, services affected, duration |
| NYDFS 23 NYCRR 500.17 | NYDFS-licensed covered entities | Cybersecurity event meeting the reporting criteria | **72 h** after determining an event occurred (verify); ransomware/extortion payment: notice within 24 h and explanation within 30 days (verify) | NYDFS portal | Event description, affected systems, data, status |
| FTC Safeguards Rule (US, GLBA non-bank financial institutions) | Covered non-bank financial institutions | Notification event involving unencrypted info of ≥ 500 consumers | No later than **30 days** after discovery (verify) | FTC | Counts, data types, discovery date |
| US state breach laws | Residents of any US state/territory affected | Varies: definition of personal information, encryption safe harbor, risk-of-harm tests | Varies by state: "most expedient time" or fixed day counts; AG/regulator notice thresholds vary | Residents, state AGs, consumer reporting agencies (thresholds) | Residence state of each affected individual, data elements per individual, encryption |
| NIS2 Art. 23 (EU) | Essential or important entities (national transposition) | **Significant incident** (severe operational disruption/financial loss, or considerable damage to others) | Early warning within **24 h** of awareness; incident notification within **72 h**; final report within **one month** of the notification; intermediate reports on request | National CSIRT or competent authority; recipients of services where relevant | Suspected unlawful/malicious cause, cross-border impact, severity, impact, IOCs |
| DORA Arts. 17–19 (EU financial entities) | EU financial entities | **Major ICT-related incident** per classification criteria (clients affected, duration, geographic spread, data losses, criticality of services, economic impact) | Initial notification within **4 h** of classification as major and no later than **24 h** after awareness; intermediate within **72 h** of the initial; final within **one month** of the latest intermediate (per RTS/ITS; verify) | Competent authority | Classification criteria values, timestamps, root cause, impact |
| PIPEDA (Canada) | Personal information under federal private-sector law | Breach of security safeguards creating a **real risk of significant harm** | As soon as feasible | OPC, individuals, other orgs that can reduce harm; keep records of all breaches | Sensitivity, probability of misuse |
| Privacy Act NDB scheme (Australia) | APP entities | Eligible data breach (likely serious harm) | Assess within **30 days** when suspected; notify as soon as practicable once there are reasonable grounds | OAIC, individuals | Serious harm analysis, remedial action |
| PCI DSS / card brands | Cardholder data environment | Suspected or confirmed account data compromise | Per acquirer agreement and card-brand rules (often "immediately") | Acquiring bank, card brands; PFI investigation may be required | PAN/SAD involvement, CDE scope, timeframe |
| Contracts (DPA, MSA, BAA) | Any customer/partner data | Per clause | Commonly 24–72 h or "without undue delay" | Counterparty | Clause text, definition of incident in contract |
| Cyber insurance | Policy in force | Per policy | Often "as soon as practicable"; panel vendor requirements | Insurer/broker | Policy number, notice conditions, consent before engaging vendors |

Other regimes to ask counsel about when relevant: sector regulators (energy, telecom, health authorities),
national CSIRT voluntary reporting, US CIRCIA (check final-rule status and effective date), CPRA private
right of action for certain data, Brazilian sector regulators (BACEN for financial institutions), India
CERT-In directions (6 h, verify), Singapore PDPA (3 calendar days after assessment, verify).

## Facts that most often change the outcome
1. When the org became aware, and who decided what when.
2. Role (controller vs processor; covered entity vs business associate).
3. Residence/jurisdiction of each affected individual.
4. Data elements per individual (name + SSN vs email only).
5. Encryption state and whether keys were exposed.
6. Evidence of exfiltration vs access only vs unknown (log gaps).
7. Operational impact metrics (users affected, duration, critical services) for NIS2/DORA/banking.
