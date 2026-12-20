# Policy baseline checklist

Expected topics per policy type. Framework references are given only where the mapping is well established;
confirm against the official text. "Std" = topic usually belongs in a standard rather than the policy.

## 1. Metadata every policy needs
Title, ID, version, owner (role), approver (role), approval date, effective date, next review date (≤ 12
months), scope (people, systems, locations, third parties), definitions, exceptions process reference,
related documents, enforcement/consequences reference (HR-approved wording), revision history.

## 2. Expected topics by policy type

### Information security policy (top level)
- Leadership commitment and objectives (ISO 27001:2022 clause 5.2)
- Roles and responsibilities, segregation of duties (Annex A 5.2, 5.3)
- Risk management approach and appetite reference (CSF GV.RM)
- Framework of topic-specific policies (Annex A 5.1)
- Exceptions and risk acceptance authority
- Review cadence and continual improvement

### Access control / identity
- Least privilege and need-to-know (A 5.15)
- Identity lifecycle: joiner/mover/leaver with deadlines (A 5.16, 5.18)
- Authentication: MFA for remote, admin and cloud console access; phishing-resistant MFA for privileged (A 8.5)
- Privileged access: separate admin accounts, PAM/JIT, no standing global admin beyond break-glass (A 8.2)
- Access reviews: frequency per risk tier (quarterly privileged, at least semi-annual others: org choice)
- Service accounts: owner, no interactive logon, credential rotation, inventory
- Break-glass accounts: count, storage, monitoring, testing
- Std: password length (≥ 15 for single-factor per SP 800-63B rev 4 guidance, ≥ 8 with MFA; verify current revision), lockout, session timeouts

### Logging and monitoring
- What must be logged (auth, admin actions, security tool events, data access on sensitive systems) (A 8.15)
- Time synchronization (A 8.17)
- Retention (PCI DSS v4.0 10.5.1: 12 months, 3 immediately available, when in scope)
- Protection of logs from tampering, access restricted
- Review/monitoring responsibility and frequency (A 8.16; PCI 10.4.1 daily review when in scope)
- Alert triage SLAs reference

### Incident response
- Definitions (event, incident, breach), severity scheme
- Roles: IC, comms, legal, privacy, exec (A 5.24)
- Reporting channel for employees, and duty to report
- Regulatory and contractual notification process with owner (Legal) and timelines reference
- Evidence handling (A 5.28), lessons learned (A 5.27)
- Testing: tabletop at least annually
- Alignment with NIST SP 800-61r3 / CSF 2.0 RS and RC functions

### Vulnerability and patch management
- Scope: all assets incl. cloud, containers, network devices, SaaS config (A 8.8)
- Scan cadence (internal/external), authenticated scanning
- Remediation SLAs by risk (use KEV/EPSS, not CVSS alone), exception process
- Penetration testing cadence

### Cryptography
- Approved algorithms and minimum key sizes (Std), TLS 1.2+ (TLS 1.3 preferred) (A 8.24)
- Key management: generation, storage (HSM/KMS), rotation, revocation, escrow
- Certificate inventory and expiry monitoring
- Post-quantum migration planning statement (inventory of crypto use)

### Cloud security
- Approved providers and services, account/subscription structure (A 5.23)
- Baseline configurations, CSPM monitoring, IaC guardrails
- Shared responsibility documented per service
- Logging enabled org-wide, root/owner account protection

### Data classification, handling and DLP
- Classification levels and labeling (A 5.12, 5.13)
- Handling rules per level (storage, transmission, sharing, printing)
- DLP monitoring and privacy notice alignment (A 8.12)
- Retention and secure deletion (A 8.10), linked to records retention schedule

### Acceptable use / remote work / BYOD
- Personal use, prohibited activities, monitoring notice (Legal/HR review)
- Remote work security (A 6.7), device requirements, BYOD enrollment
- Generative AI use: approved tools, prohibited data inputs, output review

### Third-party / supplier security
- Risk tiering, due diligence, contract clauses (incl. breach notification to us within N hours) (A 5.19–5.22)
- Ongoing monitoring, offboarding, SaaS discovery (CSF GV.SC)

### Backup and resilience
- Backup scope, frequency, immutable/offline copy, restore testing frequency (A 8.13)
- RTO/RPO by tier, BCP/DR linkage (A 5.29, 5.30)

## 3. Outdated-practice list
| Found | Why it is outdated | Suggested replacement |
|---|---|---|
| Mandatory password change every 30–90 days | NIST SP 800-63B: change only on evidence of compromise | Change on compromise; screen against breached-password lists |
| Composition rules (1 upper, 1 symbol…) | SP 800-63B discourages | Length minimum + blocklist |
| SMS/voice OTP acceptable for admins | Phishable, SIM swap | Phishing-resistant MFA (FIDO2/passkeys, certificate-based) |
| "Annual log review" | Too slow to detect | Continuous monitoring with alerting; documented daily review where required |
| References to ISO 27001:2013 A.x.y, PCI DSS v3.2.1, NIST CSF 1.1, SP 800-61r2 | Superseded | Current versions |
| TLS 1.0/1.1, SSLv3 allowed | Deprecated (RFC 8996) | TLS 1.2 minimum |
| Antivirus "updated weekly" | Signature-only model | EDR with behavioral detection, continuous updates |
| Perimeter-only network trust | Lateral movement risk | Segmentation, Zero Trust principles (NIST SP 800-207) |

## 4. Reality spot-check queries
Field and table names are examples. **Validate field names against your local schema before running.**

### 4.1 MFA enforced for admins
**KQL**
```kql
SigninLogs | where TimeGenerated > ago(30d) and ResultType == 0
| where UserPrincipalName in~ (<admin list>)
| summarize single_factor=countif(AuthenticationRequirement=="singleFactorAuthentication"), total=count() by UserPrincipalName
```
**SPL**
```spl
| tstats count FROM datamodel=Authentication WHERE Authentication.action=success Authentication.user IN (<admins>) earliest=-30d BY Authentication.user Authentication.authentication_method
```
**ES|QL**
```esql
FROM logs-* | WHERE @timestamp > NOW() - 30 days AND event.category == "authentication" AND event.outcome == "success" AND user.name IN (<admins>)
| STATS n = COUNT(*) BY user.name, event.dataset
```

### 4.2 Log retention matches policy
**KQL**: `<Table> | summarize oldest=min(TimeGenerated)` per in-scope table.
**SPL**: `| tstats min(_time) AS oldest WHERE index=<idx> | eval days=round((now()-oldest)/86400)`
**ES|QL**: `FROM <index> | STATS oldest = MIN(@timestamp)`

### 4.3 Legacy TLS still negotiated
**KQL (Defender XDR / Zeek in Sentinel, adjust table)**
```kql
DeviceNetworkEvents | where Timestamp > ago(7d) and ActionType == "SslConnectionInspected"
| extend v = tostring(parse_json(AdditionalFields).version) | where v in ("TLSv1","TLSv10","TLSv11")
| summarize count() by RemoteIP, v
```
**SPL (Zeek)**: `index=zeek sourcetype=zeek:ssl version IN ("TLSv10","TLSv11") earliest=-7d | stats count BY id.resp_h version`
**ES|QL (Zeek)**: `FROM logs-zeek.ssl* | WHERE @timestamp > NOW() - 7 days AND tls.version IN ("1.0","1.1") | STATS n = COUNT(*) BY destination.ip, tls.version`

### 4.4 Other checks (exports)
- Patch SLA: `vuln.findings` open critical/high older than SLA.
- EDR prevention mode: `edr.host_info` policy mode per host.
- Firewall any-any rules: `fw.get_rules` where source=any and destination=any and service=any and action=allow.
- DLP mode: `dlp.policies` monitor vs block for the classification levels the policy says are blocked.
