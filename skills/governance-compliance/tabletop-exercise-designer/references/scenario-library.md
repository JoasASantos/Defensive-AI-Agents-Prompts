# Tabletop scenario library

Skeletons to adapt. Replace placeholders with the org's real system names (agreed with the sponsor) and
fictitious people/data. Sim-time is relative to the first inject (T+0). All artifacts must carry
"EXERCISE — EXERCISE — EXERCISE". Use reserved domains (`example.com`) and defanged indicators.

## 1. Ransomware with data-theft extortion
Attack path (illustrative): exposed VPN appliance or stolen credentials → hands-on-keyboard → AD compromise
→ backup console access → data staged and exfiltrated → encryption on a Friday night.

| Inject | Sim time | Content | Expected decisions | Plan section tested |
|---|---|---|---|---|
| I1 | T+0 | EDR alert: suspicious remote tool on a file server, after hours; analyst on call | Triage severity; who to wake up | Severity matrix, on-call escalation |
| I2 | T+3h | New domain admin account created; VPN logins from foreign hosting ASN | Declare incident; IC named; containment approach (immediate vs coordinated) | Incident declaration, IC role |
| I3 | T+6h | Helpdesk: users cannot open files on shares; ransom note found | Isolate segments / shut down systems? Who authorizes business impact? | Shutdown authority, BCP |
| I4 | T+8h | Backup console shows deleted jobs; immutable copy status unknown | Recovery strategy; protect remaining backups; engage DR | Backup/restore, recovery priorities |
| I5 | T+12h | Leak site lists the company with sample files (HR data) | Legal/privacy engagement; notification clocks; insurer notice | Regulatory notification process, insurance |
| I6 | T+24h | Journalist calls; employees posting on social media | Holding statement; internal comms; spokesperson | Crisis comms |
| I7 | T+48h | Attacker emails CFO with ransom demand and deadline | Ransom policy; law enforcement; sanctions screening (via counsel) | Ransom decision policy |
| I8 | T+72h | Partial restore done; reinfection risk | Criteria to reconnect; eradication sign-off | Recovery / eradication criteria |
Curveballs: IC unreachable (deputy?), immutable backups also affected, OT/production line depends on file server.

## 2. Business email compromise and payment fraud
| Inject | Sim time | Content | Expected decisions |
|---|---|---|---|
| I1 | T+0 | Vendor calls: "we never received last week's payment" | Who verifies; payment trace; out-of-band verification |
| I2 | T+2h | Finance found an email from the vendor changing bank details, approved by AP | Recall payment with bank (time-critical); preserve mail |
| I3 | T+3h | Security finds inbox rule forwarding to external address on AP clerk mailbox; MFA prompt fatigue in logs | Identity containment set; scope other mailboxes |
| I4 | T+6h | Two more customers report invoices from your domain with new bank details | Customer notification; domain/lookalike blocking; comms |
| I5 | T+24h | Bank recall partially successful | Law enforcement report; insurance claim; process fix (callback control) |

## 3. Cloud / IdP breach
| Inject | Sim time | Content | Expected decisions |
|---|---|---|---|
| I1 | T+0 | IdP risky sign-in for a cloud admin from new country, MFA satisfied | Session token theft hypothesis; revoke + reset |
| I2 | T+1h | Cloud audit log: new access keys and a new federated identity provider added | Scope; disable keys; check persistence; who can approve emergency changes |
| I3 | T+4h | Storage bucket with customer data made public, then reverted | Data access determination; log availability; legal engagement |
| I4 | T+8h | Cloud provider abuse team reports crypto-mining in your account | Cost containment; quarantine workloads |
| I5 | T+24h | Customer asks if they are affected (contractual notification clause) | Contract review; customer comms |

## 4. Insider data theft
| Inject | Sim time | Content | Expected decisions |
|---|---|---|---|
| I1 | T+0 | DLP: large upload of design files to personal cloud storage by an engineer | HR/legal involvement before confronting; preserve evidence |
| I2 | T+1d | HR: the engineer resigned yesterday, joining a competitor | Access removal timing; legal hold |
| I3 | T+2d | Manager wants to "just ask him"; IT wants to wipe the laptop | Chain of custody; need-to-know; who decides |
| I4 | T+5d | Evidence of USB copies weeks earlier | Scope; legal options; regulator if personal data |

## 5. Third-party / SaaS compromise
| Inject | Sim time | Content | Expected decisions |
|---|---|---|---|
| I1 | T+0 | Major SaaS vendor public advisory: breach, API tokens possibly exposed | Inventory of integrations; token rotation priority |
| I2 | T+4h | Logs show API calls from unknown IPs using your integration token | Revoke tokens; scope data accessed |
| I3 | T+1d | Vendor not answering; contract notification terms unclear | Vendor management escalation; legal |

## 6. DDoS with extortion
| Inject | Sim time | Content | Expected decisions |
|---|---|---|---|
| I1 | T+0 | Email threatens DDoS unless paid; small demo attack hits website | Engage DDoS provider/ISP; do not pay policy |
| I2 | T+1d | Large attack, checkout unavailable during peak sales | Mitigation mode; business continuity; customer comms |
| I3 | T+1d | Attack shifts to API and DNS | Escalation with providers; rate limits; status page |

## Default objectives per scenario
- Ransomware: declare and staff the incident within the plan's time; decide containment scope with the right authority; start regulatory/insurer clocks; decide on recovery priorities; follow the ransom policy.
- BEC: initiate bank recall within the plan time; contain identity fully; notify affected parties.
- Cloud: cut all attacker access paths together; determine data access from logs; involve legal for contracts.
- Insider: preserve evidence lawfully; coordinate HR/legal/security; need-to-know.
- Third party: inventory dependencies fast; rotate secrets; enforce contract terms.
- DDoS: provider escalation path works; comms with customers; no-payment policy applied.
