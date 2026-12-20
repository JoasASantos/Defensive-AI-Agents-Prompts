# Facts sheet and clock tracker templates

## Facts sheet (copy, fill, version every update)
```
BREACH ASSESSMENT FACTS SHEET — v<N>
Incident: <IR id>            Prepared: <UTC timestamp>          Prepared by: <agent/analyst>
Distribution: <restricted list set by Legal>
Marking: <as instructed by counsel>
PRELIMINARY, FOR COUNSEL REVIEW. VERIFY WITH COUNSEL. NOT A LEGAL DETERMINATION.

1. Summary (3–5 sentences, facts only)

2. Key timestamps (UTC)
   | Event | Timestamp | Source / evidence ref | Confidence |
   | First malicious activity (earliest evidence) | | | |
   | First detection (alert) | | | |
   | First human triage | | | |
   | Personal/regulated data first considered possibly affected | | | |
   | Legal / Privacy / DPO informed | | | |
   | Containment achieved | | | |
   | Materiality / major-incident classification decision (if any) | | | |

3. Organization roles
   | Data set | Legal entity | Role (controller/processor/CE/BA/financial entity/NIS2 entity) | Basis |

4. Systems and data scope
   | System | Data categories | Individuals (exact / min–max / unknown) | Jurisdictions | Encryption | Basis |

5. Exposure
   Classification: confirmed_exfiltration | confirmed_access | possible_access | unavailability_only | integrity_only | no_evidence_of_access
   Evidence: <refs>
   Log gaps: <sources, periods>
   Attacker claims (unverified): <ransom note / leak-site claims, recorded as claims>

6. Harm indicators / mitigating factors

7. Regimes possibly in scope (triage labels for counsel)
   | Regime | Status | Trigger facts | Our facts | Indicative clock | Recipient | Open questions |

8. Contractual and insurance duties
   | Counterparty / insurer | Clause | Clock | Deadline (UTC) | Owner |

9. Open questions (owner, due)

10. What would change this assessment

11. Counsel decisions recorded (filled only by counsel / IC)
   | Decision | By | At | Notes |

12. Version history
```

## Clock tracker
Compute from **each** candidate awareness timestamp; counsel picks the operative one.
```
| Regime | Start event | Start (UTC) | Clock | Earliest deadline (UTC) | Authority local time | Status | Owner |
|---|---|---|---|---|---|---|---|
| GDPR Art. 33 | awareness candidate A | 2026-12-18T09:40Z | 72 h | 2026-12-21T09:40Z | 10:40 CET | urgent | DPO |
```
Business-day clocks (LGPD, SEC 8-K): skip weekends and the relevant public holidays; note the calendar used
and ask counsel to confirm. Mark any deadline within 24 h as `urgent` and any already passed as `overdue`
(report it, never hide it).
