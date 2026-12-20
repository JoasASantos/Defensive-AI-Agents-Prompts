# Threat Actor Profile Template and PIR Examples

Fill every field. Use `Unknown — no reliable source found` rather than guessing. Every row cites a source
ID from the Sources table and a date.

```markdown
# Threat Actor Profile — <primary name> (ATT&CK <Gxxxx | none>)
Version: <n> | Created: <date> | Updated: <date> | Review by: <date> | TLP:<CLEAR|GREEN|AMBER|AMBER+STRICT|RED>
Analyst: <name/team> | Overall analytic confidence: <high|moderate|low>

## BLUF
- Relevance tier: <1|2|3> because <sector/geo/tech overlap in one sentence>.
- Most likely way they would reach us: <vector> (<source>).
- Top defensive asks: 1) ... 2) ... 3) ...

## Identity and aliases
| Name | Naming org | Relationship to primary | Source | As of |
|---|---|---|---|---|

## Attribution and motivation
| Claim | Who claims it | Confidence (ICD 203 + analytic) | Source | Date |
|---|---|---|---|---|
Motivation: espionage | financial | hacktivism | destruction | dual (source each)

## Targeting
| Dimension | Values | Period | Source |
|---|---|---|---|
| Sectors | | | |
| Regions | | | |
| Victim profile (size, roles targeted) | | | |

## Initial access and exploited vulnerabilities
| Vector / CVE | Technique | First reported | Last reported | Present in our env? | Source |
|---|---|---|---|---|---|

## TTPs (ATT&CK)
| Tactic | Technique | Procedure (short) | Last observed | Confidence | Source |
|---|---|---|---|---|---|

## Tooling and malware
| Name | Type (malware / tool / LOLBin / RMM) | Shared with other actors? | Notes | Source |
|---|---|---|---|---|

## Infrastructure patterns (behavioral, not IOC lists)
Registration patterns, hosting preferences, use of compromised routers/residential proxies, C2 protocols.
(Short-lived IOCs belong in the TI platform via `cti-to-detection`, not in the profile.)

## Recent campaigns (date-ordered)
| Period | Name / description | Targets | Notable TTPs | Source |
|---|---|---|---|---|

## What it means for our defenses
| Ask | Type (detection / hunt / patch / hardening / purple-team) | Owner | Priority | Hand-off skill |
|---|---|---|---|---|

## PIRs addressed
| PIR | Answer so far | Confidence | Gap |
|---|---|---|---|

## Intelligence gaps
- ...

## Sources
| ID | Publisher | Title | Pub. date | Activity period | Admiralty | URL |
|---|---|---|---|---|---|---|

## Changelog
| Date | Change | Analyst |
|---|---|---|
```

## PIR examples (adapt to the org profile)
Good PIRs are answerable, time-bound and tied to a decision.

1. Which threat actors have exploited the edge/remote-access products we operate (<list>) in the last 12
   months, and how quickly after disclosure? *(Decision: patch SLAs for edge devices.)*
2. Which ransomware operations and affiliates target <sector> in <region>, and what initial access and
   exfiltration methods do they use? *(Decision: detection and backup hardening priorities.)*
3. Which actors target our identity provider / SaaS tenant via token theft, MFA fatigue or OAuth abuse?
   *(Decision: conditional access and token protection roadmap.)*
4. Are any actors targeting our suppliers or managed service providers? *(Decision: third-party access controls.)*
5. Which actors seek the data we hold (<IP / PII / payment / OT process data>)? *(Decision: DLP and segmentation.)*
6. Is there chatter about our brand, domains or executives (look-alike domains, leaked credentials)?
   *(Decision: takedown and credential reset routines.)*

## Actor selection scoring sheet
| Actor | Sector (0–3) | Geo (0–3) | Tech/CVE overlap (0–3) | Recency (0–2) | Capability vs. us (0–2) | Total | Sources |
|---|---|---|---|---|---|---|---|
Tier 1 ≥ 10, Tier 2 6–9, Tier 3 ≤ 5 (tune locally; record the thresholds used).
