# Report templates

All products: UTC dates, `[S#]` source tags on every factual sentence, facts separated from assessment,
TLP marking at top and bottom.

## 1. PIR register

| ID | Question | Stakeholder | Owner | Priority | Cadence | SIRs | Collection status | Review by |
|---|---|---|---|---|---|---|---|---|
| PIR-1 | … | CISO | … | 1 | weekly | 1.1, 1.2, 1.3 | covered / partial / no_collection | 2027-06-30 |

## 2. Weekly threat brief

```
TLP:<level>   Weekly Threat Brief — <Org> — week of <YYYY-MM-DD> to <YYYY-MM-DD> (UTC)
Prepared: <UTC timestamp> by <analyst/agent>   Sources reviewed: <n>   Items kept: <n>

BLUF
- <1–3 bullets: the most important things leadership must know and decide this week>

1. <Item title>  [PIR-x]  Relevance <score>  Exposure: <confirmed | not present | unverified>
   What happened: <facts> [S1][S3]
   So what for us: <assessment with estimative language and confidence>
   Action: <recommendation> — owner <team> — due <date>

2. …

PIR coverage this week
| PIR | Answered by items | Gaps / collection requests |

Actions tracker (carried over and new)
| Action | Owner | Due | Status |

Collection requests (questions we could not answer from retrieved sources)
- …

Sources
[S1] <Publisher> — "<Title>" — <URL or internal ref> — published <YYYY-MM-DD> — retrieved <YYYY-MM-DD> — grade <B2> — <TLP>
...
TLP:<level>
```

If no sources were retrieved: replace items with "No sources were retrieved for this period; this brief
contains no external intelligence." and list collection requests.

## 3. Flash alert

```
TLP:<level>  FLASH — <short title> — <UTC timestamp>  Severity: <high|critical>
Trigger: <flash criterion met>
What we know (sourced): <facts> [S#]
What we don't know: <open questions>
Our exposure: <result of asset/vuln check with evidence ref, or "unverified — check in progress">
Recommended immediate actions (each needs owner approval if state-changing):
  1. <action> — tier <R/C/D> — owner
Next update: <UTC time>   Contact: <channel>
Sources: [S1] …
```

## 4. Coverage review

| PIR | Products this period | Sources used | Stakeholder feedback | SIRs with no collection | Recommendation |

## 5. Estimative language (ICD 203-aligned)

| Term | Approximate probability |
|---|---|
| almost no chance / remote | 1–5% |
| very unlikely / highly improbable | 5–20% |
| unlikely / improbable | 20–45% |
| roughly even chance | 45–55% |
| likely / probable | 55–80% |
| very likely / highly probable | 80–95% |
| almost certain(ly) / nearly certain | 95–99% |

Confidence (`high/medium/low`) is about the evidence quality, not the probability. State both.
