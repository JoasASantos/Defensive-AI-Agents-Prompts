# Source Reliability and Information Credibility

Rate the **source** (who) and the **information** (what) separately: a reliable source can relay an
unconfirmed claim, and an unknown source can publish something you can verify. Notation: `B2`.

## Admiralty / NATO System
### Source reliability
| Code | Meaning | Typical CTI examples |
|---|---|---|
| A | Completely reliable | Your own validated telemetry and incident findings |
| B | Usually reliable | Established vendor/CERT/government research with technical evidence and a track record |
| C | Fairly reliable | Smaller vendors, ISAC member submissions, reputable journalists citing primary sources |
| D | Not usually reliable | Aggregators, blogs without evidence, social posts by unknown researchers |
| E | Unreliable | Sources with history of errors or agenda (actor self-claims on leak sites belong here for attribution claims) |
| F | Reliability cannot be judged | New or anonymous source |

### Information credibility
| Code | Meaning |
|---|---|
| 1 | Confirmed by other independent sources |
| 2 | Probably true (consistent, not yet confirmed) |
| 3 | Possibly true (reasonably logical, some agreement) |
| 4 | Doubtful (possible but not logical, no corroboration) |
| 5 | Improbable (contradicted by other information) |
| 6 | Truth cannot be judged |

## Source tiers for actor profiles
1. **Primary technical**: incident-response reports, malware analysis, government advisories with technical detail.
2. **Primary official**: government attributions, indictments, sanctions notices.
3. **Secondary analytic**: vendor threat landscape reports, ATT&CK group pages (curated, cited).
4. **Tertiary**: news, aggregators, wikis, social media. Use only to find primary sources.

## Rules
- Cite the original, not the re-post. If only derivative coverage exists, rate credibility no better than 3.
- Two vendor reports derived from the same incident data are **not independent**.
- Leak-site and actor self-claims: usable for "claimed victims" with label `actor claim`, never as confirmation.
- Record both the publication date and the activity period described.
- When the source uses estimative language ("likely", "we assess with moderate confidence"), carry it
  forward verbatim; do not strengthen it.

## ICD 203 analytic standards (summary)
Properly describe source quality; express and explain uncertainty; distinguish intelligence from
assumptions and judgments; incorporate alternative analysis; be relevant; use clear logical argumentation;
explain change or consistency of judgments; make accurate judgments; use effective visuals where useful.
