# Executive Security Dashboard: KPI/KRI Catalog

Choose ≤ 8 for a board, ≤ 12 for a CISO view. Each needs a numerator, a denominator with a named source,
an owner and a target.

## By NIST CSF 2.0 function

| CSF | Panel id | Plain-language question | Metric (num / den) | Viz | Source |
|---|---|---|---|---|---|
| GV | `top_risks` | What are our biggest risks and are they being treated on time? | top 5 risks: residual rating, trend, due date | table with arrows | Risk register |
| GV | `overdue_treatments` | Are we late on agreed risk actions? | overdue treatments / open treatments | stat + delta | Risk register |
| ID | `asset_inventory_coverage` | Do we know what we own? | assets in CMDB with owner / assets discovered (EDR ∪ cloud ∪ scanner) | gauge | CMDB, EDR, cloud inventory |
| ID | `kev_internet_exposure` | Are known-exploited weaknesses open on internet-facing systems? | internet-facing assets with open CISA KEV past due | stat (0 = good) | Scanner + KEV |
| ID | `critical_patch_sla` | Do we fix critical weaknesses on time? | criticals closed within SLA / criticals due in period | bullet chart vs target | Scanner |
| PR | `mfa_coverage` | Is everyone using strong sign-in? | users with MFA enforced / active users (and privileged separately) | two bullets | IdP |
| PR | `edr_coverage` | Are all computers and servers protected? | healthy EDR (seen < 7 d) / in-scope assets | gauge | EDR + CMDB |
| PR | `privileged_accounts_trend` | Is the number of all-powerful accounts under control? | privileged accounts count, trend | line with target | IdP/PAM |
| PR | `phish_sim_report_rate` | Do staff report suspicious email? | reported / delivered simulations | line | Awareness platform |
| DE | `crown_jewel_logging` | Would we see an attack on critical systems? | crown jewels sending logs in last 24 h / crown jewels | gauge | SIEM + CMDB |
| DE | `attack_coverage` | Can we detect the techniques used against our sector? | priority techniques with tested detection / priority techniques | bar | `threat-detection-dashboard` |
| RS | `incidents_by_impact` | How many incidents hurt the business, and is it improving? | incidents by impact level per month | stacked bar (impact colors) | Case tool |
| RS | `time_to_contain` | How fast do we stop serious incidents? | median and P90 hours to contain, P1/P2 | bar + target line | Case tool |
| RC | `restore_tested` | Could we recover critical systems? | crown jewels with successful restore test in 90 d / crown jewels | gauge | Backup reports |
| RC | `cloud_posture_trend` | Is our cloud configuration getting safer? | CSPM score or critical findings open, trend | line | CSPM |

Impact colors (incidents_by_impact): Material `#7F1D1D`, Significant `#DC2626`, Limited `#F59E0B`; with labels.

## Annotation pattern (one or two sentences, ≤ 35 words)
`<value> (<n/denominator>). <direction> from <previous> last <period>. <why, in business terms>. <ask or owner + date>.`

Examples:
- "MFA covers 99.2% of staff (n=8,410) and 100% of administrators. Unchanged. No action needed."
- "Two internet-facing systems carry known-exploited weaknesses past due. Risk: ransomware entry. Decision
  needed: approve weekend maintenance window (owner: Infrastructure, 15 Feb)."

## Words to avoid on a board view
Alerts, EPS, IOCs, TTPs, SIEM/EDR product names, CVE IDs, "blocked 2 million attacks". Translate:
"endpoint security", "known-exploited weakness", "security monitoring".
