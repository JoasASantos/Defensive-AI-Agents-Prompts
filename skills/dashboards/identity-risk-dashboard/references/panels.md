# Identity risk dashboard: panel catalog

Audience: **A** ITDR/SOC analysts, **E** IAM engineering, **C** CISO. Section **H** hygiene (daily), **X** activity (15 m).

| ID | Sec | Question | Metric definition | Viz | Thresholds / target | Drill-down | Aud. |
|---|---|---|---|---|---|---|---|
| IR-01 | H | Does every admin have MFA? | enabled privileged humans with MFA / enabled privileged humans (show n/N) | stat | <100% bad | admins without MFA | E C |
| IR-02 | H | What share of all users has MFA? | enabled humans with MFA / enabled humans | stat + trend | ≥98% good | by department | E C |
| IR-03 | H | Are admins using phishing-resistant MFA? | privileged users with FIDO2/WHfB/CBA sign-in in 30 d / privileged with sign-ins | stat + trend | ≥95% good; <50% bad | user list | E C |
| IR-04 | H | Which MFA methods are used? | users by strongest method used in 30 d (≤ 5 parts) | donut (the one allowed) or bar | — | method → users | E |
| IR-05 | H | How much standing admin access exists? | active permanent assignments to privileged roles vs eligible (JIT) | stacked bar by role | standing GA ≤ 2 | role → members | E C |
| IR-06 | H | Which enabled accounts are dormant? | enabled, last sign-in ≥ 90 d, by user type | bar + stat | privileged dormant ≥1 bad | dormant list → `iam-access-review` | E |
| IR-07 | H | How many service accounts sign in interactively? | service accounts with interactive sign-ins in 30 d | stat | ≥1 warn | list | E A |
| IR-08 | X | How many risky sign-ins succeeded? | successful sign-ins by risk level (high/medium/low), daily | stacked bar / timeseries | high succeeded ≥1 warn, >5 bad | day → sign-ins | A |
| IR-09 | X | Who has impossible travel? | user pairs with speed > 900 km/h after exclusions, 7 d | table + count stat | any privileged bad | user → `identity-compromise-investigation` | A |
| IR-10 | X | Are MFA fatigue attacks happening? | users with ≥ 5 MFA denials/timeouts in 1 h (T1621) | stat + table | ≥1 warn | user → sign-ins | A |
| IR-11 | X | Is legacy auth still used? | successful sign-ins with legacy client apps (IMAP, POP, SMTP AUTH, EAS basic, other clients) | timeseries + top users | >0 warn; >100/7 d bad | app → users | E A |
| IR-12 | X | Was break-glass used? | any sign-in by break-glass account IDs | stat (critical color on ≥1) | any unplanned bad | sign-in detail | A C |
| IR-13 | X | Which apps got high-privilege consent? | consent grants with high-privilege scopes, 30 d, user vs admin consent | table | >0 unreviewed warn | app → audit | A E |
| IR-14 | X | Were privileged roles granted outside PIM/JIT? | role assignments in audit log not via PIM/approval | table + count | ≥1 bad | audit event | A E |
| IR-15 | X | Is password spraying hitting us? | distinct users with failed sign-ins per source IP > 20 in 1 h (T1110.003) | timeseries + top IPs | trend | IP → events | A |
| IR-16 | H | Are guests under control? | enabled guests, guests dormant ≥ 90 d, guests with privileged roles | stat trio | guest privileged ≥1 bad | list | E |

## Suggested views
- **ITDR / SOC operations (7 d, 15 m):** IR-08, IR-09, IR-10, IR-11, IR-12, IR-13, IR-14, IR-15.
- **IAM engineering (hygiene):** IR-01, IR-02, IR-03, IR-04, IR-05, IR-06, IR-07, IR-11, IR-16.
- **CISO:** IR-01, IR-02, IR-03, IR-05, IR-08 (trend only), IR-12, with plain-language annotations; no user lists.

## Annotation examples
- IR-03: "Phishing-resistant MFA stops adversary-in-the-middle phishing kits; push and SMS do not."
- IR-11: "Legacy protocols skip MFA entirely. Each user here is a password-only door."
- IR-12: "Emergency accounts should almost never be used. Every use must match a ticket."

## Known false positives
- Impossible travel: corporate VPN/SASE egress (Zscaler, Netskope, Prisma Access), mobile carrier NAT, IPv6 geolocation
  errors, cloud-hosted VDI. Maintain an exclusion list and show it on the panel.
- Legacy auth: printers/scanners using SMTP AUTH, old MDM. Tag them; still count them.
- Dormant: seasonal staff, long leave, break-glass accounts (exclude by ID and show separately).
