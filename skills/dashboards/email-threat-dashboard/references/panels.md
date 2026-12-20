# Email Threat Dashboard: Panel Catalog

Each panel answers one question and names who acts on it. Unless noted otherwise, counts are distinct
network message IDs. "Confirmed malicious" means the gateway verdict was high-confidence phish, malware or
BEC, or a SOC case closed as `true_positive`.

| # | Panel id | Question | Metric definition | Viz | Thresholds (default) | Drill-down | Owner |
|---|---|---|---|---|---|---|---|
| P1 | `malicious_delivered` | How much confirmed-malicious mail reached inboxes? | Confirmed malicious with delivery location = inbox, at any point | stat + delta | trend only; bad if +50 % vs previous | P11 | Messaging |
| P2 | `detection_funnel` | Where do we stop email threats? | Stages: blocked pre-delivery → delivered → removed post-delivery (auto/ZAP vs SOC) → user-reported → still in mailbox | horizontal bar (stages, zero-based, labeled n) | still-in-mailbox > 0 = bad | per stage | SOC lead |
| P3 | `time_to_purge` | How long does malicious mail sit in mailboxes? | Per confirmed cluster: last purge − first delivery (min); median and P90 | stat (P90) + timeseries weekly | P90 > 60 warn, > 240 bad | cluster list | SOC |
| P4 | `time_to_report` | How fast do users report? | First user report − delivery (min) per cluster; median and P90 | stat + histogram | median > 15 warn, > 60 bad | cluster list | Awareness |
| P5 | `report_vs_click_rate` | Do users report more than they click? | Report rate = reporters ÷ delivered recipients; click rate = clickers ÷ delivered recipients (real phish; simulations separate) | timeseries, 2 lines, with n | report < 30 % warn; click > 3 % warn, > 8 % bad | by department | Awareness |
| P6 | `threat_type_trend` | Which threat types are rising? | Weekly count by threat type (phish, malware, BEC/impersonation, spam-reported) | stacked bar (zero-based, severity colors) | annotation on +50 % | type filter | SOC lead |
| P7 | `top_targeted_users` | Who are our Very Attacked People? | Top 20 recipients by weighted count (malware/BEC ×2) of confirmed malicious, 30 d; role from `user.lookup` | table (pseudonymized on broad views) | flag finance/exec/admin | per-user messages (SOC only) | SOC / IAM |
| P8 | `attachment_types` | Which attachment types carry malware? | Confirmed malicious by file extension/true type (html, svg, iso/img, one, lnk, zip/7z with password, docm/xlsm, pdf w/ link) | bar (sorted) | n/a | hash list (defanged) | Messaging |
| P9 | `dmarc_pass_rate` | Do our domains authenticate correctly? | Per `header_from` owned domain: dmarc=pass ÷ total (RUA), split known vs unknown sources | bar per domain + table | < 98 % warn, < 95 % bad | P12 | Messaging |
| P10 | `dmarc_policy_status` | Are all owned domains at p=reject? | Count of owned domains by published policy (reject / quarantine / none / missing), parked domains included | donut (≤ 4 parts) or bar | any none/missing = bad | domain list | Messaging |
| P11 | `unpurged_confirmed` | Which confirmed malicious messages are still delivered? | Clusters with remaining mailbox copies > 0: sender (defanged), subject hash, recipients count, first delivery, case | table | any row = bad | case / `phishing-triage` | SOC |
| P12 | `dmarc_unknown_sources` | Who is sending as our domain without authentication? | RUA rows with dmarc=fail, grouped by source IP/ASN and header_from | table | volume > 100/day warn | IP context | Messaging |

Optional (CISO): `bec_to_finance`, which counts BEC/impersonation delivered to finance, exec or payroll recipients (any = bad).

## Metric notes
- **Clusters.** Group messages by the gateway campaign ID, or failing that by (sender domain, subject hash,
  primary URL domain) within 24 h. Purge and report times are measured per cluster, which keeps one mass
  campaign from looking like 1,000 fast purges.
- **Delivered recipients** is the denominator for report and click rates. Exclude recipients whose
  copy was ZAP-removed before first open when that data exists, and say whether that exclusion was applied.
- **Simulations.** Exclude by simulation vendor header, sending IP or campaign tag. Show them on a separate
  awareness tab.
- **Clicks.** Count only clicks that were allowed or warned-and-proceeded as "clicks". Blocked clicks get
  their own series. Sandbox and link-scanner prefetch clicks (security vendor IPs, very fast clicks) are not user clicks.
- **DMARC.** Parse RUA XML (`record/row/source_ip`, `policy_evaluated/disposition|dkim|spf`,
  `identifiers/header_from`, `count`). A pass needs SPF or DKIM to *align* with `header_from`, not just pass.
  Forwarders and mailing lists cause legitimate failures. ARC helps; annotate this on the panel.
- **Durations** use median and P90, never the mean.

## Layout
```
Row 1  [P1 Malicious delivered] [P3 Purge P90] [P4 Report median] [P5 Report%/Click%] [BEC→finance] [P10 Not at reject]
Row 2  [P2 Detection funnel ..................] [P6 Threat types weekly ...........]
Row 3  [P8 Attachment types ..] [P9 DMARC pass by domain ..] [P5 by department ..]
Row 4  [P11 Unpurged confirmed ..............] [P7 VAP (pseudonymized) ..] [P12 DMARC unknown sources]
```
