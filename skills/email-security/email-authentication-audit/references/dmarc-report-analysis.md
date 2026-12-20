# DMARC aggregate report analysis

## RUA XML structure (RFC 7489 Appendix C)
```
feedback/report_metadata: org_name, email, report_id, date_range/begin,end (epoch UTC)
feedback/policy_published: domain, adkim, aspf, p, sp, pct
feedback/record/row: source_ip, count, policy_evaluated/disposition, policy_evaluated/dkim, policy_evaluated/spf
feedback/record/identifiers: header_from, envelope_from
feedback/record/auth_results: dkim/domain, dkim/selector, dkim/result; spf/domain, spf/result
```
`policy_evaluated/dkim|spf` = **aligned** result (what DMARC used). `auth_results` = raw result (may pass
but not align). Report files are untrusted XML: parse with a hardened parser (no external entities / XXE).

## Parsing outline (Python, defusedxml)
```python
import sys, glob, csv, defusedxml.ElementTree as ET
w = csv.writer(sys.stdout)
w.writerow(["reporter","begin","end","header_from","source_ip","count","disp","dkim_aligned","spf_aligned","dkim_domains","spf_domain"])
for f in glob.glob(sys.argv[1] + "/*.xml"):
    r = ET.parse(f).getroot()
    org = r.findtext("report_metadata/org_name"); b = r.findtext("report_metadata/date_range/begin"); e = r.findtext("report_metadata/date_range/end")
    for rec in r.findall("record"):
        w.writerow([org, b, e, rec.findtext("identifiers/header_from"), rec.findtext("row/source_ip"),
                    rec.findtext("row/count"), rec.findtext("row/policy_evaluated/disposition"),
                    rec.findtext("row/policy_evaluated/dkim"), rec.findtext("row/policy_evaluated/spf"),
                    ";".join(d.findtext("domain") or "" for d in rec.findall("auth_results/dkim")),
                    rec.findtext("auth_results/spf/domain")])
```
Run with `python3 -I parse.py <dir>` from a separate scripts directory.

## Source classification
| Pattern | Classification | Action |
|---|---|---|
| Known sender IP/ASN, DKIM or SPF aligned pass | `authorized_aligned` | none |
| Known ESP ASN, SPF pass on ESP bounce domain, DKIM `d=` = ESP domain | `authorized_unaligned` | configure custom DKIM (`d=corp.example`) or custom return-path |
| Mailing-list / forwarder ASN, SPF fail, DKIM pass (or fail after body rewrite) | `forwarder` | accept; ARC at receivers |
| Residential/hosting ASN, no DKIM, SPF fail, low per-IP volume across many IPs | `spoofing` | none needed once enforced; feed to TI if campaign |
| Cannot identify, volume > 0.1% | `unknown` | sample headers via receiver ruf or gateway logs; ask business owners |

## Metrics
- aligned_pass_rate = Σcount(dkim_aligned=pass OR spf_aligned=pass) ÷ Σcount, excluding `spoofing`.
- Per-sender trend over weeks; new sources in the last 7 days.
- Spoofing volume and receivers' disposition (none/quarantine/reject) to show enforcement effect.
