# Cloud posture dashboard: panel catalog

Audience: **E** account owners/engineering, **O** cloud security team, **C** CISO. ≤ 12 panels per view.

| ID | Question | Metric definition | Viz | Thresholds / target | Drill-down | Aud. |
|---|---|---|---|---|---|---|
| CP-01 | Do we have realistic attack paths open? | resources with ≥ 2 toxic factors incl. exposure | stat + sparkline | 0 good; >3 bad | CP-12 | O C |
| CP-02 | Is sensitive data public? | storage (S3, Blob, GCS) public AND `data_class` in (confidential, restricted, pii) | stat | ≥1 bad | resource list | O C |
| CP-03 | Are admin ports open to the internet? | SG/NSG/VPC firewall rules allowing 0.0.0.0/0 or ::/0 to 22, 3389, 1433, 3306, 5432, 27017, 6379, 9200 | stat by env | any prod bad | rule list | E O |
| CP-04 | Is posture improving? | passed / evaluated checks, per provider, daily | timeseries + target | ≥90% good | provider → accounts | O C |
| CP-05 | Which accounts are worst? | per account: toxic, critical open, critical overdue, score, n checks | table sorted toxic desc | per column | account → CP filtered | E O |
| CP-06 | Are owners meeting SLA? | criticals resolved within SLA / resolved | stat + trend | ≥95% good | owner table | E O C |
| CP-07 | How fast are criticals resolved? | median and P90 time-to-resolve | stat pair | median ≤7 d | per owner | O |
| CP-08 | What is publicly exposed overall? | public storage, public IPs on VMs, public DB endpoints, public functions w/o auth, by type | bar | trend down | type → list | O |
| CP-09 | Which control families fail most? | open findings by control family (IAM, logging, encryption, network, storage) | stacked bar by severity | none | family → rules | O E |
| CP-10 | Are new criticals outpacing fixes? | new vs resolved critical+high per day | timeseries | resolved ≥ new | day → list | O C |
| CP-11 | Are pipelines bypassed? | changes to IaC-managed resources by non-pipeline principals | bar by account + table | 0 in prod | CP-14 | O E |
| CP-12 | Which toxic combinations need action? | table: resource (O only), account, owner, factors, severity, age | table | row severity | → `cspm-findings-triage` | O |
| CP-13 | Is everything connected and tagged? | accounts connected / total; % resources with owner tag | stat pair | 100% / ≥95% | unconnected list | O |
| CP-14 | Who changed what outside IaC? | drift events: time, principal, action, resource, account | table | — | event → `cloud-incident-investigation` | O |
| CP-15 | How are findings split by provider? | open critical+high by provider (≤ 3–5 parts) | donut (the one allowed) | — | provider filter | C |

## Suggested views
- **Account owner scorecard:** CP-03, CP-05 (filtered), CP-06, CP-09, CP-11.
- **Cloud security operations:** CP-01, CP-02, CP-03, CP-04, CP-05, CP-07, CP-08, CP-10, CP-12, CP-13, CP-14.
- **CISO:** CP-01, CP-02, CP-04, CP-06, CP-10, CP-15 with plain-language annotations.

## Annotation examples
- CP-01: "Resources an attacker could reach and abuse right now. Target is zero."
- CP-04: "Share of benchmark checks passing (benchmark: CIS AWS Foundations v3; n = checks evaluated)."
- CP-11: "Changes made by hand in production bypass review and will be overwritten or forgotten."

## Native sources for toxic combinations
Wiz Issues (Security Graph), Prisma Cloud attack paths, Defender for Cloud attack paths / Cloud Security Explorer,
Orca attack paths, AWS Security Hub + Inspector + Macie correlation, Google SCC attack exposure scores. Prefer these
over a computed join; record the source in `details.toxic_method`.
