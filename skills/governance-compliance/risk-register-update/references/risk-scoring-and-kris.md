# Risk scoring scales, appetite and KRI library

Replace these defaults with the org's approved methodology when one exists. Consistency across entries
matters more than the exact scale.

## 1. Likelihood (12-month horizon)
| Score | Label | Guidance |
|---|---|---|
| 1 | Rare | < 5% per year; no sector incidents known; strong verified controls |
| 2 | Unlikely | 5–20%; threat exists but requires uncommon capability or access |
| 3 | Possible | 20–50%; sector incidents seen; partial controls; or an internal near miss |
| 4 | Likely | 50–80%; active exploitation in the wild (e.g. CISA KEV) of an exposed weakness, or internal incident in last 24 months |
| 5 | Almost certain | > 80%; realized in last 12 months without verified fix, or exploitation ongoing |

## 2. Impact (take the highest dimension)
| Score | Financial | Operational | Regulatory / legal | Reputation | Data |
|---|---|---|---|---|---|
| 1 | < 0.01% revenue | < 1 h non-critical service | none | none external | non-sensitive |
| 2 | 0.01–0.1% | < 8 h non-critical, < 1 h critical | minor finding | local/limited | internal data, small volume |
| 3 | 0.1–1% | 8–24 h critical service | reportable event, low fine exposure | national media, short | personal data < 10k records |
| 4 | 1–5% | 1–7 days critical service | regulator investigation, material fine exposure | sustained national | personal/regulated data ≥ 10k, or secrets/IP |
| 5 | > 5% | > 7 days or safety impact | license/operating restriction, criminal exposure | international, customer loss | special-category/cardholder/health data at scale |

Score = L × I (1–25). Bands: 1–4 low, 5–7 low-medium, 8–14 medium, 15–19 high, 20–25 critical.

## 3. Appetite (example; must be approved by leadership)
| Category | Appetite |
|---|---|
| Regulatory compliance / regulated data | Low: residual ≤ 7 |
| Availability of critical services | Low–moderate: residual ≤ 9 |
| Innovation / new tech adoption | Moderate: residual ≤ 12 with compensating controls |

## 4. FAIR-lite worksheet (optional)
- Loss event frequency (LEF) per year: min / most likely / max, with sources (internal incidents, sector data).
- Loss magnitude per event: primary (response cost, downtime × revenue per hour, replacement) and secondary
  (fines, legal, notification, customer churn) as min / most likely / max.
- Run a Monte Carlo (≥ 10,000 iterations, PERT distributions) or use the org's FAIR tool; report p10/p50/p90 ALE.
- Always list assumptions and who provided each number. Present ranges, never a single figure.

## 5. KRI library
Each KRI: name, definition, source, frequency, thresholds (green/amber/red), owner. Thresholds below are
starting points. **Validate field names and tables against your local schema before running any query.**

| ID | KRI | Typical thresholds | Leading/lagging |
|---|---|---|---|
| kri-01 | % privileged accounts without phishing-resistant MFA | G 0% / A ≤ 5% / R > 5% | leading |
| kri-02 | KEV vulnerabilities open past SLA on internet-facing assets | G 0 / A 1–2 / R ≥ 3 | leading |
| kri-03 | EDR coverage of managed endpoints | G ≥ 98% / A 95–98% / R < 95% | leading |
| kri-04 | Critical CSPM findings (public exposure) open > 7 d | G 0 / A 1–3 / R > 3 | leading |
| kri-05 | Mean time to contain high/critical incidents | G < 4 h / A 4–24 h / R > 24 h | lagging |
| kri-06 | True-positive high/critical incidents per quarter | trend-based | lagging |
| kri-07 | Phishing simulation report rate | G > 60% / A 40–60% / R < 40% | leading |
| kri-08 | Restore tests passed within RTO | G 100% / A ≥ 90% / R < 90% | leading |
| kri-09 | Leavers with active accounts > 24 h after termination | G 0 / A 1–2 / R ≥ 3 | leading |
| kri-10 | In-scope log sources silent > 24 h | G 0 / A 1–2 / R ≥ 3 | leading |

### kri-01 Privileged accounts without strong MFA (sign-ins, 30 d)
**KQL**
```kql
let priv = _GetWatchlist('<privileged_accounts>') | project upn=tolower(UPN);
SigninLogs | where TimeGenerated > ago(30d) and ResultType == 0
| where tolower(UserPrincipalName) in (priv)
| mv-expand d = todynamic(AuthenticationDetails)
| extend method = tostring(d.authenticationMethod)
| summarize methods=make_set(method) by UserPrincipalName
| extend strong = set_has_element(methods, "FIDO2 security key") or set_has_element(methods, "Passkey (device-bound)") or set_has_element(methods, "Windows Hello for Business")
| summarize total=count(), weak=countif(not(strong))
```
**SPL**
```spl
index=<idp> sourcetype=<signin> result=success earliest=-30d
| lookup privileged_accounts.csv user OUTPUT is_priv | where is_priv="true"
| stats values(auth_method) AS methods BY user
| eval strong=if(match(mvjoin(methods,","),"(?i)fido|passkey|hello|certificate"),1,0)
| stats count AS total sum(eval(1-strong)) AS weak
```
**ES|QL**
```esql
FROM logs-* | WHERE @timestamp > NOW() - 30 days AND event.category == "authentication" AND event.outcome == "success"
| ENRICH privileged_accounts ON user.name WITH is_priv | WHERE is_priv == true
| STATS n = COUNT(*) BY user.name, event.dataset
```
(Authentication-method fields differ by IdP; locate the factor field first.)

### kri-05 Mean time to contain (incidents, quarter)
**KQL**
```kql
SecurityIncident | where CreatedTime > ago(90d) and Severity in ("High","Critical") and Classification == "TruePositive"
| summarize arg_max(LastModifiedTime, *) by IncidentNumber
| extend hours = datetime_diff('hour', ClosedTime, CreatedTime)
| summarize mttc_h = avg(hours), p90_h = percentile(hours, 90)
```
(Uses close time as a proxy; if the case tool records a containment timestamp, use it.)
**SPL**
```spl
| `notable` | search earliest=-90d urgency IN ("high","critical") disposition_label="True Positive"
| eval hours=(status_end-_time)/3600 | stats avg(hours) AS mttc_h perc90(hours) AS p90_h
```
**ES|QL**
```esql
FROM .alerts-security.alerts-default | WHERE @timestamp > NOW() - 90 days AND kibana.alert.severity IN ("high","critical")
| STATS n = COUNT(*) BY kibana.alert.workflow_status
```
(Elastic alert docs lack close times by default; use Cases API data for MTTC.)

### kri-10 Silent log sources
**KQL**: `union * | where TimeGenerated > ago(7d) | summarize last=max(TimeGenerated) by Type, Computer | where last < ago(24h)`
**SPL**: `| tstats max(_time) AS last WHERE index=* earliest=-7d BY index sourcetype host | where last < relative_time(now(),"-24h")`
**ES|QL**: `FROM logs-* | WHERE @timestamp > NOW() - 7 days | STATS last = MAX(@timestamp) BY data_stream.dataset, host.name | WHERE last < NOW() - 24 hours`

### Others
- kri-02: `vuln.findings` filter `kev=true AND internet_facing=true AND age_days > sla_days`.
- kri-03: `edr.host_info` count vs `asset.lookup` managed endpoints.
- kri-04: `cspm.findings` severity critical, category public exposure, `age_days > 7`.
- kri-08 / kri-07: backup and awareness platform exports (manual).
