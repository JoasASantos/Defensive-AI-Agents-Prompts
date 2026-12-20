# Control → evidence matrix

Crosswalk IDs below are given at the level we are confident about. **Always confirm against the official
framework text and the org's Statement of Applicability / control matrix before submitting.** When a mapping
is uncertain, describe the requirement in words and mark the ID `unverified`.

Abbreviations: ISO = ISO/IEC 27001:2022 Annex A; SOC2 = AICPA 2017 TSC; PCI = PCI DSS v4.0 principal
requirement; CSF = NIST CSF 2.0 category; CIS = CIS Controls v8 control number.

## 1. Control areas

| Control area | ISO | SOC2 | PCI | CSF | CIS | Design evidence | Operating evidence | Capability |
|---|---|---|---|---|---|---|---|---|
| MFA / strong authentication | 8.5 | CC6.1 | Req 8 (8.4) | PR.AA | 6 | Conditional access / sign-on policy export, scoped to all admins and remote access | Sign-in logs for period: count of privileged or remote sign-ins without MFA (target 0) | `idp.signin_logs`, `idp.audit_logs` |
| Privileged access | 8.2 | CC6.1, CC6.3 | Req 7, Req 8 | PR.AA | 5, 6 | Role definitions, PAM config, list of privileged roles | Privileged membership snapshot + changes in period with tickets; periodic review sign-off | `idp.list_privileged`, `idp.audit_logs`, `case.search` |
| Joiner / mover / leaver | 5.18 | CC6.2, CC6.3 | Req 8 | PR.AA | 5 | Provisioning procedure, HR→IdP integration | HR terminations vs account disable time (population), mover role changes | `idp.audit_logs`, `user.lookup` |
| Access reviews | 5.18 | CC6.2, CC6.3 | Req 7 | PR.AA | 6 | Review procedure and frequency | Review campaigns with reviewer, date, decisions, removals executed | `case.get` (from `iam-access-review`) |
| Malware protection / EDR | 8.7 | CC6.8 | Req 5 | DE.CM | 10 | EDR policy export (prevention on, tamper protection on) | Coverage: EDR hosts vs CMDB; sensor health; detections handled | `edr.host_info`, `asset.lookup` |
| Vulnerability management | 8.8 | CC7.1 | Req 6 (6.3), Req 11 (11.3) | ID.RA | 7 | Scan policy, SLA by severity | Scan cadence over period, coverage, remediation within SLA, exceptions | `vuln.findings` |
| Secure configuration | 8.9 | CC7.1 | Req 2 | PR.PS | 4 | Baselines (CIS Benchmarks), IaC policies | CSPM pass rate over period, drift findings with tickets | `cspm.findings`, `cloud.inventory` |
| Logging | 8.15 | CC7.2 | Req 10 | DE.CM | 8 | Log policy, retention config | Source inventory vs in-scope systems; retention proof; silent-source tickets | `siem.search` |
| Monitoring and alert review | 8.16 | CC7.2, CC7.3 | Req 10 (10.4) | DE.CM, DE.AE | 8, 13 | Rule inventory, triage SOP | Alerts in period, % triaged within SLA, case closure notes | `siem.list_rules`, `case.search` |
| Incident response | 5.24–5.28 | CC7.3, CC7.4, CC7.5 | Req 12 (12.10) | RS.MA, RS.AN, RS.CO, RS.MI | 17 | IR plan, roles, contact list | Incident tickets with timeline, post-incident reviews, tabletop records | `case.search`, `case.get` |
| Network security | 8.20 | CC6.6 | Req 1 | PR.IR | 12, 13 | Segmentation design, rulebase | Rule review sign-off, any-any rules list, change tickets | `fw.get_rules`, `case.search` |
| Web application protection | 8.26 / 8.28 (verify) | CC6.6 | Req 6 (6.4) | PR.PS | 16 | WAF policy in block mode for public apps | WAF events, rule change history | `waf.rules`, `waf.events` |
| Cryptography / encryption | 8.24 | CC6.1, CC6.7 | Req 3, Req 4 | PR.DS | 3 | Encryption standards, KMS config | Storage encryption state for in-scope resources, TLS config scans | `cloud.inventory`, `cspm.findings` |
| Data leakage prevention | 8.12 | CC6.7 | (n/a, verify) | PR.DS | 3 | DLP policy definitions and mode | DLP incidents handled in period | `dlp.policies`, `dlp.incidents` |
| Backup | 8.13 | A1.2 | (verify) | PR.DS, RC.RP | 11 | Backup policy, immutability config | Job success rate, restore tests with results | manual (no backup capability) |
| Change management | 8.32 | CC8.1 | Req 6 (6.5) | PR.PS | 4 | Change procedure | Population of prod changes vs approved tickets; unauthorized changes found in audit logs | `cloud.audit_logs`, `case.search` |
| Asset inventory | 5.9 | CC6.1 (verify) | Req 12 (12.5) | ID.AM | 1, 2 | Inventory process | Inventory vs discovered assets (EDR, cloud, scanner) reconciliation | `asset.lookup`, `cloud.inventory` |
| Threat intelligence | 5.7 | CC7.2 (verify) | (n/a) | ID.RA | (n/a) | TI process | TI reports consumed, actions/detections derived | `ti.reports` |
| Awareness training | 6.3 | CC1.4, CC2.2 (verify) | Req 12 (12.6) | PR.AT | 14 | Training program | Completion rates, phishing simulation results | manual (LMS export) |

Specific PCI DSS v4.0 sub-requirements frequently requested (confident): 6.3.3 (critical patches within one
month), 8.4.2 (MFA for all access into the CDE), 10.4.1 (audit logs reviewed at least daily), 10.5.1 (retain
audit log history 12 months, 3 months immediately available), 11.3.1 (internal vulnerability scans at least
quarterly), 11.3.2 (external ASV scans at least quarterly).

## 2. Evidence quality ladder
1. System configuration export or API output with tenant and timestamp (best)
2. Query results over the period with the query text and row count
3. Ticket records (system of record for manual controls)
4. Screenshots showing URL, tenant, user and clock
5. Signed attestation (only for manual controls, never for automated ones)

## 3. Sampling (internal pre-audit testing; auditors set their own)
| Control frequency | Population size | Suggested sample |
|---|---|---|
| Annual | 1 | 1 |
| Quarterly | 4 | 2 |
| Monthly | 12 | 2–5 |
| Weekly | 52 | 5–15 |
| Daily | ~365 | 20–40 |
| Many times per day (transactional) | > 365 | 25–60 |

Use a reproducible random seed and record it. Always keep the full population file.

## 4. Package layout
```
evidence/<audit>-<period>/
  manifest.csv                 # file, sha256, source, executed_at, executed_by, range, rows, controls
  <framework>/<control_id>/
    objective.txt              # org control statement + test objective + result
    <artifact files>
  exceptions.csv               # control, item, date, root cause, ticket, compensating control
```
Compute hashes with `sha256sum` (Linux), `shasum -a 256` (macOS) or `Get-FileHash -Algorithm SHA256` (Windows).
