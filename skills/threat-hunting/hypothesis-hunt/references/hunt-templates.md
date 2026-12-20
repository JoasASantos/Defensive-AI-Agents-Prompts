# Hunt templates

## 1. ABLE hypothesis template

```
HUNT-ID:      HUNT-<TACTIC>-<SHORT>-<NNN>
Trigger:      <CTI report ref | ATT&CK ID | incident lesson | anomaly | recurring>
Actor:        <named group or generic capability, e.g. "intruder with domain user creds">
Behavior:     <procedure, not just technique>  ATT&CK: <Txxxx.yyy>
Location:     <where in OUR environment: asset group, OU, cloud account, network segment>
Evidence:     <data source> → <event / table> → <fields and values that would show it>
Statement:    If <Actor> performs <Behavior> in <Location>, we will observe <Evidence>.
Falsifiable?  <yes/no — what result would refute it>
Out of scope: <explicitly excluded assets / behaviors>
Time box:     <hours>   Window: <start–end UTC>
Success:      <tested on ≥ 80% coverage AND ≥ 1 durable output>
```

## 2. Worked hypotheses (adapt; ATT&CK IDs verified)

| Behavior | ATT&CK | Location | Evidence (neutral) |
|---|---|---|---|
| DCSync from a non-DC account | T1003.006 | Domain controllers | DC Security 4662, `Properties` contains `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` or `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`, `SubjectUserName` not a DC machine account (`$`) or Entra Connect sync account |
| LSASS memory access by unusual process | T1003.001 | Workstations + servers | EDR process-access events (Sysmon EID 10) `TargetImage` ends `lsass.exe`, `GrantedAccess` in (`0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`), source not AV/EDR/`MsMpEng.exe`/`csrss.exe`/`wininit.exe` |
| Kerberoasting | T1558.003 | DCs | 4769 with `TicketEncryptionType = 0x17` (RC4), service name not ending `$`, one account requesting ≥ 10 distinct SPNs in 1 h |
| Scheduled task persistence | T1053.005 | All Windows | 4698 / Sysmon EID 1 `schtasks.exe /create` / task XML in `C:\Windows\System32\Tasks\` with action in user-writable path |
| OAuth consent / app credential persistence | T1098.001, T1528 | Entra/Okta tenant | `idp.audit_logs` "Add service principal credentials", "Consent to application" by non-admin, app with `offline_access` + `Mail.Read` |
| Cloud logging disabled | T1562.008 | AWS/Azure/GCP | `cloud.audit_logs`: `StopLogging`, `DeleteTrail`, `UpdateTrail`, diagnostic setting deletion |
| Web shell on IIS/Apache | T1505.003 | Internet-facing web servers | `w3wp.exe`/`httpd`/`nginx`/`java` (Tomcat) spawning `cmd.exe`, `powershell.exe`, `sh`, `whoami`, `net.exe` |
| Exfil to cloud storage | T1567.002 | Proxy egress | `proxy.logs` uploads (`POST`/`PUT`, bytes_out > 50 MB/day/user) to file-sharing categories not sanctioned |
| Inhibit recovery | T1490 | Servers | `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit /set recoveryenabled no`, `wbadmin delete catalog` |

## 3. Data-readiness matrix (common evidence sources)

| Evidence | Required config | Quick readiness test |
|---|---|---|
| Process creation with command line | Sysmon EID 1, or 4688 + "Include command line" GPO, or EDR | % of hosts with ≥ 1 process event in last 24 h; % events with non-empty command line |
| Process access (LSASS) | Sysmon EID 10 with LSASS rule, or EDR | Any events targeting lsass in 7 d (zero = probably not collected) |
| Logons | 4624/4625/4648/4672 on DCs and servers | Count per DC per hour; gaps > 1 h = collection issue |
| Kerberos | 4768/4769 on all DCs ("Audit Kerberos Service Ticket Operations") | Every DC present in last 24 h |
| Directory replication | 4662 with SACL on domain root | Any 4662 with replication GUIDs from DC accounts (normal replication should appear) |
| Scheduled tasks | 4698/4702 (Audit Other Object Access) or EDR | Events in 30 d > 0 |
| Services | System 7045 and/or Security 4697 | Events in 30 d > 0 |
| PowerShell | 4104 script block logging | Events from ≥ 80 % of hosts with PowerShell |
| DNS | Resolver logs or Sysmon EID 22 or Zeek dns.log | Queries per host per hour non-zero |
| Proxy/egress | SWG/proxy logs with user + bytes | % of egress traffic seen (compare with firewall allowed 80/443) |
| Cloud control plane | CloudTrail all regions / Azure Activity / GCP Admin Activity | Events from every account/subscription in scope |
| IdP | Sign-in + audit logs | Last event < 1 h ago, all apps in scope |

## 4. Hunt log template

| # | UTC | Dialect | Query (or ref) | Range | Rows | Change vs previous | Rationale |
|---|---|---|---|---|---|---|---|
| 0 | | kql | volume check | 30d | | — | size the data |
| 1 | | | broad behavior | | | | |
| 2 | | | + exclusion X (justification) | | | | |

## 5. Recurring hunt record

```yaml
hunt_id: HUNT-PERSIST-SVC-001
title: Rare service binaries on servers
cadence: monthly
owner: <team>
queries: [Q1-readiness, Q2-stack, Q3-diff]
dialect: kql
baseline:
  key: "lower(service.image_path normalized)"
  stored_at: "2026-11-30T00:00:00Z"
  entries: 412
exclusions:
  - match: "image_path=c:\\program files\\vendorx\\agent.exe AND signer='VendorX Inc'"
    justification: "Backup agent, CMDB CI-1234"
    owner: "server-team"
    expires: "2027-02-28"
last_runs:
  - run_at: "2026-11-30T02:00:00Z"
    coverage_pct: 96
    new_keys: 3
    outcome: null_result
promotion_rule: "same lead pattern in 3 consecutive runs → sigma-rule-author"
```

## 6. Null-result wording

> Between <start> and <end> UTC, with <n>/<N> (<pct>%) in-scope assets sending <sources>, queries <Q-list>
> returned <rows> rows; <k> leads were triaged and all resolved as benign (<summary>). We found no evidence of
> <behavior> in the visible scope. Not covered: <assets/sources>. Residual risk: <low/medium/high + why>.
> Durable outputs: <baseline/detection/gap ticket>.

## 7. PEAK hunt types at a glance

| Type | Starts from | Core technique | Typical output |
|---|---|---|---|
| Hypothesis-driven | Behavior you can describe | Targeted queries, pivoting | Finding or null result, detection |
| Baseline (exploratory) | "What's normal here?" | Stack counting, long tail, frequency over time | Baseline, rarity leads, exclusions list |
| Model-assisted (M-ATH) | A scoring model | Outlier review of top-N | Leads, model tuning notes, scheduled hunt |
