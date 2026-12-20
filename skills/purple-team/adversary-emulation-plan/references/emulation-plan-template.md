# Emulation plan templates

## Procedure row
| Field | Example |
|---|---|
| proc_id | P3-02 |
| phase | 3 Credential access |
| technique | T1003.001 |
| intel source | `<report title, publisher, date>`; confidence medium |
| actor procedure (as reported) | "Dumped LSASS using comsvcs.dll MiniDump via rundll32" |
| emulated procedure | Atomic test for T1003.001 (comsvcs.dll) on LAB-WIN11-02, output to `C:\pt\<MARKER>\` |
| prerequisites | local admin on test host; no real cached credentials |
| marker | `PT-<date>-P3-02` |
| expected telemetry | process access to lsass, rundll32 cmd line with comsvcs/MiniDump, .dmp file write |
| expected detection | rule `<id/name>`; EDR behavioral prevention |
| expected result | `prevent` + alert |
| cleanup | delete dump folder; verify |
| abort if | dump succeeds on a host with domain admin cached creds |

## Phase template
```
### Phase <n>: <name>
Objective: <what the actor achieves in this phase>
Entry criteria: <previous phase exit OR assumed-breach starting point (e.g. "test user session on WS-LAB-03")>
Procedures: <table>
Expected detections: <rules / analytics>
Success criteria: detection ≥ <x>% of procedures; TTD ≤ <n> min; SOC opens incident and links to phase <n-1>
Exit criteria: <state reached or time box expired>
Fallback: <if blocked by a control: record prevention, then continue from a seeded state>
```

## Assumed-breach starting points
| Start | Seed |
|---|---|
| Initial access done (endpoint) | Test user logged on to a lab workstation; benign "implant" = scheduled script or emulation agent |
| Initial access done (identity) | Valid credentials + MFA of a test account, sign-in from test VPN egress |
| Initial access done (cloud) | Access key of a test IAM principal with scoped permissions |

## Scorecard (filled after execution, consumed by purple-team-exercise-report)
| Phase | Procedures | Telemetry % | Detected % | Prevented % | TTD p50 | TTR p50 | Chain linked? | Met success criteria? |
|---|---|---|---|---|---|---|---|---|

## Relevance scoring cheat sheet
- actor_frequency: 3 = seen in multiple recent campaigns, 2 = seen once recently, 1 = historical only
- impact_in_env: 3 = reaches crown jewels / IdP / backups, 2 = enables lateral movement, 1 = local only
- coverage_doubt: 3 = no rule, 2 = rule never validated, 1 = validated < 6 months
