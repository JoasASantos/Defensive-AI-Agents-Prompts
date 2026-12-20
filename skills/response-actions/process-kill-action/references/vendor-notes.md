# Process kill: per-vendor notes

No vendor is required. Map `edr.kill_process` in `capabilities.yaml`. Names below are common console/API
labels; confirm against your product version's documentation before automating.

| Product | Kill action | Process identifier to use | Notes |
|---|---|---|---|
| Microsoft Defender for Endpoint / XDR | Live response `processes` + `remediate process <pid>`; "Stop and quarantine file" machine action (kills all instances of the file and quarantines it) | `ProcessId` + `ProcessCreationTime` / `ProcessUniqueId` | "Stop and quarantine" is broader (all processes of that hash) → it is a file-quarantine action too |
| CrowdStrike Falcon | Real Time Response `kill <pid>` (Active Responder role) | `TargetProcessId` (unique) / PID | RTR sessions are audited; scripts via RTR `runscript` also possible |
| SentinelOne Singularity | Threat mitigation "Kill" (on a threat), Remote Shell `kill` | Storyline ID / PID | Mitigation "Kill" applies to the whole storyline group |
| Palo Alto Cortex XDR / XSIAM | Live Terminal "Terminate process"; response action "Terminate causality" | Causality group owner (CGO) ID | Terminate causality kills the full causality chain |
| Trend Vision One | "Terminate object" response | Object hash + host | Terminates by hash on the endpoint |
| Sophos Central / Intercept X | Live Response `kill` | PID | |
| Kaspersky EDR (Optimum/Expert) | "Terminate process" response action | PID / hash | Can also prevent execution by hash (see file-quarantine) |
| Elastic Defend | Response console `kill-process --pid` / `--entityId`; `suspend-process` | `process.entity_id` | Prefer `--entityId`: immune to PID reuse; suspend keeps memory for dumping |
| Trellix HX / EDR | "Kill process" / real-time response | PID | |
| Cisco Secure Endpoint | Orbital query + script, or "Stop process" in some versions | PID | Orbital is query-first; confirm support |
| Bitdefender GravityZone | "Kill process" from incident view / Remote shell | PID | |
| Wazuh active response | Custom script (`kill -9`, `taskkill /F /PID`) | PID | Not identity-safe: validate start time in the script |

## Manual fallback (operator with admin channel)
- Windows: `Get-Process -Id <PID> | Select Id,StartTime,Path` → confirm → `Stop-Process -Id <PID> -Force`
  (or `taskkill /F /T /PID <PID>` for a tree).
- Linux: `ps -o pid,lstart,exe -p <PID>` → confirm → `kill -STOP <PID>` (freeze for dump with `gcore`) then `kill -9 <PID>`.
- macOS: `ps -p <PID> -o pid,lstart,comm` → `kill -9 <PID>`.

## Caveats
- Suspend before kill (Elastic `suspend-process`, `kill -STOP`) when you need memory: a suspended process
  cannot act but keeps its memory.
- Protected processes (PPL) and some services can refuse termination; the vendor response will show an error:
  record `FAILED`, do not loop.
- Watchdog pairs (two processes relaunching each other) need a simultaneous kill (`tree` from a common parent,
  or causality/storyline kill) or isolation first.
