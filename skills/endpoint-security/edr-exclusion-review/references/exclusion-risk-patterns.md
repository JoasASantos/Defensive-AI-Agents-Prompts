# Exclusion risk patterns and safe narrowing

## High-risk patterns seen in real environments
| Pattern | Why it is dangerous |
|---|---|
| `C:\Windows\Temp\*`, `%TEMP%`, `C:\Users\*\AppData\*`, `C:\Users\Public\*`, `/tmp`, `/dev/shm` | Any user or malware can write there; common stage-1 drop paths |
| `C:\ProgramData\*` (whole tree) | Writable subfolders by default; frequent persistence location |
| Process: `powershell.exe`, `pwsh`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `msbuild.exe`, `python*`, `java*`, `node*`, `bash`, `sh` | Excludes everything that interpreter does; attackers live there |
| Extension: `.ps1 .bat .cmd .vbs .js .dll .exe .tmp` | Attacker picks the extension |
| Name-only process exclusion (`backup.exe`) | Drop any binary with that name anywhere |
| Leading wildcard `*\Logs\*`, `**/node_modules/**` | Matches far more than intended |
| Network share / mapped drive exclusions | Lateral-movement staging, ransomware targets |
| Signer exclusion for broad signers (OS vendor, popular RMM) | Living-off-the-land and abused signed tools pass through |
| Exclusion of the EDR's own competitor/legacy AV folders after migration | Dead and writable |

## Safe narrowing examples
| Current | Proposed |
|---|---|
| Folder `D:\SQLData\` (all files) | Extensions `.mdf .ndf .ldf` under `D:\SQLData\` only, scoped to DB server group |
| Process `sqlservr.exe` (name only) | Full path `C:\Program Files\Microsoft SQL Server\MSSQL16.<inst>\MSSQL\Binn\sqlservr.exe`, ideally + signer |
| `C:\BackupAgent\*` | Specific agent binary paths + signer; data/cache folder only if vendor requires it |
| `*.log` global | Remove; scope to the specific app log folder if scanning causes I/O issues |
| Developer `C:\src\*` | Move to a dedicated dev volume with product-supported performance mode; keep behavior detections on |
| Global scope | Scope to the host group that runs the software |

Prefer, in this order: no exclusion → behavior/IOA tuning for the specific detection → hash or signer +
path → full path file → folder with type restriction → folder.

## Governance template (each exclusion must have)
- Owner (team and person), business justification, linked change ticket.
- Exact value, type and scope (host groups); no global scope without CISO approval.
- Expiry date (default 12 months, 90 days for troubleshooting exclusions).
- Review cadence (quarterly) and last-reviewed date.
- Test evidence that the exclusion is still needed (performance or compatibility).

## Detection ideas (hand to `sigma-rule-author` / `detection-tuning`)
- Defender event 5007 with `Exclusions` and a parent other than management agents.
- `Add-MpPreference -ExclusionPath` / `-ExclusionProcess` in PowerShell 4104 or process command lines.
- Registry value set under `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`.
- Executable created in an excluded path by a process that is not the owning application.
