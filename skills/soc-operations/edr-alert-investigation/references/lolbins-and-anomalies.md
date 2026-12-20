# Parent/child anomalies, LOLBins and command-line decoding

## 1. Parent/child anomalies (Windows)

| Child | Expected parent(s) | Flag when |
|---|---|---|
| `smss.exe` | `System` | Any other parent; more than one instance outside session creation |
| `csrss.exe`, `wininit.exe` | `smss.exe` (exits after spawning) | Parent exists and is not smss; image outside `C:\Windows\System32` |
| `services.exe` | `wininit.exe` | Any other parent; > 1 instance |
| `lsass.exe` | `wininit.exe` | Any other parent; **any child process**; > 1 instance |
| `svchost.exe` | `services.exe` (or `MsMpEng.exe` in some builds) | Other parent; missing `-k <group>`; path not System32/SysWOW64 |
| `taskhostw.exe` | `svchost.exe` | Other parent |
| `explorer.exe` | `userinit.exe` (exits) | Parent is not userinit; multiple per session; outside `C:\Windows` |
| `rundll32.exe` | many | No arguments; DLL in user-writable path; export by ordinal (`#1`); `javascript:` |
| `cmd.exe`/`powershell.exe`/`pwsh.exe`/`wscript.exe`/`cscript.exe`/`mshta.exe` | `explorer.exe`, admin tools | Parent is Office, PDF reader, browser, `w3wp.exe`, `sqlservr.exe`, `java.exe`, `wmiprvse.exe`, `lsass.exe` |
| Any process named like a system binary | — | Running from `%TEMP%`, `%APPDATA%`, `C:\Users\Public`, `C:\ProgramData` root (T1036.005); typos (`svhost.exe`, `scvhost.exe`, `lsas.exe`) |

macOS/Linux equivalents: `launchd` → app bundles; flag `osascript`, `curl`, `bash -c`, `python -c` spawned by Office,
Safari helpers or `Finder` from quarantined downloads; unsigned binaries in `/Users/Shared`, `/tmp`,
`/private/var/tmp`. Linux: web server user (`www-data`, `apache`, `nginx`) spawning `sh`/`bash`/`python`/`perl`;
binaries executed from `/dev/shm`, `/tmp`, `/var/tmp`; processes with deleted executables (`/proc/<pid>/exe ->
(deleted)`); `ld.so.preload` changes.

## 2. LOLBin abuse patterns (Windows, high signal)

| Binary | Suspicious usage | ATT&CK |
|---|---|---|
| `powershell.exe` / `pwsh.exe` | `-enc`, `-e`, `-ec`, `-nop -w hidden -ep bypass`, `IEX`, `DownloadString`, `Invoke-WebRequest … \| iex`, `FromBase64String`, `Reflection.Assembly::Load`, AMSI bypass strings (`AmsiUtils`, `amsiInitFailed`) | T1059.001, T1027, T1140 |
| `mshta.exe` | Remote URL, `javascript:`/`vbscript:` inline, `.hta` from Downloads | T1218.005 |
| `rundll32.exe` | DLL in user path, `javascript:`, `comsvcs.dll MiniDump` (LSASS dump), ordinal exports | T1218.011, T1003.001 |
| `regsvr32.exe` | `/s /n /u /i:http…` scrobj.dll (Squiblydoo), DLL in user path | T1218.010 |
| `certutil.exe` | `-urlcache -split -f http…`, `-decode`, `-decodehex` | T1105, T1140 |
| `bitsadmin.exe` | `/transfer`, `/addfile` with external URL; `/SetNotifyCmdLine` (persistence) | T1197 |
| `msiexec.exe` | `/i http…` or `/q` installing from remote URL | T1218.007 |
| `wmic.exe` | `process call create`, `/node:` remote, `/format:` XSL with URL | T1047, T1220 |
| `cmstp.exe` | `/au` / `/s` with INF from user path | T1218.003 |
| `installutil.exe`, `regasm.exe`, `regsvcs.exe`, `msbuild.exe` | Running DLLs/project files from user paths | T1218.004, T1218.009, T1127.001 |
| `schtasks.exe` | `/create` with `/ru SYSTEM`, actions pointing to user-writable paths or encoded PowerShell | T1053.005 |
| `sc.exe` | `create`/`config binPath=` pointing to user paths or `cmd /c` | T1543.003 |
| `reg.exe` | `save HKLM\SAM`/`SYSTEM`/`SECURITY` (credential theft); Run key adds | T1003.002, T1547.001 |
| `ntdsutil.exe` | `"ac i ntds" ifm` (NTDS.dit copy) | T1003.003 |
| `vssadmin.exe`, `wbadmin.exe`, `bcdedit.exe`, `wmic shadowcopy delete` | Delete shadows/backups, disable recovery | T1490 |
| `net.exe`/`net1.exe`, `nltest.exe`, `dsquery.exe`, `whoami.exe` | Discovery bursts (≥ 4 within 10 min) | T1087, T1482, T1033 |
| `curl.exe`, `tar.exe` (Win10+) | Download to user path, archive of user data before transfer | T1105, T1560.001 |
| `forfiles.exe`, `pcalua.exe`, `conhost.exe --headless` | Indirect command execution | T1202 |

macOS: `osascript -e` with `do shell script`, `curl … | sh`, `security find-generic-password`/`dump-keychain`
(T1555.001), `launchctl load` of new plists, `xattr -d com.apple.quarantine` on downloaded apps (T1553.001).
Linux: `curl|wget … | sh`, `base64 -d | sh`, `nohup`/`setsid` with `/dev/tcp/` reverse shells, `chmod +x` in
`/tmp`, `crontab -` modifications, `ssh-keygen`/`authorized_keys` writes, `history -c`/`unset HISTFILE`
(T1070.003). See GTFOBins for binary-specific escapes.

## 3. Command-line decoding procedure (text only, never execute)

1. **Normalize quoting and escapes:** remove `^` (cmd), backticks (PowerShell), paired `""`, and resolve `+`
   string concatenation (`'Down'+'loadStr'+'ing'`).
2. **Encoded command:** take the argument after `-e`, `-ec`, `-enc`, `-EncodedCommand` (any unambiguous prefix,
   also with `/` or en-dash `–` instead of `-`). Base64-decode, then decode as **UTF-16LE**. Example:
   `JABzAD0A…` → `$s=…`. If output looks like `x\0y\0` you used the wrong encoding.
3. **Inline base64:** `[Convert]::FromBase64String('…')` → decode; if then passed to
   `IO.Compression.GzipStream`/`DeflateStream`, decompress (gzip magic `1f 8b`; raw deflate has no header).
4. **Char arrays:** `[char[]](73,69,88) -join ''` → `IEX`. `[char]0x49` likewise. Also `-f` format operator
   reordering (`"{1}{0}" -f 'ad','Lo'` → `Load`).
5. **Reversal / replace:** `-join ($s[-1..-($s.Length)])`, `.Replace('~','')`, `-replace`.
6. **cmd substring tricks:** `%COMSPEC:~-16,1%` etc. resolve using the default variable value
   (`C:\Windows\system32\cmd.exe`); `set a=pow&& set b=ershell&& call %a%%b%`.
7. **XOR / custom:** identify the key in the script; apply in text; record key.
8. Repeat until the payload is plain. Record each layer (method + output) and extract IOCs from the final layer.
9. **Indicators to note in the decoded script:** URLs/IPs, `Net.WebClient`, `Start-BitsTransfer`,
   `VirtualAlloc`/`CreateThread` (shellcode loader), `Add-MpPreference -ExclusionPath`, `Set-MpPreference
   -DisableRealtimeMonitoring`, `New-Object System.Net.Sockets.TCPClient` (reverse shell), credential strings.

## 4. Beaconing heuristics

| Signal | Threshold (starting point) |
|---|---|
| Connection count to one destination from one process | ≥ 20 in 4 h |
| Interval regularity | std-dev / mean of inter-arrival times < 0.2 (low jitter) |
| Payload size | Near-constant small request/response sizes |
| Destination prevalence | ≤ 5 hosts in fleet over 30 d |
| Process | Non-browser making HTTP(S) (`rundll32`, `regsvr32`, `powershell`, unsigned binaries) |
| Destination | Direct IP, newly registered domain, dynamic DNS, uncommon port |

Exclude known updaters, telemetry agents and the EDR itself; they beacon too.
