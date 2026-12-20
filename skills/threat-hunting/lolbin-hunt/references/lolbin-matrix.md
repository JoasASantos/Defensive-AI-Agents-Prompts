# LOLBin matrix: binary → abuse pattern → hunt logic → common benign use

Starting set, not exhaustive. Canonical, maintained catalogs: **LOLBAS** (Windows binaries, scripts,
libraries), **GTFOBins** (Unix binaries for shells, file read/write, SUID/sudo escalation), **LOOBins**
(macOS). Check them for new entries before each recurring hunt. "Hunt logic" is the condition worth
reviewing; always combine with parent, path, user and rarity (see SKILL.md step 3).

User-writable paths (Windows): `%AppData%`, `%LocalAppData%`, `%Temp%`, `C:\Users\Public`, `C:\ProgramData`,
`C:\Windows\Temp`, `C:\PerfLogs`, Downloads, removable/ISO-mounted drives. (Unix): `/tmp`, `/var/tmp`,
`/dev/shm`, `~` dot-directories, `/run/user/*`. (macOS): `/tmp`, `/private/tmp`, `~/Library/*`, `/Users/Shared`.

## Windows

| Binary | Abuse pattern (ATT&CK) | Hunt logic | Common benign use |
|---|---|---|---|
| `certutil.exe` | Download (`-urlcache -split -f <url>`, `-verifyctl -f`), decode (`-decode`, `-decodehex`) (T1105, T1140) | Any `urlcache`/`verifyctl` with `http`; decode where input or output is in a user-writable path; certutil with network connection to public IP | PKI admins: `-dump`, `-store`, `-viewstore`, `-hashfile`, CRL/CA maintenance on CA servers |
| `bitsadmin.exe` / BITS | `/transfer`, `/addfile` + `/SetNotifyCmdLine` (download + exec, persistence) (T1197) | `SetNotifyCmdLine` always; `/transfer` from user context to non-vendor URL; `Start-BitsTransfer` in PowerShell to rare domain | Legacy installers, SCCM/Windows Update (via BITS service, not bitsadmin.exe CLI) |
| `mshta.exe` | Run HTA/inline script: `mshta http…`, `mshta javascript:…`, `vbscript:Execute` (T1218.005) | Any URL or `javascript:`/`vbscript:` arg; parent Office/browser/explorer with `.hta` from Downloads or archive temp; mshta with child shell | Rare: some legacy vendor setup UIs (local `.hta` in Program Files) |
| `rundll32.exe` | Proxy-run DLL export (`rundll32 <dll>,<export>`), `javascript:"\..\mshtml,RunHTMLApplication"`, `comsvcs.dll,MiniDump` LSASS dump (T1218.011, T1003.001) | No arguments (common in injection: hollowed rundll32); DLL in user-writable path or non-`.dll` extension; ordinal-only export (`#1`); `comsvcs` + `MiniDump`; outbound network to public IP | `shell32.dll,Control_RunDLL` (control panel), `printui.dll`, `ndfapi.dll`, `davclnt.dll` (WebDAV, check URL), many signed vendor DLLs in Program Files |
| `regsvr32.exe` | Squiblydoo: `/s /n /u /i:http… scrobj.dll`; register unsigned DLL from temp (T1218.010) | `/i:` with URL or `scrobj.dll`; DLL path user-writable; network connection from regsvr32 | Installers registering COM DLLs from Program Files / System32 |
| `msbuild.exe` | Inline C# task in `.csproj`/`.xml` executes code (T1127.001) | Parent not Visual Studio/devenv/build agent; project file in user-writable path or with non-standard extension; msbuild with network or child process | Developer workstations, CI build agents |
| `installutil.exe` | `/logfile= /LogToConsole=false /U payload.dll` runs Uninstall method (T1218.004) | `/U` with DLL outside Program Files/Windows; any use on non-dev workstations | .NET service installers (rare, admins/devs) |
| `regasm.exe` / `regsvcs.exe` | `/U` executes attacker assembly (T1218.009) | Assembly in user-writable path; parent not an installer | COM interop registration during software install |
| `cmstp.exe` | INF with `RunPreSetupCommandsSection`, UAC bypass (T1218.003) | Any `/s` with INF outside System32; cmstp spawning child or connecting out | VPN profile install (Connection Manager), very rare |
| `wmic.exe` | `process call create`, `/node:` remote exec, XSL script (`/format:http…`) (T1047, T1220) | `/format:` with URL or `.xsl` in user path; `process call create` launching shell; `shadowcopy delete` (T1490) | Inventory scripts (`wmic qfe`, `os get`, `bios get`); deprecated, falling usage |
| `powershell.exe` / `pwsh.exe` | Encoded/obfuscated commands, download cradles, AMSI bypass, reflective load (T1059.001, T1027, T1140) | `-enc`/`-e ` with long Base64; `IEX` + web client; `-w hidden -nop -ep bypass` from Office/WScript/mshta parent; `FromBase64String` + `Assembly::Load`; `AmsiUtils`/`amsiInitFailed` | Management tools (SCCM, Intune, RMM, monitoring) often use `-ExecutionPolicy Bypass` and even `-EncodedCommand`; baseline by parent + script hash |
| `cmd.exe` | Chaining, obfuscation (`^`, `%COMSPEC%`, env var substring), `/c` from unusual parents (T1059.003) | Spawned by Office/browser/w3wp/sqlservr; heavy caret/`set` obfuscation; `cmd /c echo … > file.vbs` | Login scripts, installers, scheduled tasks |
| `wscript.exe` / `cscript.exe` | Run `.js`/`.jse`/`.vbs`/`.vbe`/`.wsf` from email/archive (T1059.005, T1059.007) | Script in Downloads/Temp/archive temp; parent explorer/Outlook/browser; network connection | Login scripts from NETLOGON, legacy admin scripts |
| `forfiles.exe`, `pcalua.exe`, `conhost.exe --headless`, `explorer.exe /root,` | Indirect command execution (T1202) | Any of these launching shells or binaries from user paths | Rare scripting; Program Compatibility Assistant |
| `odbcconf.exe` | `/a {REGSVR payload.dll}` or `-f` RSP file (T1218.008) | Any `REGSVR` with non-System DLL | ODBC driver config by installers |
| `msiexec.exe` | `/q /i http…` remote MSI, `/y` DLL register (T1218.007) | URL in args; MSI in user path launched by non-installer parent; msiexec network to rare domain | Software deployment (very common: baseline by parent/signer) |
| `esentutl.exe`, `expand.exe`, `extrac32.exe`, `replace.exe`, `findstr.exe` | File copy/download/ADS, copying locked files like `ntds.dit`/SAM (T1105, T1003.003) | `esentutl /y /vss` on `ntds.dit` or hives; `/d` + UNC/URL paths; copying to/from ADS (`:`) | ESE database maintenance on Exchange/AD; cab extraction by installers |
| `bash.exe` / `wsl.exe` | Execute Linux payloads outside EDR visibility (T1202) | WSL use on non-developer hosts; `wsl -e` from Office/script parents | Developers |
| `ntdsutil.exe`, `vssadmin.exe`, `diskshadow.exe` | `ifm` / shadow copy to steal `ntds.dit` (T1003.003); `delete shadows` (T1490) | Any `ifm`/`create full`; `delete shadows /all`; diskshadow with script file | AD backup procedures (should have change records) |
| `schtasks.exe`, `sc.exe`, `reg.exe` | Persistence/remote exec (`/s` remote host), `reg save hklm\sam` (T1053.005, T1543.003, T1003.002) | `reg save` of SAM/SYSTEM/SECURITY; `/s <host>` remote; task/service pointing to user path → hand to `persistence-hunt` / `lateral-movement-hunt` | Admin and deployment scripts |

## Linux (see GTFOBins)

| Binary | Abuse pattern (ATT&CK) | Hunt logic | Common benign use |
|---|---|---|---|
| `curl` / `wget` | Download-and-run (`curl … \| sh`), payload to `/tmp`/`/dev/shm` then `chmod +x` (T1105, T1059.004) | Pipe to `sh/bash/python/perl`; output in tmp dirs followed by exec within 5 min; spawned by web server user (`www-data`, `nginx`, `apache`, `tomcat`) | Install scripts in CI/provisioning (cloud-init, Ansible); health checks |
| `bash`/`sh` | `bash -i >& /dev/tcp/<ip>/<port> 0>&1`, `bash -c` with Base64 (T1059.004) | `/dev/tcp`/`/dev/udp`; `base64 -d \| bash`; interactive shell spawned by web/DB service | Admin shells via SSH (parent `sshd`) |
| `python`, `perl`, `ruby`, `php`, `node` | One-liner reverse shells (`-c 'import socket,subprocess…'`), `pty.spawn` (T1059.006) | `-c`/`-e` with `socket`, `pty`, `subprocess`, `exec`; parent is web service | Dev/automation scripts (file-based, not `-c` with sockets) |
| `nc`/`ncat`/`socat` | Reverse/bind shells (`-e /bin/sh`, `exec:`), exfil (T1095) | `-e`/`-c`/`exec:`; listening on high port on servers | Network debugging by admins |
| `crontab`, `systemctl`, `at` | Persistence → `persistence-hunt` | New entries pointing to tmp paths or with curl/wget | Ops |
| `find`, `vim`, `less`, `awk`, `tar`, `env`, `nmap`(old) with SUID/sudo | Privilege escalation (GTFOBins `-exec /bin/sh`, `:!sh`) (T1548.001, T1548.003) | `find … -exec /bin/sh`, `sudo` + GTFOBins binary + shell child; new SUID bit (`chmod u+s`/`chmod 4755`) | Sysadmins (sudo logs show ticketed use) |
| `chattr`, `setfacl` | `chattr +i` to protect implant/authorized_keys (T1222.002) | `+i` on files in `.ssh`, cron, `/etc/ld.so.preload` | Hardening scripts (rare) |
| `base64`, `xxd`, `openssl enc` | Decode payloads, `openssl s_client` reverse shell (T1140, T1573) | `openssl s_client -connect` piped to shell; decode output executed | Certificate ops, scripts |
| `ssh`, `scp` | Reverse tunnels `-R`, dynamic SOCKS `-D` (T1572) | `-R`/`-D` from servers to external hosts | Admin jump use |
| `busybox`, `dd`, `shred` | Minimal toolchains in containers, wiping logs (T1070) | Shell from `busybox` in prod containers; `shred` on logs | Embedded/IoT, container images |

## macOS (see LOOBins)

| Binary | Abuse pattern (ATT&CK) | Hunt logic | Common benign use |
|---|---|---|---|
| `osascript` | Fake password dialogs (`display dialog … default answer "" with hidden answer`), `do shell script`, JXA (T1059.002, T1056.002) | `hidden answer`; `-e` with `curl`; `-l JavaScript`; parent not Script Editor/Terminal/known MDM | Automations, MDM scripts, Shortcuts |
| `curl` + `chmod`/`xattr -d com.apple.quarantine` | Download and strip Gatekeeper quarantine (T1105, T1553.001) | `xattr -d`/`-c` on `com.apple.quarantine` for files in `/tmp` or Downloads | Developers, Homebrew |
| `launchctl` | Load LaunchAgents/Daemons, `launchctl submit` (T1569.001, T1543.001) | `load`/`bootstrap` of plist in user Library or `/tmp`; hand off to `persistence-hunt` | Installers, MDM |
| `security` | Keychain dump (`dump-keychain -d`, `find-generic-password -wa`) (T1555.001) | Any `dump-keychain`; `find-*-password` with `-w` from non-interactive parent | Admin scripts reading service creds (rare) |
| `screencapture`, `pbpaste` | Collection (T1113, T1115) | Invoked by script hosts or unsigned parents in loops | User screenshots (parent is SystemUIServer/Screenshot) |
| `dscl`, `sysadminctl` | Account creation/discovery (T1136.001, T1087.001) | `-create /Users/…`, `-addUser`, adding to admin group | MDM provisioning |
| `hdiutil` | Mount DMG payloads (T1553.005) | Mount from `/tmp` followed by unsigned binary execution | Software installs |
| `plutil`, `defaults write` | Modify plists for persistence/login hooks (T1647) | `defaults write com.apple.loginwindow LoginHook` | Configuration management |
| `python3`/`swift`/`sqlite3` | Script exec, TCC/Chrome DB reads (T1005, T1555.003) | `sqlite3` on `TCC.db`, `Cookies`, `Login Data` | Developers |

## Parent-child anomaly matrix (any OS)

| Parent (unexpected to spawn shells) | Suspicious children | Notes |
|---|---|---|
| `winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe`, `onenote.exe`, `msaccess.exe` | `cmd`, `powershell`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `msbuild` | Classic macro/OLE/OneNote chains; Office add-ins and DDE generate rare benign cases |
| `acrord32.exe`, `foxitreader.exe` | shells, script hosts | PDF exploit or embedded launch |
| Browsers (`chrome`, `msedge`, `firefox`) | `cmd`, `powershell`, `mshta`, `wscript` | Browser exploitation, ClickFix-style paste-and-run usually shows `explorer.exe` → `powershell` instead |
| `explorer.exe` with `-w hidden`/`-enc` PowerShell or `mshta http` | — | User pasted a command into Run dialog (ClickFix/fake CAPTCHA, T1204.004) |
| `w3wp.exe`, `httpd`, `nginx`, `php-fpm`, `tomcat`/`java`, `node` | shells, `whoami`, `net`, `curl`, `certutil` | Web shell / RCE (T1505.003, T1190) |
| `sqlservr.exe`, `postgres`, `mysqld` | shells (`xp_cmdshell`, `COPY … PROGRAM`) | DB RCE |
| `services.exe`, `svchost.exe` (scheduled tasks) | script hosts in user paths | Persistence executing → `persistence-hunt` |
| `wmiprvse.exe` | `powershell`, `cmd` | WMI execution (local or remote) → `lateral-movement-hunt` |
| `sshd` → shell → `curl \| sh` | — | Attackers with stolen keys; compare with admin baseline |
