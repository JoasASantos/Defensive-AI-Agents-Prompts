# Safe default test catalog

Benign, marker-tagged tests for common high-value techniques. Every command is a **template**: review it,
replace `<MARKER>` with the run marker (e.g. `PT-2026-12-20-01`), and run only on hosts in the written
authorization. Where an Atomic Red Team test exists for the technique, prefer the maintained atomic
(reference it by technique ID and test name from the atomics YAML in your pinned version) and record the
atomic GUID in the results. Test numbers change between releases; GUIDs do not.

Legend: **Telemetry** = what must be logged; **Rules** = what a mature rule keys on; **Cleanup** = mandatory.

## Windows

### T1059.001 PowerShell: encoded command
- Command: `powershell.exe -NoProfile -EncodedCommand <base64 of: Write-Output '<MARKER>'>`
- Telemetry: process creation with full `process.cmd_line`; PowerShell Script Block Logging (Event 4104) showing the decoded text.
- Rules: `-enc`/`-EncodedCommand` abbreviations, parent not an admin tool, decoded content.
- Cleanup: none (no artifacts). Verify no persistence.
- Known variants a rule may miss: `-e`, `-ec`, `-en`, mixed case, `^` caret insertion, `pwsh.exe`.

### T1053.005 Scheduled Task
- Command: `schtasks /create /tn "<MARKER>" /tr "cmd.exe /c echo <MARKER>" /sc once /st 23:59 /f`
- Telemetry: process creation (`schtasks.exe` + args); Security 4698 (task created, requires "Audit Other Object Access Events"); TaskScheduler/Operational 106.
- Cleanup: `schtasks /delete /tn "<MARKER>" /f`; verify 4699 or absence via `schtasks /query /tn "<MARKER>"`.

### T1547.001 Registry Run Keys
- Command: `reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v <MARKER> /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f`
- Telemetry: registry set-value event with key path and data (EDR registry events or Sysmon 13).
- Cleanup: `reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v <MARKER> /f`.

### T1543.003 Windows Service
- Command: `sc.exe create <MARKER> binPath= "C:\Windows\System32\cmd.exe /c echo <MARKER>" start= demand`
- Telemetry: System 7045 (service installed), Security 4697 if audited; process creation of `sc.exe`.
- Cleanup: `sc.exe delete <MARKER>`.

### T1003.001 LSASS memory access (lab only)
- Use the Atomic test that dumps LSASS with `comsvcs.dll` MiniDump or a sanctioned tool, **only on a lab host
  with no real credentials cached**. Write the dump to `C:\pt\<MARKER>\` and delete it immediately.
- Telemetry: process access to `lsass.exe` with suspicious access masks (e.g. `0x1010`, `0x1410`, `0x1FFFFF`) (Sysmon 10 or EDR equivalent); `rundll32.exe` with `comsvcs.dll` and `MiniDump` in the command line; file creation of a `.dmp`.
- Expected: most EDRs **prevent** this; record `prevented` and still require an alert.
- Cleanup: delete dump; verify with file search for the marker folder.

### T1218.011 Rundll32 proxy execution
- Command: `rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write('<MARKER>');window.close()` (classic pattern; may be blocked: that is a valid result).
- Alternative benign: `rundll32.exe shell32.dll,Control_RunDLL` (low-signal, for baseline only).
- Telemetry: `process.cmd_line` of rundll32; child processes.
- Cleanup: kill any leftover `mshta`/`rundll32` from the test.

### T1105 Ingress Tool Transfer
- Command: `certutil.exe -urlcache -split -f http://<approved-test-server>/<MARKER>.txt C:\pt\<MARKER>.txt`
- Telemetry: process creation with URL; network connection from certutil; file creation.
- Cleanup: delete file; `certutil -urlcache * delete` if needed.

### T1070.001 Clear Windows Event Logs (lab only)
- Command: `wevtutil cl "Windows PowerShell"` on a **lab** host only (never Security log on shared hosts).
- Telemetry: System 104 / Security 1102 (if Security cleared); process creation of `wevtutil.exe` with `cl`.
- Cleanup: none possible; logs are gone. Note in report.

### T1490 Inhibit System Recovery (simulation)
- Prefer a **non-destructive** variant: `vssadmin list shadows` followed by a command that is detected by
  command-line only, e.g. `cmd /c echo vssadmin delete shadows /all /quiet` (tests command-line rules on
  `cmd` but not real behavior). Real deletion only on disposable VMs with explicit approval.
- Telemetry: process creation, command line.

### T1087.002 / T1069.002 Domain discovery burst
- Commands (within 60 s): `net group "Domain Admins" /domain`, `net user /domain`, `nltest /dclist:<domain>`, `whoami /all`.
- Telemetry: process creations; DC-side 4661/4799 if audited.
- Tests burst/correlation logic (≥ N discovery commands in M minutes).

### T1136.001 Local Account
- Command: `net user <MARKER> <random-strong-password> /add` (random password generated per run, not stored in report).
- Telemetry: Security 4720; process creation.
- Cleanup: `net user <MARKER> /delete`; verify 4726.

## Linux

### T1053.003 Cron
- Command: `(crontab -l 2>/dev/null; echo "59 23 * * * echo <MARKER>") | crontab -`
- Telemetry: file write to `/var/spool/cron/crontabs/<user>` (auditd watch or EDR file events); process `crontab`.
- Cleanup: `crontab -l | grep -v <MARKER> | crontab -`.

### T1098.004 SSH Authorized Keys
- Command: append a **throwaway** public key with comment `<MARKER>` to `~/.ssh/authorized_keys` of a test user.
- Telemetry: file modification event on `authorized_keys`.
- Cleanup: remove the line containing `<MARKER>`; delete the throwaway key pair.

### T1059.004 Unix shell: reverse-shell pattern (no network)
- Command: `bash -c 'echo "bash -i >& /dev/tcp/127.0.0.1/9 0>&1" > /tmp/<MARKER>.txt'` tests file-content rules only. For process rules, connect to a listener on an approved test host only.
- Cleanup: delete file, kill listener.

## Cloud / identity (use test tenant or test accounts)

| Technique | Benign test | Telemetry | Cleanup |
|---|---|---|---|
| T1098.001 Additional Cloud Credentials | Create a new access key / client secret on a **test** principal | Cloud audit log (CreateAccessKey / "Add service principal credentials") | Delete the key/secret |
| T1078.004 Cloud Accounts | Sign-in to test account from an unusual (approved VPN) location | IdP sign-in logs | None |
| T1110.003 Password Spraying | ≤ 10 failed logins across 10 **test** accounts in 5 min | IdP sign-in failures | Unlock accounts |
| T1562.008 Disable or Modify Cloud Logs | Stop logging on a **test-only** trail/diagnostic setting | Cloud audit log | Re-enable immediately; verify |
| T1530 Data from Cloud Storage | Mass list/get on a test bucket | Data-plane access logs (if enabled) | None |

## Never in this catalog
Real ransomware, real credential theft from production, AV/EDR uninstall on shared hosts, worming lateral
movement, real exfiltration to the internet, destructive wipes. Those need a dedicated isolated range and a
separate engagement.
