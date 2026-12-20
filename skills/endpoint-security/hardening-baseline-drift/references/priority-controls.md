# Attack-relevant priority controls

Expected values are the hardened state. Registry paths and GUIDs come from Microsoft documentation and CIS
benchmarks; **verify against the current baseline version you use** before enforcing. ATT&CK IDs indicate
the technique the control mitigates or makes harder.

## Windows

| Control | Expected (effective) | Weight | Mitigates |
|---|---|---|---|
| LSA protection | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = 1` (or 2) | 3 | T1003.001 LSASS dumping |
| Credential Guard | VBS + Credential Guard running (`Win32_DeviceGuard` SecurityServicesRunning contains 1) | 3 | T1003.001, T1550.002 |
| WDigest plaintext creds off | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 0` (or absent on modern OS) | 3 | T1003.001 |
| Local admin password management | Windows LAPS (or legacy LAPS) policy applied; password age within policy; read access restricted | 3 | T1078.003, T1550.002 (shared local admin reuse) |
| SMB signing | Server: `LanmanServer\Parameters\RequireSecuritySignature = 1`; client: `LanmanWorkstation\Parameters\RequireSecuritySignature = 1` (at least on DCs and servers) | 3 | T1557.001 NTLM relay |
| SMBv1 removed | Feature `SMB1Protocol` disabled/removed | 3 | Wormable exploits (e.g. EternalBlue class), T1210 |
| LLMNR off | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast = 0` | 3 | T1557.001 |
| NBT-NS off | NetBIOS over TCP/IP disabled per adapter (DHCP option or `NetbiosOptions = 2`) | 3 | T1557.001 |
| NTLMv1 / LM off | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel = 5` | 2 | T1557.001, offline cracking |
| ASR rules in block | See ASR table below | 3 | T1566.001 follow-on, T1003.001, T1047 |
| Office macros from internet blocked | Office policy "Block macros from running in Office files from the Internet" enabled | 3 | T1204.002 |
| PowerShell script block logging | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging = 1` | 2 | Detection of T1059.001 |
| Process creation with command line | Audit Process Creation = Success; `...\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1` | 2 | Detection |
| PowerShell v2 removed | Feature `MicrosoftWindowsPowerShellV2Root` disabled | 2 | Logging bypass (downgrade) |
| Host firewall | All profiles enabled, inbound default block | 2 | T1021 lateral movement |
| RDP NLA | `...\Terminal Server\WinStations\RDP-Tcp\UserAuthentication = 1` | 2 | T1021.001 |
| BitLocker | OS volume protected, TPM (+PIN on laptops if policy) | 2 | Physical theft, T1006 |
| Print Spooler off on DCs | Service `Spooler` disabled on DCs | 2 | Coerced authentication / PrintNightmare class |
| Attack-surface services | WinRM/remote registry restricted to admin networks | 1–2 | T1021.006 |

### ASR rules (GUIDs; verify in Microsoft "Attack surface reduction rules reference")
| Rule | GUID |
|---|---|
| Block credential stealing from the Windows local security authority subsystem (lsass.exe) | `9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2` |
| Block all Office applications from creating child processes | `d4f940ab-401b-4efc-aadc-ad5f3c50688a` |
| Block Office applications from creating executable content | `3b576869-a4ec-4529-8536-b80a7769e899` |
| Block Office applications from injecting code into other processes | `75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84` |
| Block Win32 API calls from Office macros | `92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b` |
| Block executable content from email client and webmail | `be9ba2d9-53ea-4cdc-84e5-9b1eeee46550` |
| Block JavaScript or VBScript from launching downloaded executable content | `d3e037e1-3eb8-44c8-a917-57927947596d` |
| Block execution of potentially obfuscated scripts | `5beb7efe-fd9a-4556-801d-275e5ffc04cc` |
| Block abuse of exploited vulnerable signed drivers | `56a863a9-875e-4185-98a7-b882c64b5ce5` |
| Block persistence through WMI event subscription | `e6db77e5-3df2-4cf1-b95a-636979351e5b` |
| Block process creations originating from PSExec and WMI commands | `d1e49aac-8f56-4280-b9ba-993a6d77406c` (audit first: breaks some management tools) |
| Block untrusted and unsigned processes that run from USB | `b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4` |
| Block Adobe Reader from creating child processes | `7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c` |
| Use advanced protection against ransomware | `c1db55ab-c21a-4637-bb3f-a12568109d35` |

ASR state values: `0` disabled, `1` block, `2` audit, `6` warn. Third-party EDRs have equivalent
"behavioral prevention" policies; map them to these intents when Defender ASR is not used.

## Linux

| Control | Expected | Weight | Mitigates |
|---|---|---|---|
| SSH root login | `PermitRootLogin no` (or `prohibit-password` with justification) via `sshd -T` | 3 | T1110, T1021.004 |
| SSH password auth | `PasswordAuthentication no` on internet-facing hosts | 3 | T1110 |
| sudo | No `NOPASSWD: ALL` for humans; no world-writable files referenced in sudoers | 2 | T1548.003 |
| MAC | SELinux `Enforcing` / AppArmor profiles enforced | 2 | Post-exploitation containment |
| auditd / EDR telemetry | auditd running with execve rules, or equivalent sensor | 2 | Detection |
| Kernel | `kernel.kptr_restrict >= 1`, `kernel.yama.ptrace_scope >= 1`, `fs.suid_dumpable = 0`, `net.ipv4.conf.all.accept_redirects = 0` | 2 | T1055.008, info leak |
| Mount options | `/tmp`, `/dev/shm` with `noexec,nosuid,nodev` where workloads allow | 2 | Staging in temp dirs |
| Patching | Automatic security updates or managed patching | 2 | Exploitation |
| Firewall | nftables/iptables/firewalld default deny inbound | 2 | T1021 |

## macOS

| Control | Expected | Weight | Mitigates |
|---|---|---|---|
| SIP | `csrutil status` → enabled | 3 | T1562.001, persistence |
| Gatekeeper | `spctl --status` → assessments enabled | 2 | T1553.001 |
| FileVault | On, recovery key escrowed in MDM | 2 | Physical theft |
| Firewall | Enabled, stealth mode on laptops | 2 | T1021 |
| MDM enrollment | Supervised/enrolled, profiles present | 2 | Control assurance |
| Automatic security updates (XProtect/RSR) | Enabled | 2 | Exploitation |
| Admin rights | Standard users not local admin | 2 | T1548 |
