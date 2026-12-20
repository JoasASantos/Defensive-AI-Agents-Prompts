# Windows event IDs by investigation question

Channel names are as they appear in `winevt\Logs` (`%4` = `/`). Many events require audit policy
(Advanced Audit Policy) or Sysmon to be configured; absence may mean "not logged", not "did not happen".

## Logons and authentication (Security.evtx)
| ID | Meaning | Key fields / tips |
|---|---|---|
| 4624 | Successful logon | `LogonType`: 2 interactive, 3 network, 4 batch, 5 service, 7 unlock, 8 network-cleartext, 9 new-credentials (`runas /netonly`, also seen with some pass-the-hash tooling), 10 RemoteInteractive (RDP), 11 cached; `IpAddress`, `WorkstationName`, `TargetLogonId`, `LogonProcessName`, `AuthenticationPackageName` (NTLM vs Kerberos), `ElevatedToken` |
| 4625 | Failed logon | `Status`/`SubStatus`: `0xC000006A` bad password, `0xC0000064` unknown user, `0xC0000234` locked, `0xC0000072` disabled |
| 4634 / 4647 | Logoff / user-initiated logoff | Pair with `TargetLogonId` to get session duration |
| 4648 | Logon with explicit credentials | Source host using alternate creds (`runas`, PsExec `-u`, lateral movement) |
| 4672 | Special privileges assigned | Admin-equivalent logon; correlate to 4624 by `SubjectLogonId` |
| 4768 / 4769 / 4771 | Kerberos TGT / service ticket / pre-auth failed (DCs) | 4769 with `TicketEncryptionType=0x17` (RC4) for many SPNs → Kerberoasting (T1558.003) |
| 4776 | NTLM credential validation | On DC or local SAM; `Workstation` field |
| 4778 / 4779 | RDP session reconnected / disconnected | `ClientName`, `ClientAddress` |

## Account and group management (Security.evtx)
| ID | Meaning |
|---|---|
| 4720 | User account created |
| 4722 / 4725 / 4726 | Account enabled / disabled / deleted |
| 4723 / 4724 | Password change attempt / reset by another account |
| 4728 / 4732 / 4756 | Member added to global / local (e.g. Administrators) / universal security group |
| 4738 | User account changed |
| 4794 | DSRM password set attempt |

## Process, services, tasks
| Channel | ID | Meaning |
|---|---|---|
| Security | 4688 / 4689 | Process created / exited (`NewProcessName`, `CommandLine`, `ParentProcessName`, `TokenElevationType`) |
| Security | 4697 | Service installed |
| System | 7045 | New service installed (`ServiceName`, `ImagePath`, `ServiceType`, `StartType`, `AccountName`) |
| System | 7036 / 7040 | Service state change / start type changed |
| Security | 4698 / 4699 / 4700 / 4701 / 4702 | Scheduled task created / deleted / enabled / disabled / updated (contains task XML) |
| TaskScheduler/Operational | 106 / 140 / 141 / 200 / 201 | Task registered / updated / deleted / action started / action completed |
| WMI-Activity/Operational | 5857 / 5860 / 5861 | Provider load / temporary / **permanent** event subscription |
| Bits-Client/Operational | 3 / 59 / 60 | Job created / transfer started (URL) / stopped |

## PowerShell and WinRM
| Channel | ID | Meaning |
|---|---|---|
| PowerShell/Operational | 4104 | Script block logging (decoded script text; `Level=Warning` = auto-flagged suspicious) |
| PowerShell/Operational | 4103 | Module/pipeline logging |
| Windows PowerShell | 400 / 403 / 600 | Engine start/stop (`HostApplication` shows full command line, incl. `-enc`), provider start; 400 with `EngineVersion=2.0` = downgrade |
| WinRM/Operational | 6 / 91 / 168 | Session created (client side) / shell request (server side) / authenticating user |

## RDP
| Channel | ID | Meaning |
|---|---|---|
| TerminalServices-RemoteConnectionManager/Operational | 1149 | Network authentication succeeded (user, source IP) — before full logon |
| TerminalServices-LocalSessionManager/Operational | 21 / 22 / 23 / 24 / 25 | Logon / shell start / logoff / disconnect / reconnect (source IP) |
| RemoteDesktopServices-RdpCoreTS/Operational | 131 / 98 | Inbound connection accepted (source IP:port) / connection established |
| TerminalServices-RDPClient/Operational | 1024 / 1102 / 1029 | Outbound: connecting to server / server IP / username hash (base64 SHA-256 of user name) |
| Security | 4624 type 10 (or 7 on reconnect), 4778/4779 | Logon and reconnects |

## Network shares and lateral movement
| Channel | ID | Meaning |
|---|---|---|
| Security | 5140 | Network share accessed (`ShareName` e.g. `\\*\ADMIN$`, `C$`, `IPC$`) |
| Security | 5145 | Detailed file share access (`RelativeTargetName`, e.g. `PSEXESVC.exe`, `svcctl` named pipe) |
| Security | 5156 / 5158 | WFP connection allowed / bind (if audited) |
| SMBServer/Security | 551 | SMB auth failure |

## Defense evasion / anti-forensics
| Channel | ID | Meaning |
|---|---|---|
| Security | 1102 | Security log cleared (`SubjectUserName`) |
| System | 104 | Other log cleared (log name in event) |
| Security | 4719 | Audit policy changed |
| Security | 4616 | System time changed |
| Windows Defender/Operational | 5001 / 5007 / 5013 / 1116 / 1117 / 1118 / 1119 | RTP disabled / config changed (exclusions) / tamper protection blocked change / detection / action taken / action failed |
| Sysmon | 4 / 16 | Sysmon service state / config change |
| System | 6005 / 6006 / 6008 / 1074 | Event log start / stop / unexpected shutdown / shutdown initiator |

## Sysmon (Microsoft-Windows-Sysmon/Operational)
| ID | Meaning |
|---|---|
| 1 | Process create (hashes, `ProcessGuid`, `ParentProcessGuid`, `CommandLine`, `OriginalFileName`) |
| 3 | Network connection (`DestinationIp`, `DestinationPort`, `Image`) |
| 7 | Image (DLL) loaded |
| 8 | CreateRemoteThread |
| 10 | Process access (`TargetImage` = lsass.exe, `GrantedAccess` e.g. `0x1010`, `0x1410`, `0x1FFFFF`) |
| 11 | File create |
| 12 / 13 / 14 | Registry key create-delete / value set / rename |
| 15 | FileCreateStreamHash (ADS, `Zone.Identifier`) |
| 17 / 18 | Named pipe created / connected |
| 19 / 20 / 21 | WMI filter / consumer / binding |
| 22 | DNS query |
| 23 / 26 | File delete archived / logged |
| 25 | Process tampering (hollowing / herpaderping) |

## USB / devices
| Channel | ID | Meaning |
|---|---|---|
| Partition/Diagnostic | 1006 | Device connect with partition/VBR data (volume serial) |
| Kernel-PnP/Configuration | 400 / 410 / 420 | Device configured / started / deleted |
| DriverFrameworks-UserMode/Operational | 2003 / 2100 / 2102 | Connect/disconnect (disabled by default) |
| Security | 6416 | New external device recognized (Audit PNP Activity) |
