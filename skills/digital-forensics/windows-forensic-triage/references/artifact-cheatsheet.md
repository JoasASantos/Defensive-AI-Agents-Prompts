# Windows artifact cheat sheet

Paths assume the system volume is mounted/extracted at `<C>`. Parser names are **examples** of free,
vendor-neutral DFIR tooling (Eric Zimmerman tools = "EZ"). Retention values are typical defaults and vary
by build, configuration and activity volume; confirm on the evidence.

## Collection (examples)
```
# KAPE: triage targets from a live system or mounted image, to a VHDX container with hashes
kape.exe --tsource C: --tdest E:\case123\tout --target KapeTriage --vhdx WS-0142 --zv false
# Velociraptor offline collector (build in GUI) or server artifact:
#   Windows.KapeFiles.Targets  (args: KapeTriage=Y)   Windows.EventLogs.Hayabusa   Windows.Sys.Users
# Hash the output immediately
Get-FileHash -Algorithm SHA256 E:\case123\tout\*.vhdx | Export-Csv E:\case123\hashes.csv
```
Record collector version, operator, start/end UTC, and the collector's own process names (KAPE, `velociraptor.exe`)
so their Prefetch/4688/4624 footprint is excluded later.

## Evidence of execution
| Artifact | Location | Parser | Proves | Does NOT prove / caveats | Retention |
|---|---|---|---|---|---|
| Prefetch | `<C>\Windows\Prefetch\*.pf` | PECmd | Program executed; run count; last 8 run times (Win8+); files/dirs referenced in first ~10 s; volume info | Disabled on many servers/VMs (`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters\EnablePrefetcher`). Hash in name = path hash (different paths → different .pf). Creation time of .pf ≈ first run (−10 s) | 1024 files (Win8+), 128 (Win7) |
| Amcache | `<C>\Windows\appcompat\Programs\Amcache.hve` (+ `.LOG1/.LOG2`) | AmcacheParser, RECmd | File present; full path; SHA-1 (first 31,457,280 bytes); PE version info, publisher; installed programs; drivers | Not proof of execution. Key last-write time ≠ execution time | Until cleanup; often months |
| Shimcache / AppCompatCache | `SYSTEM\ControlSet00x\Control\Session Manager\AppCompatCache` | AppCompatCacheParser | Path was present/evaluated; order (newest first); file last-modified time | **Not execution on Win10/11.** Only flushed to hive on shutdown: live-system entries missing unless extracted from memory | 1024 entries |
| BAM / DAM | `SYSTEM\ControlSet00x\Services\bam\State\UserSettings\<SID>` (1809+), `...\bam\UserSettings\<SID>` (1709–1803) | RECmd (BAM plugin) | Last execution time of a path per user SID | Only last time; entries older than ~1 week may be pruned at boot | ~7 days |
| UserAssist | `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` | RECmd, Registry Explorer | GUI launch via Explorer by that user; run count; focus count/time; last run | ROT13-encoded names; no CLI/service runs | Until cleared |
| SRUM | `<C>\Windows\System32\SRU\SRUDB.dat` (+ `SOFTWARE` hive for names) | SrumECmd | Per-app, per-user hourly CPU/foreground time and network bytes sent/received; network connectivity | Destination of traffic; entries written ~hourly (recent hour may be missing on live copy) | ~30–60 days |
| RecentFileCache.bcf | `<C>\Windows\AppCompat\Programs\RecentFileCache.bcf` (Win7 only) | RecentFileCacheParser | Recently created/executed executables | Win7/2008R2 only | Small |
| Security 4688 / Sysmon 1 | `Security.evtx`, `Microsoft-Windows-Sysmon%4Operational.evtx` | EvtxECmd, Hayabusa, Chainsaw | Process creation, command line (if enabled), parent, user, integrity; Sysmon adds hashes, ProcessGuid | 4688 command line needs `Include command line in process creation events` policy | Log size bound (often days) |
| PowerShell | `Microsoft-Windows-PowerShell%4Operational.evtx` (4103, 4104), `Windows PowerShell.evtx` (400/403/600) | EvtxECmd | Script blocks (4104, auto-logged "suspicious" blocks even without full logging), engine start with host app | Content may be split across multiple 4104 parts (`MessageNumber`/`MessageTotal`) | Log size bound |
| PSReadLine history | `<C>\Users\<u>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt` | text | Interactive PS commands typed by that user | No timestamps; only console host; can be disabled/deleted | 4096 lines |
| Defender | `Microsoft-Windows-Windows Defender%4Operational.evtx`; `<C>\ProgramData\Microsoft\Windows Defender\Support\MPLog-*.log`; `...\Scans\History\Service\DetectionHistory` | EvtxECmd, text | Detections (1116/1117), threat name, path, process; MPLog shows file scans and process image paths (useful execution hint) | Quarantine copies in `...\Quarantine` are encrypted (decode offline only) | Varies |

## File and folder access
| Artifact | Location | Parser | Proves | Caveats |
|---|---|---|---|---|
| LNK files | `<C>\Users\<u>\AppData\Roaming\Microsoft\Windows\Recent\*.lnk`, Office `...\Microsoft\Office\Recent` | LECmd | User opened target; target path, size, MAC times; volume serial + type; NetBIOS name and MAC of the creating host (tracker block) | LNK creation ≈ first open, modification ≈ last open |
| JumpLists | `...\Recent\AutomaticDestinations\*.automaticDestinations-ms`, `CustomDestinations` | JLECmd | Per-application recently opened files (AppID identifies app), with access counts and times | AppID lookup needed |
| ShellBags | `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU`, `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` | SBECmd, ShellBags Explorer | Folders browsed (local, removable, network, inside ZIP), even if deleted | Not file opens; timestamps are folder MAC at time of browse |
| RecentDocs / OpenSaveMRU / LastVisitedMRU | `NTUSER.DAT\...\Explorer\RecentDocs`, `ComDlg32\OpenSavePidlMRU`, `LastVisitedPidlMRU` | RECmd | Files opened/saved via dialogs, app that used dialog | MRU order, only last-write of key timed |
| TypedPaths / WordWheelQuery / RunMRU | `NTUSER.DAT\...\Explorer\TypedPaths`, `WordWheelQuery`, `RunMRU` | RECmd | Paths typed in Explorer, search terms, Win+R commands | |
| $MFT | `<C>\$MFT` | MFTECmd | All files: `$STANDARD_INFORMATION` and `$FILE_NAME` MACB, size, parent, resident data, ADS (`Zone.Identifier` with `HostUrl`/`ReferrerUrl`) | `$SI` easily timestomped; compare to `$FN`; `$SI` with zero sub-second precision is suspicious |
| $UsnJrnl:$J | `<C>\$Extend\$UsnJrnl:$J` | MFTECmd | File create/rename/delete/data-change sequences with timestamps | Rolls quickly on busy volumes (often days); `fsutil usn deletejournal` = anti-forensics |
| $LogFile | `<C>\$LogFile` | LogFileParser | Recent low-level MFT changes | Very short retention |
| Volume Shadow Copies | `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN` | vshadowmount, KAPE `--vss` | Older versions of every artifact above | Deleted by ransomware precursors |

## Persistence locations (check all, every user hive)
| Mechanism | Location / evidence | ATT&CK |
|---|---|---|
| Run keys | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run(Once)`, `WOW6432Node` variant, `NTUSER.DAT\...\Run(Once)`, `...\Policies\Explorer\Run` | T1547.001 |
| Startup folder | `<C>\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`, `<C>\Users\<u>\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup` | T1547.001 |
| Services | `SYSTEM\ControlSet00x\Services\<name>` (`ImagePath`, `Parameters\ServiceDll`, `Start`, `ObjectName`); System 7045; Security 4697 | T1543.003 |
| Scheduled tasks | `<C>\Windows\System32\Tasks\**` XML; `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree` and `\Tasks` (a Tree entry without `SD` value = hidden task); Security 4698/4702; TaskScheduler/Operational 106/140/141/200/201 | T1053.005 |
| WMI event subscription | `<C>\Windows\System32\wbem\Repository\OBJECTS.DATA` (`__EventFilter`, `CommandLineEventConsumer`, `ActiveScriptEventConsumer`, `__FilterToConsumerBinding`); WMI-Activity/Operational 5861 | T1546.003 |
| Winlogon | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` `Userinit`, `Shell`, `Notify` | T1547.004 |
| IFEO / SilentProcessExit | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>` `Debugger`, `GlobalFlag`; `...\SilentProcessExit\<exe>` `MonitorProcess` | T1546.012 |
| Accessibility features | `sethc.exe`, `utilman.exe`, `osk.exe` replaced or IFEO debugger | T1546.008 |
| AppInit / AppCert DLLs | `...\Windows NT\CurrentVersion\Windows` `AppInit_DLLs`; `SYSTEM\...\Control\Session Manager\AppCertDlls` | T1546.010, T1546.009 |
| LSA packages | `SYSTEM\...\Control\Lsa` `Security Packages`, `Authentication Packages`, `Notification Packages` | T1547.005, T1556.002 |
| COM hijack | `NTUSER.DAT`/`UsrClass.dat\Software\Classes\CLSID\{…}\InprocServer32` overriding HKLM | T1546.015 |
| BITS jobs | `<C>\ProgramData\Microsoft\Network\Downloader\qmgr.db` (Win10+); Bits-Client/Operational 3, 59, 60 | T1197 |
| Office add-ins / templates | `...\Microsoft\Word\STARTUP`, `Normal.dotm`, `HKCU\Software\Microsoft\Office\<ver>\<app>\Addins` | T1137 |
| New accounts | SAM hive, Security 4720/4722/4732 | T1136.001 |
| Port monitors / print processors | `SYSTEM\...\Control\Print\Monitors` | T1547.010 |

## Accounts, logons, remote access
| Artifact | Location | Notes |
|---|---|---|
| SAM | `<C>\Windows\System32\config\SAM` | Local users, RID, last login, password last set, login count |
| ProfileList | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList` | SID → profile path; profile folder creation ≈ first interactive logon |
| RDP client history | `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers` and `Default` (MRU); `Default.rdp`; bitmap cache `...\AppData\Local\Microsoft\Terminal Server Client\Cache\*.bmc`/`bcache*.bin` (bmc-tools) | Outbound RDP from this host |
| Remote access tools | Prefetch/Amcache/services for AnyDesk, TeamViewer, ScreenConnect, Atera, Splashtop; logs e.g. `%ProgramData%\AnyDesk\ad_svc.trace`, TeamViewer `Connections_incoming.txt` | Commonly abused (T1219) |
| PSReadLine, cmd history | See execution table | |

## USB / removable media
| Artifact | Location | Proves |
|---|---|---|
| USBSTOR | `SYSTEM\ControlSet00x\Enum\USBSTOR\<Disk&Ven&Prod&Rev>\<serial>` (+ `Properties\{83da6326-97a6-4088-9453-a1923f573b29}\0064/0066/0067` first install / last arrival / last removal) | Device class, vendor, product, serial, times |
| USB | `SYSTEM\...\Enum\USB\VID_xxxx&PID_xxxx\<serial>` | VID/PID (also phones/MTP) |
| MountedDevices | `SYSTEM\MountedDevices` | Drive letter / volume GUID mapping |
| MountPoints2 | `NTUSER.DAT\...\Explorer\MountPoints2\{GUID}` | Which **user** had the volume mounted |
| Windows Portable Devices | `SOFTWARE\Microsoft\Windows Portable Devices\Devices` | Friendly volume name |
| EMDMgmt | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt` | Volume serial number (non-SSD systems, ReadyBoost) |
| setupapi.dev.log | `<C>\Windows\INF\setupapi.dev.log` | First install time of device |
| Partition/Diagnostic 1006 | `Microsoft-Windows-Partition%4Diagnostic.evtx` | Connect events with VBR/partition table (VSN extractable), Win10 1709+ |
| Kernel-PnP 400/410, DriverFrameworks-UserMode 2003/2100 | evtx | Connect/disconnect (driver-dependent) |
Link: LNK/JumpList `DriveType=Removable` + `VolumeSerialNumber` ↔ VSN from 1006/EMDMgmt → which files were opened from that device.

## Browser
| Browser | Location | Tables / notes |
|---|---|---|
| Chrome / Edge (Chromium) | `<C>\Users\<u>\AppData\Local\Google\Chrome\User Data\<Profile>\History`, `...\Microsoft\Edge\User Data\<Profile>\History` | SQLite `urls`, `visits` (WebKit time: µs since 1601-01-01 UTC), `downloads`, `downloads_url_chains`; `Login Data`, `Cookies`, `Web Data`, `Extensions\` |
| Firefox | `<C>\Users\<u>\AppData\Roaming\Mozilla\Firefox\Profiles\<p>\places.sqlite` | `moz_places`, `moz_historyvisits` (PRTime: µs since Unix epoch), downloads in `moz_annos` |
| Zone.Identifier ADS | `$MFT` / `file:Zone.Identifier` | `ZoneId=3`, `HostUrl`, `ReferrerUrl` of downloaded files (MOTW, ATT&CK T1553.005 when bypassed via ISO/VHD/ZIP containers) |
Parsers: Hindsight, BrowsingHistoryView, KAPE `!SQLECmd` maps, Velociraptor `Windows.Applications.Chrome.History`.

## Timestamp quick reference
| Format | Epoch / unit |
|---|---|
| FILETIME (registry, $MFT, EVTX) | 100-ns intervals since 1601-01-01 UTC |
| WebKit/Chromium | µs since 1601-01-01 UTC |
| Firefox PRTime | µs since 1970-01-01 UTC |
| Prefetch/LNK | FILETIME (UTC) |
| setupapi.dev.log | **local time** of host |
| PSReadLine | none |
| Registry key last-write | Only the key, not individual values |
