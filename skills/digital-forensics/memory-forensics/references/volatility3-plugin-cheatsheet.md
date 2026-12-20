# Volatility 3 plugin cheat sheet

Commands are examples for Volatility 3 (`vol` / `vol.py`). Plugin availability changes between releases:
run `vol -h` to list what your build has, and record the version in the command log. Plugins marked
*(recent)* exist only in newer 2.x releases.

## General usage

```bash
# Always work on a hashed copy, write outputs to a separate case folder
sha256sum host01.raw > host01.raw.sha256
vol -f host01.raw -r json windows.pslist.PsList > out/pslist.json   # JSON renderer for automation
vol -f host01.raw -r csv  windows.netscan.NetScan > out/netscan.csv
vol -f host01.raw -o out/dumps windows.malfind.Malfind --dump        # -o sets the dump directory
vol -f host01.raw windows.pslist.PsList --pid 1234 5678              # filter by PID
vol -s ./symbols -f linux.lime banners.Banners                       # custom symbol dir
```

Useful global flags: `-r {quick,pretty,json,jsonl,csv}`, `-o <dir>`, `-s <symbol dir>`, `-p <plugin dir>`,
`--offline` (do not fetch symbols from the internet), `-vvv` (debug when output is empty).

## Framework / identification
| Plugin | Purpose | Notes |
|---|---|---|
| `windows.info.Info` | OS build, kernel base, `SystemTime` | Compare SystemTime with acquisition time (clock skew) |
| `banners.Banners` | Kernel banner strings (Linux/macOS) | Use to pick or build the matching ISF |
| `isfinfo.IsfInfo` | List available symbol tables | Confirms your ISF was found |
| `timeliner.Timeliner` | Aggregates timestamps from plugins that support it | Good feed for `timeline-builder` (body file option) |

## Windows: processes
| Plugin | What it shows | Interpretation / pitfalls |
|---|---|---|
| `windows.pslist.PsList` | Walks the active process list (EPROCESS links) | Misses unlinked (DKOM) processes. `--dump` extracts the exe |
| `windows.psscan.PsScan` | Pool-scans for EPROCESS structures | Finds hidden **and terminated** processes; check ExitTime |
| `windows.pstree.PsTree` | Parent/child tree | PPIDs can be reused: validate parent CreateTime < child CreateTime |
| `windows.psxview.PsXView` *(recent)* | Cross-view of process listings | Process absent from several views but in scan = strong DKOM signal |
| `windows.cmdline.CmdLine` | PEB command line | PEB is user-writable: can be spoofed; compare with EDR process-creation event |
| `windows.envars.Envars` | Environment variables | Odd `COMSPEC`, `PATH` hijack, injected variables |
| `windows.getsids.GetSIDs` | Token SIDs per process | SYSTEM-level cmd/PowerShell spawned from user apps → privilege escalation |
| `windows.privileges.Privs` | Token privileges | `SeDebugPrivilege` *enabled* in a non-admin tool is a credential-theft precursor |
| `windows.sessions.Sessions` | Logon session per process | Process in session 0 that should be interactive, or vice versa |

## Windows: code and modules
| Plugin | What it shows | Interpretation / pitfalls |
|---|---|---|
| `windows.malfind.Malfind` | Private, executable VADs with suspicious protection | JIT engines and security products are noisy. Strong when MZ/shellcode at start. `--dump` |
| `windows.vadinfo.VadInfo` | All VADs with protection and mapped file | Use to inspect a specific address range found elsewhere |
| `windows.dlllist.DllList` | DLLs in the PEB loader lists | Misses unlinked/reflective DLLs. `--dump` |
| `windows.ldrmodules.LdrModules` | VAD-mapped images vs the 3 loader lists | `InLoad/InInit/InMem` all False with a mapped path → unlinked DLL. Exe is normally absent from InInit (benign) |
| `windows.hollowprocesses.HollowProcesses` *(recent)* | Image VAD vs PEB/file mismatches | Direct hollowing indicator |
| `windows.suspicious_threads.SuspiciousThreads` *(recent)* | Threads starting outside image memory | Supports injection findings |
| `windows.thrdscan.ThrdScan` *(recent)* | Pool-scan threads | Orphan threads, start addresses |
| `windows.vadyarascan.VadYaraScan` | YARA over process VADs | `--yara-file rules.yar` / `--yara-rules "<string>"` (flag names vary by version) |
| `yarascan.YaraScan` | YARA over kernel/physical layer | Use for kernel or whole-image sweeps |
| `windows.verinfo.VerInfo` | PE version resources | Spot masquerading (OriginalFilename mismatch) |

## Windows: handles, files, registry
| Plugin | Purpose | Notes |
|---|---|---|
| `windows.handles.Handles` | Open handles per process | Always use `--pid`; full run is huge. Look for Process handles to lsass, named pipes, mutants |
| `windows.mutantscan.MutantScan` | Mutex objects | Malware-family mutex names (check TI) |
| `windows.filescan.FileScan` | FILE_OBJECTs in memory | Locate `*.dmp`, dropped tools, staged archives; records may be stale |
| `windows.dumpfiles.DumpFiles` | Extract cached files | `--virtaddr` / `--physaddr` / `--pid`; output can be partial (paged-out data zeroed) |
| `windows.mftscan.MFTScan` *(recent)* | MFT records resident in memory | Timestamps for timeline |
| `windows.registry.hivelist.HiveList` | Loaded hives | — |
| `windows.registry.printkey.PrintKey` | Read keys (`--key "Software\Microsoft\Windows\CurrentVersion\Run"`) | Volatile and cached keys only |
| `windows.registry.userassist.UserAssist` | UserAssist entries | Program execution evidence |
| `windows.hashdump.Hashdump`, `windows.lsadump.Lsadump`, `windows.cachedump.Cachedump` | Credential material | **Approval required**; redact output |

## Windows: network, services, kernel
| Plugin | Purpose | Notes |
|---|---|---|
| `windows.netscan.NetScan` | Pool-scan TCP/UDP endpoints and listeners | Includes closed entries (stale). Owner PID may be reused |
| `windows.netstat.NetStat` | Walks active connection tables | Fewer stale results; compare with netscan |
| `windows.svcscan.SvcScan` | Services from SCM memory | Binary in user-writable path, random names, `cmd /c` image paths |
| `windows.modules.Modules` | Loaded kernel modules (list walk) | Compare with modscan/driverscan |
| `windows.modscan.ModScan` / `windows.driverscan.DriverScan` | Pool-scan modules/drivers | In scan but not list → hidden driver |
| `windows.callbacks.Callbacks` | Kernel notify callbacks | Callbacks owned by unknown/unsigned modules; EDR callbacks removed → tampering |
| `windows.ssdt.SSDT` | System service table | Entries outside `ntoskrnl`/`win32k` → hook |
| `windows.cmdscan.CmdScan`, `windows.consoles.Consoles` *(recent)* | Console command history | Hands-on-keyboard commands |

## Linux
| Plugin | Purpose | Notes |
|---|---|---|
| `linux.pslist.PsList` | task_struct list | — |
| `linux.psscan.PsScan` *(recent)* | Scan for task_structs | Hidden process candidates |
| `linux.pstree.PsTree` | Tree | Reverse shells under web server/DB users |
| `linux.psaux.PsAux` | argv per process | argv is user-controllable (process can rewrite it) |
| `linux.bash.Bash` | bash history in memory (incl. unsaved) | Captures commands of sessions with `HISTFILE=/dev/null` |
| `linux.envars.Envars` | Environment | `LD_PRELOAD`, `HISTFILE`, `SSH_CONNECTION` source IP |
| `linux.proc.Maps` | Memory maps per process | `(deleted)` exe/so, `memfd:` mappings, rwx anonymous regions |
| `linux.elfs.Elfs` | ELF mappings | Dump ELF from memory |
| `linux.library_list.LibraryList` | Loaded libraries | Unexpected `.so` from `/tmp`, `/dev/shm` |
| `linux.malfind.Malfind` | Suspicious executable anonymous mappings | JIT (Java, node, browsers) noisy |
| `linux.lsof.Lsof` | Open files per process | Deleted files still open, sockets |
| `linux.sockstat.Sockstat` | Sockets per process | Raw/packet sockets (sniffers, port-knocking backdoors) |
| `linux.lsmod.Lsmod` | Module list | — |
| `linux.check_modules.Check_modules` | Modules in kobject list but not in module list | Hidden LKM |
| `linux.hidden_modules.Hidden_modules` *(recent)* | Scan for hidden modules | Strong rootkit signal |
| `linux.check_syscall.Check_syscall` | Syscall table entries | Entries pointing outside kernel text → hook (needs exact ISF) |
| `linux.check_idt.Check_idt` | IDT entries | Hooked interrupts |
| `linux.check_afinfo.Check_afinfo` | Network protocol op hooks | Hides sockets from `netstat`/`ss` |
| `linux.tty_check.tty_check` | TTY operation hooks | Keyloggers |
| `linux.keyboard_notifiers.Keyboard_notifiers` | Keyboard notifier chain | Kernel keyloggers |
| `linux.kmsg.Kmsg` | Kernel ring buffer | Module load messages, taint warnings ("module verification failed") |
| `linux.mountinfo.MountInfo` | Mounts per mount namespace | Container context, overlay mounts |
| `linux.capabilities.Capabilities` *(recent)* | Process capabilities | `CAP_SYS_ADMIN`/`CAP_SYS_MODULE` in containers |

## Symbols
- **Windows:** symbols (PDB → ISF) are fetched from the Microsoft symbol server on first run. For
  air-gapped labs, pre-populate the symbol cache or use an offline symbol pack, then run with `--offline`.
- **Linux:** need an ISF built for the exact kernel: `dwarf2json linux --elf vmlinux-<ver> --system-map
  System.map-<ver> > <ver>.json` then place it under `volatility3/symbols/linux/` (or `-s`). Debug
  kernels come from the distro debug-symbol repositories (`*-dbgsym`, `kernel-debuginfo`).
- Empty output, `Unsatisfied requirement`, or nonsensical names usually mean wrong symbols or a corrupt
  or incomplete image, not "nothing found".

## Pitfalls checklist
- [ ] Image hash verified and recorded before analysis.
- [ ] Volatility version and symbol source recorded.
- [ ] `psscan`-only entries checked for exit time before calling them hidden.
- [ ] `malfind` hits filtered for JIT/AV/EDR processes before reporting.
- [ ] `cmdline`/`psaux` treated as spoofable; compared with EDR process-creation telemetry.
- [ ] Stale `netscan`/`filescan` records not used as sole evidence.
- [ ] Image `SystemTime` vs real UTC offset documented.
- [ ] Credential plugin output redacted.
- [ ] All dumps hashed, password-zipped and stored outside the evidence folder.
