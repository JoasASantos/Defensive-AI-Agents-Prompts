# Linux artifact cheat sheet

Paths vary by distro family: **Debian/Ubuntu** (D) vs **RHEL/CentOS/Rocky/Alma/Amazon Linux/Fedora** (R)
vs **SUSE** (S) vs **Alpine** (A, busybox, OpenRC). `<root>` = mounted image root or UAC `[root]` dir.

## Authentication and sessions
| Artifact | Location | Proves | Caveats |
|---|---|---|---|
| auth log | D: `/var/log/auth.log*`; R: `/var/log/secure*`; S: `/var/log/messages` or journal | SSH accepted/failed logins, sudo `COMMAND=`, su, useradd/groupadd, PAM messages | Classic syslog format has no year/TZ; rotated `.1`, `.gz`; can be edited |
| systemd journal | `/var/log/journal/<machine-id>/*.journal` (persistent) or `/run/log/journal` (volatile, lost on reboot) | Everything above + service stdout/stderr, kernel messages, boot list | Read offline with `journalctl -D <dir> -o json --utc`; binary corruption = tampering hint (`journalctl --verify`) |
| wtmp / btmp | `/var/log/wtmp`, `/var/log/btmp` | Successful / failed logins, reboots (`last -f`, `lastb -f`, `utmpdump`) | Binary; easily wiped (zero size or gaps between reboot records are suspicious) |
| utmp | `/run/utmp` (or `/var/run/utmp`) | Currently logged-in sessions | Volatile |
| lastlog | `/var/log/lastlog` (or `lastlog2` db on newer distros) | Last login per UID | Sparse file |
| SSH server config | `/etc/ssh/sshd_config`, `/etc/ssh/sshd_config.d/*` | `PermitRootLogin`, `PasswordAuthentication`, `AuthorizedKeysFile`, `AuthorizedKeysCommand`, `ForceCommand` | Attacker may add alternate key files |
| SSH keys | `~/.ssh/authorized_keys`, `authorized_keys2`, `~/.ssh/id_*`, `~/.ssh/known_hosts`, `/root/.ssh/` | Who can log in with keys (T1098.004); outbound SSH targets (known_hosts, may be hashed) | Key comment field is attacker-controlled; check mtime/ctime |
| sudo | `/etc/sudoers`, `/etc/sudoers.d/*`, sudo I/O logs if `log_input/log_output` | Privilege rules; `NOPASSWD` additions | |
| Accounts | `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow` | UID 0 duplicates, new accounts, shells on service accounts, password change dates (shadow field 3 = days since epoch) | Compare with `-` backup files (`/etc/passwd-`) |
| auditd | `/var/log/audit/audit.log*` | execve with full args, file watches, auth (`USER_LOGIN`, `USER_AUTH`), `ausearch -i` | Only what rules cover; epoch timestamps (`msg=audit(1734567890.123:456)`) |

## Execution and user activity
| Artifact | Location | Notes |
|---|---|---|
| Shell history | `~/.bash_history`, `~/.zsh_history`, `~/.ash_history` (A), `~/.local/share/fish/fish_history` | Written at shell exit; no timestamps unless `HISTTIMEFORMAT` (bash writes `#<epoch>` lines) or zsh `EXTENDED_HISTORY`; check for symlink to `/dev/null`, zero size with recent mtime |
| Other histories | `~/.python_history`, `~/.mysql_history`, `~/.psql_history`, `~/.rediscli_history`, `~/.node_repl_history`, `~/.lesshst`, `~/.viminfo` (files edited, search strings), `~/.wget-hsts` (hosts contacted over HTTPS by wget) | Useful corroboration |
| Recently used (desktop) | `~/.local/share/recently-used.xbel` | GUI file access |
| Package logs | D: `/var/log/dpkg.log*`, `/var/log/apt/history.log*`, `term.log`; R: `/var/log/dnf.rpm.log`, `/var/log/yum.log`, `rpm -qa --last` | Tools installed by attacker (`gcc`, `nmap`, `masscan`, `socat`) and legit upgrades explaining `(deleted)` exes |
| Process accounting | `/var/log/account/pacct` or `/var/account/pacct` (`lastcomm`, `sa`) | Only if `acct`/`psacct` enabled; command name only, no args |
| Coredumps | `/var/lib/systemd/coredump/`, `/var/crash/` | Crashing exploits / injected processes |
| Temp/staging | `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user/<uid>`, `/var/run`, hidden dirs (`.`-prefixed, `...`, names with spaces) | `/tmp` and `/dev/shm` may be tmpfs → lost on reboot |

## Persistence locations
| Mechanism | Locations | ATT&CK |
|---|---|---|
| cron | `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}/*`, D: `/var/spool/cron/crontabs/<user>`, R: `/var/spool/cron/<user>`, `/etc/anacrontab` | T1053.003 |
| at | `/var/spool/cron/atjobs` (D), `/var/spool/at` (R) | T1053.002 |
| systemd services | `/etc/systemd/system/**`, `/run/systemd/system/**`, `/usr/lib/systemd/system/**`, `/lib/systemd/system/**`, `~/.config/systemd/user/**`, `/etc/systemd/user/**`, `*.wants/` symlinks, drop-ins `*.service.d/*.conf` (`ExecStart=`/`ExecStartPre=` overrides) | T1543.002 |
| systemd timers | `*.timer` in the same dirs | T1053.006 |
| systemd generators | `/etc/systemd/system-generators/`, `/usr/lib/systemd/system-generators/` | T1543.002 |
| SysV / rc | `/etc/init.d/*`, `/etc/rc.local`, `/etc/rc.d/rc.local`, `/etc/rc*.d/S*` | T1037.004 |
| Shell init | `/etc/profile`, `/etc/profile.d/*.sh`, `/etc/bash.bashrc`, `/etc/bashrc`, `/etc/environment`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.zshrc`, `/etc/zsh/*` | T1546.004 |
| SSH | `authorized_keys` (+ `command=` options), `sshd_config` `AuthorizedKeysCommand`, `~/.ssh/rc`, `/etc/ssh/sshrc` | T1098.004 |
| Dynamic linker | `/etc/ld.so.preload`, `/etc/ld.so.conf.d/*`, `LD_PRELOAD` in `/etc/environment` or unit files | T1574.006 |
| PAM | `/etc/pam.d/*` (e.g. `pam_exec.so` lines), unknown `pam_*.so` in `/lib*/security/`, `/usr/lib*/security/` | T1556.003 |
| Kernel modules | `/etc/modules`, `/etc/modules-load.d/*.conf`, `/etc/modprobe.d/*` (`install` directives run commands), `/lib/modules/$(uname -r)/**/*.ko` | T1547.006 |
| udev | `/etc/udev/rules.d/*`, `/lib/udev/rules.d/*` (`RUN+=`) | T1546 (udev rules, sub-technique depends on ATT&CK version) |
| MOTD | `/etc/update-motd.d/*` (runs as root on SSH login) | T1037 |
| Accounts | New UID 0 or sudo-capable users | T1136.001 |
| setuid backdoors | `find / -perm -4000 -type f` outside package ownership | T1548.001 |
| Web shells | Web roots: `/var/www/**`, `/usr/share/nginx/html`, `/srv/**`, Tomcat `webapps/**`, app upload dirs | T1505.003 |
| Package hooks | D: `/etc/apt/apt.conf.d/*` (`APT::Update::Pre-Invoke`), `/var/lib/dpkg/info/*.postinst`; R: yum/dnf plugins | T1546 |
| Container | Images with modified entrypoint, privileged DaemonSets, CronJobs, static pod manifests `/etc/kubernetes/manifests/` | T1610, T1053.007 |
| Git hooks / CI | `.git/hooks/*`, runner config (`/etc/gitlab-runner/config.toml`, `~/actions-runner/`) | T1554 |

For every hit: `stat` (atime/mtime/ctime/birth), owner, package ownership (`dpkg -S <path>`, `rpm -qf <path>`),
content summary. Package-owned + verified digest = baseline; unowned in system dirs = suspicious.

## Processes (from `/proc`, captured by UAC `live_response/process/`)
| Artifact | What to look for |
|---|---|
| `/proc/<pid>/exe` (symlink) | `(deleted)`, `/memfd:` target, path in tmp dirs, mismatch with `comm` |
| `/proc/<pid>/cmdline` | NUL-separated args; can be overwritten by the process (masquerading as `[kworker]`) |
| `/proc/<pid>/comm`, `status` | `Name`, `PPid`, `Uid`, `CapEff`, `TracerPid` ≠ 0 (being ptraced) |
| `/proc/<pid>/environ` | `LD_PRELOAD`, `HISTFILE`, attacker env vars, secrets (redact) |
| `/proc/<pid>/maps` | rwx anonymous regions, libraries from `/tmp`/`/dev/shm` |
| `/proc/<pid>/fd/` | sockets (reverse shell: stdin/stdout/stderr → `socket:[inode]`), deleted files still open (recoverable by copying the fd) |
| `/proc/<pid>/cwd`, `root` | Working dir in tmp; `root` ≠ `/` → chroot/container |
| Kernel threads | True kernel threads have PPID 2, no `exe` link and empty `maps`; a "kernel thread" with an exe is fake |

## Network
| Artifact | Notes |
|---|---|
| `ss -tunap` / `netstat -anp` output | Listeners and established sessions with PID |
| `/proc/net/tcp`, `tcp6`, `udp` | Raw sockets (hex addresses); compare against `ss` to detect hiding |
| `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf` | Redirection of update or security domains |
| Firewall | `iptables-save`, `nft list ruleset`, `firewalld` zones |
| ARP/routes | `ip neigh`, `ip route` (pivot paths) |

## Kernel and rootkit hints
| Check | Indicator |
|---|---|
| `/proc/sys/kernel/tainted` | Non-zero; bit 12 (value 4096) = out-of-tree module, bit 13 (8192) = unsigned module |
| `dmesg` / journal `-k` | "module verification failed", "loading out-of-tree module taints kernel" |
| `lsmod` vs `/proc/modules` vs `/sys/module/` | Discrepancies = hiding |
| PIDs | `/proc` numeric dirs not listed by `ps` |
| `/etc/ld.so.preload` | Exists with unknown library (userland rootkit hiding files/processes) |
| Package integrity | `rpm -Va`, `debsums -ac`, `dpkg --verify` mismatches on `ps`, `ls`, `ss`, `netstat`, `top`, `find`, `lsof`, `sshd`, libc, libpam |
| eBPF | `bpftool prog list`, `bpftool map list` — unexpected programs (eBPF rootkits) |

## Web servers and applications
| Server | Logs | Notes |
|---|---|---|
| Nginx | `/var/log/nginx/access.log*`, `error.log*` | Default combined format, local time with offset |
| Apache | D: `/var/log/apache2/`; R: `/var/log/httpd/` | `access_log`, `error_log`, `ssl_request_log` |
| Tomcat | `$CATALINA_BASE/logs/localhost_access_log.*.txt`, `catalina.out` | Manager app uploads (`/manager/html/upload`) = WAR deploy webshell |
| PHP-FPM | `/var/log/php*-fpm.log` | Worker errors around exploitation |
| App frameworks | Laravel `storage/logs/`, Django/Gunicorn logs, Node PM2 `~/.pm2/logs/` | Stack traces revealing the exploited endpoint |
POST bodies are usually not logged; correlate with `waf.events` for payloads.

## Containers
| Artifact | Location |
|---|---|
| Docker containers | `/var/lib/docker/containers/<id>/config.v2.json`, `hostconfig.json` (Privileged, Binds), `<id>-json.log` (stdout) |
| Overlay diffs | `/var/lib/docker/overlay2/<id>/diff` (files added/changed in container) |
| containerd/CRI-O | `/var/lib/containerd/`, `/var/log/pods/`, `/var/log/containers/`, `crictl` |
| kubelet | `journalctl -u kubelet`, `/var/lib/kubelet/pods/` |
| Docker daemon | `journalctl -u docker` (image pulls, container create), `/etc/docker/daemon.json` |

## Timestamps
| Source | Format / TZ |
|---|---|
| syslog classic | `Mon DD HH:MM:SS` local time, no year → infer year from file mtime/rotation |
| rsyslog high-precision | RFC 3339 with offset |
| journal | µs since epoch UTC (`__REALTIME_TIMESTAMP`) |
| auditd | epoch seconds.ms |
| wtmp | epoch |
| bash history | `#<epoch>` lines if `HISTTIMEFORMAT` set |
| ext4 | atime/mtime/ctime + crtime (birth, via `stat` on newer coreutils or `debugfs -R 'stat <inode>'`); `relatime` makes atime unreliable |
| Web logs | local time with offset `[19/Dec/2026:10:15:32 -0300]` |
