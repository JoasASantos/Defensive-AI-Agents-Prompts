# Linux live response: read-only command list

**Principles**
- Order of volatility (RFC 3227): memory → network/process state → logged-in users → temp filesystems → disk.
  If memory matters, capture it **first** (AVML or LiME; see `memory-forensics`), then run these commands.
- Every command changes something (atime, process table, shell history, `wtmp` for your login). Minimize,
  and record exactly what you ran, when (UTC) and as which user, so your footprint is not misread later.
- **Trusted binaries:** on a suspected compromise the host's `ps`, `ls`, `ss`, `netstat`, `lsof`, libc can be
  trojanized (check with `rpm -Va`/`debsums` later). Run statically linked tools from read-only external media
  or a mounted trusted toolkit (e.g. static `busybox`, a UAC release with its own `bin/`), and prefer reading
  `/proc` directly. Set `PATH` to the trusted toolkit only. If a kernel rootkit is suspected, nothing user-space
  is trustworthy: rely on memory + offline disk.
- Don't write output to the suspect disk. Write to a mounted external device or stream over the network
  (`... | ssh analyst@collector 'cat > file'`, `nc` to a collector), then hash it.
- Disable your own history: `unset HISTFILE; export HISTFILE=/dev/null` (record that you did it).
- Never: `kill`, `rm`, `chmod`, `mv`, `systemctl stop/restart`, package installs/updates, running found
  binaries/scripts, `rkhunter --update` on the host, or rebooting. Those are tier C/D decisions for a human.

## Preferred: UAC (Unix-like Artifacts Collector)
```
# from external media, output to external media; ir_triage profile collects live response + logs + bodyfile
./uac -p ir_triage /mnt/usb/out
# add memory with AVML first if available, or use the full profile on high-value hosts
./uac -a live_response/*,bodyfile/bodyfile.yaml,logs/* /mnt/usb/out
sha256sum /mnt/usb/out/uac-*.tar.gz > /mnt/usb/out/SHA256SUMS
```
UAC writes a `uac.log` with every command it ran; keep it with the evidence.
Velociraptor equivalents: `Linux.Collector` / `Generic.Collectors.File` plus `Linux.Sys.Pslist`,
`Linux.Network.Netstat`, `Linux.Sys.Crontab`, `Linux.Ssh.AuthorizedKeys`, `Linux.Syslog.SSHLogin`.

## Manual command list (run in this order; `T=` = trusted toolkit path)
```
# 0. Session record
date -u; uname -a; hostname; cat /etc/os-release; uptime; cat /proc/uptime
timedatectl 2>/dev/null; ls -l /etc/localtime; cat /etc/timezone 2>/dev/null
id; who -a; w; last -Faiwx -n 50; lastb -Faiw -n 50 2>/dev/null

# 1. Processes (read /proc directly as well as ps)
$T/ps auxwwf
$T/ps -eo pid,ppid,user,lstart,etimes,stat,args --sort=lstart
for p in /proc/[0-9]*; do pid=${p#/proc/}; printf '%s\t%s\t%s\n' "$pid" "$(readlink $p/exe 2>/dev/null)" "$(tr '\0' ' ' < $p/cmdline 2>/dev/null)"; done
ls -la /proc/*/exe 2>/dev/null | grep -E '\(deleted\)|memfd:'
grep -l LD_PRELOAD /proc/*/environ 2>/dev/null
cat /proc/<pid>/status /proc/<pid>/maps; ls -la /proc/<pid>/fd /proc/<pid>/cwd   # per suspicious PID
# preserve a deleted-but-running binary (copies from the open inode; no change to the process)
cp /proc/<pid>/exe /mnt/usb/out/pid<pid>.exe.bin && sha256sum /mnt/usb/out/pid<pid>.exe.bin

# 2. Network
$T/ss -tunap; $T/ss -xap | head -200
cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6
ip addr; ip route; ip neigh
iptables-save 2>/dev/null; nft list ruleset 2>/dev/null
cat /etc/hosts /etc/resolv.conf

# 3. Users and access
cat /etc/passwd /etc/group; awk -F: '$3==0' /etc/passwd
cat /etc/sudoers; ls -la /etc/sudoers.d/ && cat /etc/sudoers.d/*
for h in /root /home/*; do ls -la $h/.ssh 2>/dev/null; cat $h/.ssh/authorized_keys* 2>/dev/null; done
grep -Ei '^(PermitRootLogin|PasswordAuthentication|AuthorizedKeys)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null

# 4. Persistence
cat /etc/crontab; ls -la /etc/cron.*; cat /etc/cron.d/*; ls -la /var/spool/cron/ /var/spool/cron/crontabs/ 2>/dev/null
systemctl list-units --all --no-pager; systemctl list-timers --all --no-pager
systemctl list-unit-files --state=enabled --no-pager
find /etc/systemd /usr/lib/systemd /lib/systemd /run/systemd /home/*/.config/systemd -type f -newermt '<anchor-14d>' -ls 2>/dev/null
cat /etc/ld.so.preload 2>/dev/null; ls -la /etc/ld.so.conf.d/
ls -la /etc/profile.d/ /etc/update-motd.d/ /etc/init.d/; cat /etc/rc.local 2>/dev/null
grep -R "pam_exec" /etc/pam.d/ 2>/dev/null

# 5. Kernel
lsmod; cat /proc/modules; ls /sys/module | sort > /mnt/usb/out/sysmodule.txt
cat /proc/sys/kernel/tainted; dmesg -T 2>/dev/null | tail -500
command -v bpftool && bpftool prog list

# 6. Recently changed files in common staging/persistence paths (metadata only, no content read)
find /tmp /var/tmp /dev/shm /run /etc /root /home /var/www /usr/bin /usr/sbin /usr/lib/systemd /lib/systemd \
  -xdev -newermt '<anchor-7d>' -printf '%TY-%Tm-%Td %TT %CY-%Cm-%Cd %CT %u %m %s %p\n' 2>/dev/null | sort
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%u %m %p\n' 2>/dev/null
find / -xdev -name '.*' -path '*/tmp/*' 2>/dev/null

# 7. Integrity (read-only verification; can take minutes and reads many files → atime noise)
rpm -Va 2>/dev/null > /mnt/usb/out/rpmVa.txt
debsums -ac 2>/dev/null > /mnt/usb/out/debsums.txt   # or: dpkg --verify
dpkg -S <path> / rpm -qf <path>                      # ownership of a suspicious file

# 8. Containers (if present)
docker ps -a --no-trunc; docker inspect <id>; crictl ps -a; crictl inspect <id>
cat /proc/1/cgroup; ls -la /.dockerenv 2>/dev/null

# 9. Logs (copy, don't tail -f)
journalctl --utc -o short-iso --since '<anchor-7d>' --no-pager > /mnt/usb/out/journal.txt
journalctl --list-boots
cp -a /var/log /mnt/usb/out/varlog   # preserves timestamps on the copy

# 10. Hash everything collected
cd /mnt/usb/out && find . -type f -exec sha256sum {} + > SHA256SUMS
```

## Footprint notes
| Action | Footprint |
|---|---|
| SSH login to collect | `wtmp`, auth.log `Accepted`, new `sshd` processes, possibly `lastlog` update |
| `find`/`rpm -Va`/`debsums` | atime updates (unless `noatime`/`relatime`), page cache churn |
| `cp /proc/<pid>/exe` | none on the process; reads disk inode if not deleted |
| `docker inspect`/`crictl` | API calls logged by daemon/audit |
| Running from external media | mount events in kernel log/journal |
| Memory acquisition (AVML/LiME) | Loads tool (LiME = kernel module → taints kernel; record it) |
