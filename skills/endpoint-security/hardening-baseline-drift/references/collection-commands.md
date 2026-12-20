# Read-only collection commands (effective settings)

Use these in degraded mode: the analyst or a config-management tool runs them and pastes the output.
**All commands are read-only.** Run from an elevated prompt where noted; output may contain hostnames and
user names: keep it internal.

## Windows (PowerShell, elevated)
```powershell
# LSA protection, WDigest, NTLM level
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL, LmCompatibilityLevel -ErrorAction SilentlyContinue
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue
# Credential Guard / VBS
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning
# SMB
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, RequireSecuritySignature, EnableSecuritySignature
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature
# LLMNR
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name EnableMulticast -ErrorAction SilentlyContinue
# NBT-NS per adapter (2 = disabled)
Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' | ForEach-Object { Get-ItemProperty $_.PSPath -Name NetbiosOptions }
# Defender / ASR
Get-MpPreference | Select-Object AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions, DisableRealtimeMonitoring, EnableControlledFolderAccess
# PowerShell logging and v2
Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root | Select-Object State
# Firewall, BitLocker, RDP NLA
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction
Get-BitLockerVolume | Select-Object MountPoint, ProtectionStatus, VolumeStatus   # do NOT export recovery keys
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication
# Windows LAPS policy (does not reveal the password)
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction SilentlyContinue
# Effective GPO (which policy set what)
gpresult /scope computer /h C:\Temp\gpresult.html
# Audit policy
auditpol /get /category:*
```

## Linux (root)
```bash
sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|x11forwarding|maxauthtries)'
grep -rEn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null
getenforce 2>/dev/null; aa-status 2>/dev/null | head -5
systemctl is-active auditd; auditctl -l 2>/dev/null | head -50
sysctl kernel.kptr_restrict kernel.yama.ptrace_scope fs.suid_dumpable net.ipv4.conf.all.accept_redirects
findmnt -no TARGET,OPTIONS /tmp /dev/shm
nft list ruleset 2>/dev/null | head -50 || iptables -S | head -50
```

## macOS
```bash
csrutil status
spctl --status
fdesetup status
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode
profiles status -type enrollment
defaults read /Library/Preferences/com.apple.SoftwareUpdate 2>/dev/null
dscl . -read /Groups/admin GroupMembership
```

## osquery (fleet-wide, any OS that supports the tables)
```sql
SELECT path, name, data FROM registry WHERE key = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa' AND name IN ('RunAsPPL','LmCompatibilityLevel');
SELECT * FROM windows_optional_features WHERE name IN ('SMB1Protocol','MicrosoftWindowsPowerShellV2Root');
SELECT * FROM bitlocker_info;
SELECT * FROM sip_config;      -- macOS
SELECT * FROM selinux_settings; -- Linux (table availability varies by version)
```
