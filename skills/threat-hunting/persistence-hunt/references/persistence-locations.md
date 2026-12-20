# Persistence mechanism catalog

Locations, the telemetry that records changes to them, and ATT&CK mapping. "Snapshot" = how to enumerate the
current state; "Events" = creation telemetry. Use with the stacking workflow in `SKILL.md`.

## Windows

| Mechanism | Locations | Snapshot | Events | ATT&CK |
|---|---|---|---|---|
| Run / RunOnce keys | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, `...\RunOnce`, `...\RunOnceEx`, `HKCU\...\Run`, `...\RunOnce`, `HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, `...\Policies\Explorer\Run` | Autoruns, osquery `registry`, `startup_items` | Sysmon 13, EDR registry events | T1547.001 |
| Startup folders | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`, `%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp` | `file` listing, `startup_items` | Sysmon 11, EDR file create | T1547.001 |
| Services | `HKLM\SYSTEM\CurrentControlSet\Services\<name>` (`ImagePath`, `Parameters\ServiceDll`, `FailureCommand`, `Type`) | `services` table, `sc query`, Autoruns | 7045, 4697, Sysmon 13 | T1543.003 |
| Kernel drivers | Services with `Type=1/2` | `drivers` table | 7045, Sysmon 6 (driver load) | T1543.003, T1068 (BYOVD) |
| Scheduled tasks | `C:\Windows\System32\Tasks\`, `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<name>` (`SD`, `Id`), `...\TaskCache\Tasks\{GUID}` | `scheduled_tasks`, `schtasks /query /xml` | 4698, 4702, TaskScheduler/Operational 106/140/141, Sysmon 11 in `Tasks\` | T1053.005 |
| WMI event subscription | `root\subscription`: `__EventFilter`, `__EventConsumer` (`CommandLineEventConsumer`, `ActiveScriptEventConsumer`), `__FilterToConsumerBinding` | osquery `wmi_event_filters`, `wmi_cli_event_consumers`, `wmi_script_event_consumers`, `wmi_filter_consumer_binding`; `Get-WMIObject -Namespace root\subscription` | Sysmon 19/20/21, WMI-Activity/Operational 5861 | T1546.003 |
| IFEO / SilentProcessExit | `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<exe>\Debugger`, `GlobalFlag`; `...\SilentProcessExit\<exe>\MonitorProcess` | `registry` | Sysmon 13 | T1546.012 |
| Accessibility features | IFEO debugger on `sethc.exe`, `utilman.exe`, `osk.exe`, `magnify.exe`, `narrator.exe`, `displayswitch.exe`, `atbroker.exe`, or replaced binaries in `System32` | `registry`, `hash` vs. known-good | Sysmon 13, Sysmon 11 | T1546.008 |
| Winlogon | `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon` (`Userinit`, `Shell`, `Notify`) and HKCU `Shell` | `registry` | Sysmon 13 | T1547.004 |
| LSA packages | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` (`Authentication Packages`, `Security Packages`, `Notification Packages`), `...\Lsa\OSConfig\Security Packages` | `registry` | Sysmon 13, 4614 / 4622 | T1547.002, T1547.005, T1556.002 |
| AppInit / AppCert DLLs | `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows` (`AppInit_DLLs`, `LoadAppInit_DLLs`), WOW6432Node equivalent; `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls` | `registry` | Sysmon 13 | T1546.010, T1546.009 |
| COM hijacking | `HKCU\Software\Classes\CLSID\{…}\InprocServer32`, `LocalServer32`, `TreatAs`, `ScriptletURL`; `HKCU\Software\Classes\<ProgID>` | `registry` (compare HKCU vs HKLM CLSIDs) | Sysmon 12/13 | T1546.015 |
| BITS jobs | BITS queue (`qmgr.db` / `qmgr*.dat`) | `bitsadmin /list /allusers /verbose`, `Get-BitsTransfer -AllUsers` | Bits-Client/Operational 3, 59, 60 | T1197 |
| Netsh helper DLL | `HKLM\Software\Microsoft\NetSh` | `registry` | Sysmon 13 | T1546.007 |
| Screensaver | `HKCU\Control Panel\Desktop\SCRNSAVE.EXE` | `registry` | Sysmon 13 | T1546.002 |
| Port monitors / print processors | `HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors`, `...\Print\Environments\*\Print Processors` | `registry` | Sysmon 13 | T1547.010, T1547.012 |
| Time providers | `HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\*\DllName` | `registry` | Sysmon 13 | T1547.003 |
| Office startup | `HKCU\Software\Microsoft\Office\<ver>\<app>\Options\OPEN*`, `...\Office test\Special\Perf`, `%APPDATA%\Microsoft\Word\STARTUP`, `...\Excel\XLSTART`, `.xll`/`.wll`/`.xlam` | `file`, `registry` | Sysmon 11/13 | T1137, T1137.002, T1137.006 |
| Shortcut modification | `.lnk` in Startup/Desktop/taskbar with changed target | `file`, `shortcut_files` (osquery) | Sysmon 11 | T1547.009 |
| Accounts | New local users, additions to `Administrators`, RID hijack (`HKLM\SAM\SAM\Domains\Account\Users\<RID>\F`) | `users`, `groups` | 4720, 4732, 4738 | T1136.001, T1098 |
| AD persistence | AdminSDHolder ACL, SIDHistory, new GPO scheduled tasks/scripts, shadow credentials (`msDS-KeyCredentialLink`) | AD queries | 5136, 4738, 4742 | T1484.001, T1134.005, T1098 |

## Linux

| Mechanism | Locations | Snapshot | Events | ATT&CK |
|---|---|---|---|---|
| Cron | `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly}/`, `/var/spool/cron/` (`crontabs/<user>`), `/etc/anacrontab` | osquery `crontab`, `file` | auditd `-w /etc/cron.d -p wa`, EDR file events, cron syslog | T1053.003 |
| at jobs | `/var/spool/at*`, `/var/spool/cron/atjobs` | `atq` | auditd | T1053.002 |
| systemd units/timers | `/etc/systemd/system/`, `/usr/lib/systemd/system/`, `/lib/systemd/system/`, `/run/systemd/`, `~/.config/systemd/user/`, `*.timer`, generators in `/etc/systemd/system-generators/` | osquery `systemd_units`, `systemctl list-unit-files`, package ownership | auditd, EDR file events, journal | T1543.002, T1053.006 |
| SysV / rc | `/etc/init.d/`, `/etc/rc.local`, `/etc/rc*.d/` | `file` | auditd | T1037.004 |
| Shell config | `/etc/profile`, `/etc/profile.d/*.sh`, `/etc/bash.bashrc`, `~/.bashrc`, `~/.bash_profile`, `~/.profile`, `~/.zshrc`, `/etc/environment` | `file`, `hash` | auditd, EDR file events | T1546.004 |
| SSH keys | `~/.ssh/authorized_keys`, `authorized_keys2`, `AuthorizedKeysFile` / `AuthorizedKeysCommand` in `sshd_config` | osquery `authorized_keys` | auditd, EDR file events | T1098.004 |
| Dynamic linker | `/etc/ld.so.preload`, `LD_PRELOAD` in env files/units, `/etc/ld.so.conf.d/` | `file` | auditd `-w /etc/ld.so.preload -p wa` | T1574.006 |
| PAM | `/etc/pam.d/*`, `/lib*/security/pam_*.so`, `/usr/lib*/security/` | `file`, `hash`, package verify | auditd | T1556.003 |
| udev | `/etc/udev/rules.d/*.rules` with `RUN+=` | `file` | auditd | T1546 (Event Triggered Execution) |
| Kernel modules | `/etc/modules`, `/etc/modules-load.d/`, `lsmod` vs. package | `kernel_modules` | auditd `init_module`/`finit_module` syscalls | T1547.006 |
| Accounts | `/etc/passwd` UID 0 duplicates, `/etc/sudoers`, `/etc/sudoers.d/` | `users`, `file` | auditd, `useradd` logs | T1136.001, T1548.003 |
| Web shells | Web roots (`/var/www`, app upload dirs) | `file` with recent mtime and script extensions | EDR file events from web server process | T1505.003 |
| Package hooks / git hooks / motd | `/etc/apt/apt.conf.d/`, `/etc/update-motd.d/`, `.git/hooks/` | `file` | auditd | T1546 |

## macOS

| Mechanism | Locations | Snapshot | Events | ATT&CK |
|---|---|---|---|---|
| LaunchAgents | `~/Library/LaunchAgents/`, `/Library/LaunchAgents/`, `/System/Library/LaunchAgents/` (SIP) | osquery `launchd`, plist parse (`ProgramArguments`, `RunAtLoad`, `KeepAlive`, `StartInterval`) | ESF `ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`, EDR file events | T1543.001 |
| LaunchDaemons | `/Library/LaunchDaemons/` | same | same | T1543.004 |
| Login items / BTM | Background Task Management DB (`/private/var/db/com.apple.backgroundtaskmanagement/`), `sfltool dumpbtm` | `sfltool dumpbtm` output | ESF BTM events, unified log `com.apple.backgroundtaskmanagement` | T1547.015 |
| Cron / periodic | `/usr/lib/cron/tabs/`, `/etc/periodic/`, `/etc/periodic.conf` | `crontab`, `file` | EDR file events | T1053.003 |
| Shell config | `~/.zshenv`, `~/.zshrc`, `~/.zprofile`, `/etc/zshenv` | `file` | EDR file events | T1546.004 |
| emond | `/etc/emond.d/rules/`, `/private/var/db/emondClients/` (deprecated on recent macOS) | `file` | EDR file events | T1546.014 |
| Auth plugins | `/Library/Security/SecurityAgentPlugins/` | `file`, `authorization_mechanisms` | EDR file events | T1547.002 (analogue) |
| Configuration profiles | `profiles list` | `mdm` / profiles output | MDM logs | T1176 (browser via profile), T1556 |

## Cloud and identity

| Platform | Persistence action | Log event (example names) | ATT&CK |
|---|---|---|---|
| Entra ID | Credential added to app / service principal | `Update application – Certificates and secrets management`, `Add service principal credentials` | T1098.001 |
| Entra ID | New federated domain / changed federation settings | `Set domain authentication`, `Set federation settings on domain` | T1484.002 |
| Entra ID | OAuth consent with high-privilege scopes | `Consent to application`, `Add delegated permission grant`, `Add app role assignment to service principal` | T1098.003, T1528 |
| Entra ID | Privileged role grant, new owner on app | `Add member to role`, `Add owner to application` | T1098.003 |
| Entra ID | Conditional Access exclusion / policy weakened | `Update conditional access policy` | T1556.009 |
| M365 | Mailbox forwarding / inbox rules (mail persistence) | `New-InboxRule`, `Set-Mailbox -ForwardingSmtpAddress` | T1114.003 |
| AWS | Access key on another or dormant user | `CreateAccessKey` | T1098.001 |
| AWS | Console password added | `CreateLoginProfile`, `UpdateLoginProfile` | T1098 |
| AWS | Role trust opened to external account | `UpdateAssumeRolePolicy`, `CreateRole` | T1098, T1484.002 (analogue) |
| AWS | New IdP | `CreateSAMLProvider`, `CreateOpenIDConnectProvider` | T1484.002 |
| AWS | New admin user | `CreateUser` + `AttachUserPolicy`/`PutUserPolicy` | T1136.003 |
| GCP | SA key, external IAM member | `google.iam.admin.v1.CreateServiceAccountKey`, `SetIamPolicy` | T1098.001, T1098.003 |
| Okta | New inbound IdP, API token, admin grant | `system.idp.lifecycle.create`, `system.api_token.create`, `user.account.privilege.grant` | T1484.002, T1098 |
| Kubernetes | DaemonSet/CronJob in system namespaces, new ClusterRoleBinding to `cluster-admin`, mutating webhooks | `k8s.audit_logs` create on `daemonsets`, `cronjobs`, `clusterrolebindings`, `mutatingwebhookconfigurations` | T1053.007, T1098 |
