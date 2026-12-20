# Acquisition procedures by evidence type

Commands are **examples** using common open-source or free DFIR tools. Options change between versions:
check `--help`, record the exact version and command line in the processing log, and test the procedure on a
lab system before you need it. Run tools from trusted, write-protected media or a verified network share,
and write output to **external or network storage**, never to the suspect's system volume.

## 0. Before you start (every acquisition)

- [ ] Authorization recorded (who, scope, time). Case ID and evidence ID numbering allocated.
- [ ] Collector clock checked against NTP; offset recorded (`w32tm /stripchart /computer:<ntp> /samples:3`
      on Windows, `chronyc tracking` or `timedatectl` on Linux).
- [ ] Destination media wiped/formatted and verified, large enough (memory ≈ RAM size; triage 1–20 GB;
      disk = full size unless compressed E01).
- [ ] Tool SHA-256 values recorded from the trusted source.
- [ ] Photos (physical scenes): screen state, cables, labels, serial numbers, before touching anything.
- [ ] Note what *you* change: every file copied to, and process started on, the suspect host.

## 1. Memory

| Platform | Example tools | Notes |
|---|---|---|
| Windows | EDR memory capture (`edr.collect_artifacts`), WinPmem, Magnet RAM Capture, DumpIt | Run as admin; output raw/`.aff4`/crashdump. Also collect `pagefile.sys`, `swapfile.sys`, `hiberfil.sys` from the triage step |
| Linux | AVML (userland, no kernel module), LiME (kernel module built for the exact kernel) | Record `uname -r`, distro, and build Volatility 3 symbols (ISF) from the matching kernel debug package |
| macOS | Commercial tools typically required on Apple silicon / SIP systems | Plan with specialist; collect unified logs and triage instead if not possible |
| VM | Hypervisor snapshot with memory (VMware `.vmem`/`.vmsn`, Hyper-V saved state `.vmrs`), or cloud provider features where available | Avoids running tools inside the guest; record snapshot name and time |

```powershell
# Windows (example) — run from E:\ (external), write to E:\
E:\tools\winpmem_mini_x64.exe E:\IR-2026-031-E001_WS-0142_mem.raw
Get-FileHash E:\IR-2026-031-E001_WS-0142_mem.raw -Algorithm SHA256 | Format-List
```
```bash
# Linux (example) — AVML to external mount
sudo /mnt/usb/avml /mnt/usb/IR-2026-031-E002_web01_mem.lime
sha256sum /mnt/usb/IR-2026-031-E002_web01_mem.lime | tee -a /mnt/usb/hashes.sha256
uname -a > /mnt/usb/IR-2026-031-E002_uname.txt
```
Memory smear: acquisition takes minutes while memory changes; record start and end times. A memory image
cannot be re-verified against the live system — the hash at creation is the reference.

## 2. Live triage collection (targeted artifacts)

| Platform | Example tools | Typical content |
|---|---|---|
| Windows | KAPE (`!SANS_Triage`, `KapeTriage` targets), Velociraptor (`Windows.KapeFiles.Targets` artifact / offline collector), CyLR | `$MFT`, `$J`, `$LogFile`, registry hives incl. `NTUSER.DAT`/`UsrClass.dat`, Amcache, Prefetch, EVTX, SRUM, browser, LNK/JumpLists, scheduled tasks, WMI repository |
| Linux/Unix | UAC (`ir_triage` profile), Velociraptor Linux artifacts | `/var/log`, journal, shell histories, cron/systemd, `/etc`, SSH keys, `/proc`-derived process data, bodyfile, package metadata |
| macOS | UAC, Velociraptor, `sysdiagnose` (with care) | Unified logs, LaunchAgents/Daemons, TCC.db, KnowledgeC, FSEvents, quarantine events |

```powershell
# KAPE (example): VSS included, write to external, with SHA-256 of collected files in the log
E:\kape\kape.exe --tsource C: --tdest E:\IR-2026-031-E003_WS-0142_triage --target KapeTriage --vss --zip IR-2026-031-E003
```
```bash
# UAC (example)
sudo ./uac -p ir_triage /mnt/usb/IR-2026-031-E004
# Velociraptor offline collector: build in the GUI, run the generated binary on the host, collect the zip
```
Both KAPE and UAC write a collection log with per-file hashes: keep it with the evidence.

## 3. Disk acquisition

| Situation | Method |
|---|---|
| Removed drive (SATA/NVMe/USB) | Hardware write blocker (Tableau-class or equivalent) → image with `ewfacquire`, FTK Imager, or `dc3dd`/`dcfldd` |
| Host must stay up | Live image of the physical disk or logical volume (FTK Imager, `dd` over the network); document it is a live, non-static image |
| Encrypted volume, host on | Live logical image of the unlocked volume **and** retrieve the recovery key (BitLocker: AD/Entra/MDM escrow; LUKS: header backup + passphrase from owner) |
| Powered-off laptop, non-removable storage | Forensic boot media that mounts read-only, or vendor/specialist method; never normal boot |
| Software write-blocking (Linux) | `blockdev --setro /dev/sdX` before access, plus mount options `ro,noload` (ext4) / `ro,norecovery` (XFS); hardware blocker preferred |

```bash
# E01 with case metadata and SHA-256 (example)
ewfacquire -t /evidence/IR-2026-031-E005 -C IR-2026-031 -D "WS-0142 internal NVMe S/N XXXX" \
  -e "<examiner>" -E IR-2026-031-E005 -N "write blocker model/serial" -f encase6 -d sha256 /dev/sdX
ewfverify /evidence/IR-2026-031-E005.E01

# Raw image with hashing on the fly
dc3dd if=/dev/sdX hof=/evidence/IR-2026-031-E005.dd hash=sha256 log=/evidence/IR-2026-031-E005.log
```
Record: drive make/model/serial, capacity, sector size, HPA/DCO presence (`hdparm -N`, `hdparm --dco-identify`),
bad sectors, write blocker model and serial.

## 4. Logs and telemetry (remote sources)

| Source | Preserve by | Watch out |
|---|---|---|
| SIEM | Export raw events for scope + window (CSV/JSON) and save the exact query; or extend index retention / freeze buckets | Exports may truncate (row limits); confirm counts |
| EDR | Export timelines/telemetry for scoped hosts; request vendor extended retention if available | Telemetry retention often 7–30 days |
| Firewall / proxy / DNS / VPN | Export from appliance or log server before rotation | Appliance local logs rotate fast |
| Windows hosts | EVTX files from triage collection (not only SIEM-forwarded subsets) | Forwarded logs usually lack channels you need |
| Email | eDiscovery search + export or litigation hold; message trace export | Message trace retention may be short (days) |

Hash every export file (SHA-256) and store the query text, platform, user and time used.

## 5. Cloud

General rules: do **not** stop/terminate the instance unless approved and memory is not needed; tag resources
`forensic-hold=<case>`; copy evidence to a dedicated **forensic account/subscription/project** with restricted
access and deletion protection; export control-plane logs early.

**AWS (examples)**
```bash
# Metadata first
aws ec2 describe-instances --instance-ids i-0abc > IR-E010_describe-instances.json
aws ec2 describe-volumes --filters Name=attachment.instance-id,Values=i-0abc > IR-E010_volumes.json
# Snapshot each attached volume (cloud.snapshot)
aws ec2 create-snapshot --volume-id vol-0123 --description "IR-2026-031-E010 forensic" \
  --tag-specifications 'ResourceType=snapshot,Tags=[{Key=forensic-hold,Value=IR-2026-031}]'
# Share or copy to the forensic account (encrypted snapshots require sharing the KMS key too)
aws ec2 modify-snapshot-attribute --snapshot-id snap-0456 --attribute createVolumePermission \
  --operation-type add --user-ids <forensic-account-id>
# Network quarantine without stopping (tier C, approval): attach an isolation security group with no rules
# Preserve CloudTrail beyond 90-day event history: ensure a trail to S3 exists; copy relevant objects; enable
# S3 Object Lock on the evidence bucket where available. Also VPC Flow Logs, S3 server/access logs, ELB logs.
```

**Azure (examples)**
```bash
az vm show -g <rg> -n <vm> > IR-E011_vm.json
az snapshot create -g <forensic-rg> -n IR-2026-031-E011-osdisk --source <os-disk-resource-id> --tags forensic-hold=IR-2026-031
# Export a SAS URL for the snapshot to copy and hash in the forensic environment (short expiry, record it)
az snapshot grant-access -g <forensic-rg> -n IR-2026-031-E011-osdisk --duration-in-seconds 3600
# Activity Log default retention is 90 days: export via diagnostic settings to a storage account / Log Analytics.
# Entra sign-in/audit logs: export now (retention depends on licence).
```

**GCP (examples)**
```bash
gcloud compute instances describe <vm> --zone <zone> --format=json > IR-E012_vm.json
gcloud compute disks snapshot <disk> --zone <zone> --snapshot-names ir-2026-031-e012 --labels forensic-hold=ir-2026-031
# Cloud Audit Logs: Admin Activity retained 400 days; Data Access logs (if enabled) 30 days by default -> create a sink/export.
```

Kubernetes: `kubectl get pod <p> -o yaml`, `kubectl describe pod`, `kubectl logs --all-containers --previous`,
copy suspicious paths with `kubectl cp` (note this uses `tar` inside the container and alters atime), node
volume snapshot via the cloud provider, export API server audit logs. Cordon (not drain) the node to stop
rescheduling while preserving the running pod (tier C, approval).

Hash exported images after download; record snapshot IDs, regions, account IDs and the IAM principal that
created them (the action itself will appear in the audit log; note it so it is not mistaken for attacker activity).

## 6. SaaS and identity

- Mailboxes / files: litigation hold or eDiscovery hold for the custodian; export the relevant items (PST/EML)
  with the platform's export function and hash the export.
- IdP: export sign-in and audit logs for scoped users and the window; record OAuth app grants and MFA
  methods (screenshot or API export) before remediation changes them.
- Collaboration platforms: preserve messages and files of the relevant channels per retention policy.

## 7. Hashing and verification commands

```powershell
Get-FileHash -Algorithm SHA256 -Path E:\evidence\* | Export-Csv E:\evidence\hashes_sha256.csv -NoTypeInformation
```
```bash
find /evidence/IR-2026-031 -type f ! -name 'hashes.sha256' -exec sha256sum {} + | sort -k2 > hashes.sha256
sha256sum -c hashes.sha256          # after every transfer
```
Store the hash list itself with a hash (and ideally a signed/time-stamped copy in the case system).

## 8. Transport

- Encrypt evidence in transit (encrypted drive or archive, e.g. AES-256 7-Zip/VeraCrypt) and send keys out-of-band.
- Sealed tamper-evident bag with seal number recorded on the custody form; two-person handover when litigation
  is possible; recipient verifies seal and hashes and signs.
- Malware samples for analysis: password-protected ZIP (conventionally `infected`), clearly labelled; this is a
  handling convention, not a security control.
