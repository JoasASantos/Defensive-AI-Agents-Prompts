# File quarantine and hash block: per-vendor notes

No vendor is required. Map `edr.quarantine_file` and `edr.add_ioc_block` in `capabilities.yaml`. Labels are
common console/API names; confirm against your product version's documentation before automating.

| Product | Quarantine (per host) | Fleet hash block | Restore / remove | Notes |
|---|---|---|---|---|
| Microsoft Defender for Endpoint / XDR | "Stop and quarantine file" (machine action, by SHA-1 on the device) | Indicators → File hash, action "Block and remediate" or "Block execution" / "Alert only" | "Restore file from quarantine"; delete indicator | Indicators support SHA-1/SHA-256/MD5; expiration date field on the indicator; device-group scoping |
| CrowdStrike Falcon | Quarantine via detection remediation or RTR `rm` (after `get`) | IOC Management: SHA-256, action `prevent` / `detect` / `allow`, platforms, host groups, expiration | Release from quarantine (Quarantined Files); delete/expire IOC | IOC limit per CID; expiration supported |
| SentinelOne Singularity | Mitigation "Quarantine" on a threat | Blocklist (Sentinels → Blacklist) SHA-1 per OS, scope Global/Account/Site/Group | "Un-quarantine"; remove blocklist entry | Blocklist historically SHA-1; check SHA-256 support in your version |
| Palo Alto Cortex XDR / XSIAM | "Quarantine file" response action | "Add to block list" (SHA-256) | "Restore file"; remove from block list | Also "Allow list" conflicts to check |
| Trend Vision One | "Collect file" + "Add to Block List"; "Quarantine email/file" tasks | Suspicious Object list (file SHA-1/SHA-256), action block/log, expiration | Remove from suspicious objects | Expiry per object |
| Sophos Central | "Clean up" / quarantine via threat cases | Global settings → Blocked items (SHA-256) | Restore; remove blocked item | |
| Kaspersky (KES / EDR) | "Quarantine file", "Delete file" (D) | "Prevent execution" rule by hash (Execution prevention) | Restore from Backup/Quarantine; remove rule | Execution prevention scope per policy |
| Elastic Defend | Response console `get-file` (sample) then quarantine via malware protection | Blocklist (SHA-256/SHA-1/MD5, per OS, global or per policy) | Remove blocklist entry; Trusted applications conflict check | Event filters/trusted apps are allowlists: check conflicts |
| Trellix ENS / HX | Quarantine via policy/on-demand; HX "Acquire file" | Threat Intelligence Exchange / Expert Rules reputation "Known malicious" | TIE reputation change | |
| Cisco Secure Endpoint | Quarantine on detection; "Simple Custom Detections" list (SHA-256) | Simple Custom Detection list attached to policies | Restore from quarantine; remove from list | |
| Bitdefender GravityZone | Quarantine | Blocklist (hash) | Restore | |
| ESET PROTECT / Inspect | Quarantine | Blocked hashes | Restore | |

## Notes
- Quarantine encrypts/moves the file; restore requires the same agent and is lost if the host is reimaged.
- Some products quarantine by SHA-1 internally even when you provide SHA-256: record both hashes.
- Hash blocks do not stop scripts run by an allowed interpreter (the script hash may not be evaluated);
  for scripts, pair with detection rules.
- Application control (WDAC/AppLocker, Airlock, Carbon Black App Control) can also deny by hash; treat as the
  same `edr.add_ioc_block` action with the same guards.
