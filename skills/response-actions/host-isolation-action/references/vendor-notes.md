# Host isolation: per-vendor notes

No vendor is required. Map `edr.isolate_host` / `edr.release_host` in `capabilities.yaml` to whatever you run.
Names and states below are those commonly shown in consoles/APIs; confirm them against your version's docs.

| Product | Isolate action name | Release | Contained state to verify | Notes |
|---|---|---|---|---|
| Microsoft Defender for Endpoint / XDR | "Isolate device" (Full or Selective) | "Release from isolation" | Machine action status `Succeeded`, device shows isolated | Selective keeps Outlook/Teams; Linux and macOS support depends on version; machine action IDs are the idempotency anchor |
| CrowdStrike Falcon | "Network contain" | "Lift containment" | Containment status `contained` (`containment_pending` while applying) | Falcon cloud stays reachable; containment allowlist policy can keep specified IPs |
| SentinelOne Singularity | "Disconnect from network" | "Reconnect to network" | Network status `disconnected` (`disconnecting` while applying) | Firewall control exceptions can allow specific ranges |
| Palo Alto Cortex XDR / XSIAM | "Isolate endpoint" | "Cancel isolation" | Isolation status `Isolated` | VDI and some OS versions limited; check agent version |
| Trellix (FireEye) HX / ENS | "Contain" (requires approval workflow in HX) | "Release containment" | `contained` | HX has built-in two-step approval; record both approvers |
| Sophos Central / Intercept X | "Isolate" | "Remove from isolation" | Isolated | Can also isolate from the endpoint itself (self-isolation) |
| Trend Vision One | "Isolate endpoint" | "Restore connection" | Isolated | Response task ID returned |
| Kaspersky (KES/EDR Optimum/Expert) | "Network isolation" | "Disable network isolation" | Isolation enabled | Can be time-limited with auto-disable; exclusions per rule |
| Elastic Defend | "Isolate host" | "Release host" | `isolated` in endpoint list | Requires Platinum/Enterprise; response actions history = audit |
| Cisco Secure Endpoint | "Isolate" (Endpoint Isolation) | "Stop isolation" | `isolated` | Unlock code can be used locally if connector loses cloud |
| Bitdefender GravityZone | "Isolate" | "Restore" | Isolated | |
| ESET Inspect / PROTECT | "Isolate from network" | "End isolation" | Isolated | |
| Wazuh (active response) | Custom active-response script (firewall-drop / host iptables rules) | Remove rule / timeout | Script-specific | Not true EDR isolation: verify with traffic logs |

## Network-layer fallbacks (when the sensor is unhealthy or unsupported)
- NAC: move the port/MAC to a quarantine VLAN (Cisco ISE CoA, Aruba ClearPass, Forescout).
- Switch: shut the access port (record switch, port and previous state for rollback).
- Firewall/SWG: block the host IP as source (`firewall-rule-change-action`); remember DHCP lease changes.
- Cloud VMs: deny-all security group (`cloud-resource-quarantine-action`).
- VPN: terminate the session and block the user/device certificate.

## Caveats
- Isolation does not kill running processes; local damage (encryption of local disk) continues. Pair with
  `process-kill-action` when impact is local.
- Some products keep DNS or DHCP open during isolation; verification queries must allow for these.
- Isolating a hypervisor host's EDR may not isolate guest VMs (separate network stacks).
- Isolation state can drop after a sensor reinstall or re-image; re-check during `response-action-rollback` reviews.
