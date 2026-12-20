# OT exposure checklist

## Ports of interest (for rule and flow review; never for scanning)
| Service | Port |
|---|---|
| Modbus/TCP | 502/tcp |
| S7comm / IEC 61850 MMS (ISO-TSAP) | 102/tcp |
| DNP3 | 20000/tcp,udp |
| EtherNet/IP | 44818/tcp, 2222/udp |
| IEC 60870-5-104 | 2404/tcp |
| BACnet/IP | 47808/udp |
| OPC UA | 4840/tcp |
| OPC Classic (DCOM) | 135/tcp + dynamic RPC |
| PROFINET DCP / CM | L2 / 34962-34964 |
| Omron FINS | 9600/udp,tcp |
| MELSEC (Mitsubishi) | 5006-5007 |
| CODESYS runtime | 1217, 2455 |
| Remote admin | RDP 3389, VNC 5900-5901, SSH 22, Telnet 23, WinRM 5985/5986, SMB 445 |
Vendor-specific ports vary; confirm with the plant's vendor documentation.

## Conduit review
- [ ] No route from Level 4/5 to Level 0–3 except via DMZ brokers (jump host, historian mirror, patch staging).
- [ ] DMZ hosts do not initiate to Level 1; only Level 2/3 servers they broker for.
- [ ] Industrial protocols contained inside their cell/zone; cross-zone only through documented conduits.
- [ ] No `any` service rules; destination specified per host; one-way where possible (data diode / unidirectional gateway for historian export).
- [ ] Rules have owner, ticket, review date; unused (> 90 days) rules removed.
- [ ] No dual-homed hosts (two NICs in different levels) unless designed and hardened (and documented).
- [ ] OT hosts have no direct internet access; external DNS blocked or proxied.

## Remote access review
- [ ] Single brokered path (DMZ jump host / remote access gateway); no direct VPN into Level 2.
- [ ] MFA for every remote user, including vendors.
- [ ] Named accounts only; vendor accounts disabled by default, enabled per session with approval and expiry.
- [ ] Session recording and live supervision for write-capable sessions.
- [ ] No unsanctioned remote tools (screen sharing / remote support agents) on EWS/HMI.
- [ ] Cellular/4G/5G gateways and modems inventoried, disabled when unused, no public IP.
- [ ] Remote access appliance patched; no KEV-listed CVEs; admin interface not internet-exposed.

## Identity coupling
- [ ] OT AD separate from IT AD, or one-way trust only where justified.
- [ ] No IT domain admins in OT admin groups; separate admin accounts for OT.
- [ ] Unique local admin passwords (LAPS-equivalent) on OT Windows hosts.
- [ ] Service accounts not shared between IT and OT.

## IEC 62443-3-3 mapping (examples)
| Requirement | Checks |
|---|---|
| SR 1.13 Access via untrusted networks | Remote access review |
| SR 5.1 Network segmentation | Conduit review |
| SR 5.2 Zone boundary protection | Rule specificity, deny by default |
| SR 1.1 / 1.2 Identification and authentication | Named accounts, MFA |
| SR 6.2 Continuous monitoring | Passive OT monitoring coverage of each zone |
