# OT alert patterns

All information here is for **passive interpretation** of monitoring data. Never generate these commands
against live devices.

## Protocol operations of interest
| Protocol (port) | Read / benign | Write / change (investigate) |
|---|---|---|
| Modbus/TCP (502) | FC 1, 2, 3, 4 (read coils/inputs/registers), FC 43/14 device identification | FC 5 (write single coil), 6 (write single register), 15 (write multiple coils), 16 (write multiple registers), 22, 23 (mask write / read-write); FC 8 diagnostics sub-functions such as restart communications / force listen-only |
| DNP3 (20000) | Read (FC 1), unsolicited responses from outstations | Direct operate (FC 5/6), select/operate (3/4), cold/warm restart (13/14), file transfer, disable unsolicited |
| S7comm (102) | Read var, SZL reads | Write var, download block, PLC stop, PLC control (start), delete block; S7comm-plus equivalents |
| EtherNet/IP-CIP (44818/TCP, 2222/UDP) | List identity, implicit I/O | CIP writes, set attribute, firmware update (via vendor tools), mode change, reset |
| IEC 60870-5-104 (2404) | Interrogation, measured values | Single/double command, setpoint command, clock sync from unexpected source |
| IEC 61850 MMS (102) / GOOSE | Reads, reports | Writes to control objects, GOOSE from unexpected publisher |
| BACnet (47808/UDP) | Who-Is/I-Am, read property | Write property, reinitialize device, device communication control |
| OPC UA (4840) | Browse, read, subscribe | Write, call method, new insecure session (security mode None) |

## Benign patterns (verify, then tune narrowly)
- Historian / SCADA polling (constant read function codes, fixed interval).
- OT monitoring sensor or asset inventory tool identity requests (documented source IPs only).
- Scheduled time sync, backup jobs pulling PLC programs (program upload from backup server, documented).
- Commissioning and maintenance windows with MOC and named engineers.

## Suspicious context amplifiers
- Program/firmware change outside maintenance window or from a non-EWS host.
- Engineering software launched on a host that is not an EWS; project files from USB or e-mail.
- Remote access session immediately followed by OT writes; session from a new country/ASN.
- Mode change to PROGRAM/STOP, followed by download, followed by RUN (classic change sequence) unannounced.
- Enterprise (Level 4) host using SMB/RDP/WinRM to Level 2/3 without passing a DMZ jump host.

## Purdue cheat sheet
| Level | Typical assets | Expected peers |
|---|---|---|
| 0 | Sensors, actuators, drives | Level 1 |
| 1 | PLC, RTU, SIS, IED, safety controllers | Level 0, Level 2 |
| 2 | HMI, SCADA servers, EWS, local historians | Level 1, Level 3 |
| 3 | Site historian, OT AD/DNS, patch/AV servers, MES | Level 2, Level 3.5 |
| 3.5 | IT/OT DMZ: jump hosts, historian mirror, patch staging, remote access gateway | Level 3, Level 4 (brokered) |
| 4–5 | Enterprise IT, internet | Level 3.5 only |

## ATT&CK for ICS techniques used in this skill
T0843 Program Download, T0845 Program Upload, T0839 Module Firmware, T0836 Modify Parameter,
T0855 Unauthorized Command Message, T0858 Change Operating Mode, T0816 Device Restart/Shutdown,
T0846 Remote System Discovery, T0886 Remote Services, T0822 External Remote Services, T0859 Valid Accounts.
Verify IDs against the current matrix before citing in formal reports.
