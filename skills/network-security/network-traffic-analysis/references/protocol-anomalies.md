# Protocol anomaly checklist

Use with SKILL.md step 3. Each item: what to check, typical malicious meaning, common benign explanation.
Thresholds are starting points: calibrate against your baseline.

## Zeek `conn_state` quick reference
| State | Meaning | Analyst reading |
|---|---|---|
| `S0` | SYN seen, no reply | Scanning, dead C2, blocked egress |
| `REJ` | SYN answered by RST | Closed port: scanning |
| `S1` | Established, not terminated | Long-lived or capture ended |
| `SF` | Normal establish and termination | Completed session: data likely exchanged |
| `RSTO` / `RSTR` | Reset by originator / responder | Client abort, IPS reset, app error |
| `RSTOS0` | Originator SYN then RST, no SYN-ACK seen | Stealth scan pattern |
| `SH` / `SHR` | Only SYN or SYN-ACK then FIN | Half-open, odd stacks, scanning |
| `OTH` | No SYN seen (midstream) | Asymmetric routing / capture started mid-flow; a high share = capture problem |

`history` field: uppercase = originator, lowercase = responder (`ShADadFf` = normal). Many `^` (flipped) or
`t`/`T` (retransmissions) suggest capture or path issues rather than attacks.

## Volume and timing
| Check | Suspicious when | Benign look-alikes |
|---|---|---|
| Beacon regularity | ≥ 50 conns/24 h, interval CV < 0.2, small similar payloads, rare destination | NTP, update agents, EDR/AV cloud, MDM check-ins, monitoring probes, Teams/Slack presence |
| Long-lived sessions | > 8 h with small steady packets to non-VPN/non-SaaS endpoints | VPN, WebSocket apps, RDP gateway, backup streams |
| Upload ratio | `orig_bytes` ≫ `resp_bytes` (≥ 10×), > 100 MB/day to a new destination | Backups, video conferencing, code push, cloud sync (sanctioned) |
| Off-hours spike | Host's outbound > 3× its 30-day p95, outside business hours | Patch windows, scheduled backups |
| Fan-out | One host → ≥ 50 internal IPs/h or ≥ 100 ports | Vuln scanners, asset discovery, monitoring, SCCM |

## TLS / certificates
| Check | Notes |
|---|---|
| No SNI to a public IP | Malware often connects by IP; legit cases: some VPNs, IoT, older Java clients |
| SNI not in cert CN/SAN | Domain fronting, misconfig, or C2 with mismatched cert; Zeek `validation_status` and `x509` SAN fields |
| Self-signed / untrusted chain to internet host | Zeek `validation_status = "self signed certificate"` or `"unable to get local issuer certificate"` |
| Cert validity very short (< 7 d) or very long (> 10 y) | Long default validity is typical of quickly generated C2 certs; short validity is normal for ACME (90 d) |
| Default/placeholder subject fields | e.g. `O=Internet Widgits Pty Ltd` (OpenSSL default), empty subject, `CN=localhost` on a public IP |
| Rare JA3/JA4 | Fingerprints client TLS stack, not the program. Same malware family can match common browsers; legit niche tools look rare. Use as a pivot, never as sole evidence |
| JA3S/JA4S + JA3/JA4 pair | Pair (client + server fingerprint) is more specific than either alone |
| TLS on non-TLS port / non-TLS on 443 | Zeek `service` vs port mismatch |
| Certificate reused across many unrelated IPs | Pivot `cert_sha1` in TI: C2 infrastructure often reuses certs |

**JA3 vs JA4:** JA3 is an MD5 of ClientHello fields; Chrome's extension order randomization (since 2023)
makes browser JA3 values unstable, so JA3 is now mostly useful for non-browser clients. JA4 (FoxIO) sorts
extensions and is human-readable (`t13d1516h2_…`: protocol, TLS version, SNI present, cipher and extension
counts, ALPN). JA4+ also includes JA4S (server), JA4H (HTTP), JA4X (cert), JA4SSH. Check licensing of
JA4+ components (JA4 itself is BSD; other JA4+ methods use the FoxIO license) before commercial use.

## HTTP (cleartext or decrypted)
- User-Agent absent, generic (`Mozilla/4.0`, `Mozilla/5.0` alone), scripting (`python-requests`,
  `curl`, `Go-http-client`, `PowerShell`) from user workstations to the internet.
- POST to a URI with no prior GET, repeated POSTs of similar size (C2 check-in).
- Downloads of executable MIME types (`application/x-dosexec`, Zeek `files.log` mime) from IP-literal hosts
  or newly seen domains.
- `Host` header ≠ SNI (domain fronting).
- Base64-looking or high-entropy URI segments/cookies with fixed length.

## DNS (from network view; detail in `dns-threat-analysis`)
- DNS (udp/53) to external resolvers bypassing corporate resolvers.
- TCP/53 volume or large TXT/NULL responses.
- DoH: TLS to known public resolver IPs/SNI (`dns.google`, `cloudflare-dns.com`, `doh.*`) from non-browser processes.

## SMB / Windows protocols (lateral movement)
| Artifact | Meaning |
|---|---|
| Workstation → workstation SMB 445 | Unusual in most enterprises: lateral movement or worm |
| `ADMIN$`, `C$`, `IPC$` tree connects followed by file write (`.exe`, `.dll`, `.bat`) | Remote execution staging (PsExec-like, T1570, T1021.002) |
| DCE-RPC `svcctl` `CreateServiceW` | Remote service creation (T1569.002) |
| DCE-RPC `atsvc` / `ITaskSchedulerService` `SchRpcRegisterTask` | Remote scheduled task (T1053.005) |
| `drsuapi` `DRSGetNCChanges` from a non-DC | DCSync (T1003.006): critical |
| `samr` enumeration bursts, `lsarpc` lookups from workstations | AD discovery (T1087.002) |
| WinRM 5985/5986, WMI (135 + dynamic high port) from non-admin hosts | Remote execution (T1021.006, T1047) |
| NTLMv1 or NTLM with `null` domain from a workstation | Downgrade or legacy; relay risk |
| Kerberos `TGS-REQ` burst for many SPNs with RC4 (etype 23) | Kerberoasting (T1558.003) |
| AS-REQ without pre-auth (AS-REP for accounts with `DONT_REQ_PREAUTH`) | AS-REP roasting (T1558.004) |

## Name resolution poisoning (T1557.001)
LLMNR (udp/5355), NBT-NS (udp/137) and mDNS responses coming from a host that is not the queried name,
especially one host answering many different names. WPAD lookups answered by a workstation.

## Cleartext credential protocols
FTP (21), Telnet (23), HTTP Basic (Authorization header), POP3 (110), IMAP (143) without STARTTLS,
LDAP simple bind (389), SNMP v1/v2c (161/udp community strings), VNC without TLS, legacy database
logins (MSSQL without forced encryption, MySQL without TLS). Finding = exposure + affected account;
recommend credential rotation (tier C, `idp.reset_credentials`) with approval.

## Tunneling and proxying
- ICMP echo with payload > 64 bytes in volume or non-repeating payloads (T1095).
- SSH (`SSH-2.0-` banner) to residential/VPS IPs or on 443 (T1572).
- Tor: connections to known relay IPs, TLS certs with random `www.<random>.net`/`.com` subjects.
- SOCKS handshakes (`05 01 00`) on unusual ports; reverse proxies tooling (ngrok-like, Cloudflare tunnels
  from servers that should not have them).

## Capture quality red flags (lower confidence, add to gaps)
High `OTH` share, `weird.log` full of `TCP_ack_underflow_or_misorder` / `possible_split_routing`,
`capinfos` drops > 0, snaplen truncation, NetFlow sampling, missing return path (only one direction visible).
