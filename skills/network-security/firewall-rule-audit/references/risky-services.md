# Risky services lookup table

Categories:
- **A**: must never be reachable from the internet. Any internet exposure is `critical`/`high` (FW-02, FW-15).
- **B**: should not be internet-reachable without a compensating control (VPN/ZTNA, strict allowlist, mTLS).
- **C**: risky across internal zones (lateral movement, cleartext). Flag broad internal exposure and cleartext use (FW-14).

Ports are the defaults; services also run on non-standard ports, so App-ID data beats port numbers where available.

| Service | Proto/port | Cat | Why it matters | ATT&CK |
|---|---|---|---|---|
| RDP | tcp/3389, udp/3389 | A | Brute force, credential stuffing, BlueKeep-class RCE; top ransomware entry | T1133, T1021.001, T1110 |
| SMB / NetBIOS | tcp/445, tcp/139, udp/137-138 | A | Wormable RCE history (EternalBlue), NTLM relay, data access | T1021.002, T1210 |
| MS RPC / endpoint mapper | tcp/135, tcp/49152-65535 dynamic | A | Remote execution (WMI/DCOM), enumeration | T1021.003, T1047 |
| WinRM | tcp/5985, tcp/5986 | A | Remote shell | T1021.006 |
| Telnet | tcp/23 | A | Cleartext credentials, IoT botnets | T1021, T1040 |
| SSH | tcp/22 | B | Brute force; acceptable with key-only auth + allowlist/bastion | T1021.004, T1110 |
| VNC | tcp/5900-5910 | A | Weak/no auth common | T1021.005 |
| LDAP / LDAPS / GC | tcp/389, udp/389, tcp/636, tcp/3268-3269 | A | Directory enumeration, CLDAP reflection | T1087, T1018 |
| Kerberos | tcp/88, udp/88 | A | Roasting attacks against DCs | T1558 |
| MS SQL | tcp/1433, udp/1434 | A | Brute force, xp_cmdshell | T1190, T1505.001 |
| MySQL / MariaDB | tcp/3306 | A | Brute force, data theft | T1190 |
| PostgreSQL | tcp/5432 | A | Brute force, `COPY ... PROGRAM` RCE | T1190 |
| Oracle TNS | tcp/1521 | A | TNS poisoning, brute force | T1190 |
| MongoDB | tcp/27017-27019 | A | Unauthenticated instances, ransom wipes | T1190, T1485 |
| Redis | tcp/6379 | A | No-auth default, RCE via module/config write | T1190 |
| Elasticsearch / OpenSearch | tcp/9200, tcp/9300 | A | Unauthenticated data exposure | T1190 |
| Memcached | tcp/11211, udp/11211 | A | Amplification DDoS, data exposure | T1498 |
| CouchDB | tcp/5984 | A | Admin party / RCE history | T1190 |
| Cassandra | tcp/9042, tcp/7000-7001 | A | Data exposure | T1190 |
| Docker API | tcp/2375 (plain), tcp/2376 | A | Unauthenticated container → host takeover | T1610, T1190 |
| Kubernetes API / kubelet / etcd | tcp/6443, tcp/10250, tcp/10255, tcp/2379-2380 | A | Cluster takeover | T1609, T1552.007 |
| IPMI / BMC (iLO, iDRAC) | udp/623, tcp/623, plus HTTPS mgmt | A | Hardware-level control, hash disclosure | T1190 |
| Hypervisor mgmt (vCenter/ESXi) | tcp/443, tcp/902, tcp/5480 on mgmt IPs | A | Ransomware targets hypervisors | T1190, T1486 |
| Firewall/network device mgmt | tcp/22, tcp/443, tcp/4443, tcp/8443 on mgmt interfaces | A | Edge device exploits (frequent KEV entries) | T1190 |
| SNMP v1/v2c | udp/161, udp/162 | A | Community-string config disclosure / write | T1602.001 |
| TFTP | udp/69 | A | No auth, config theft | T1602.002 |
| rsh/rlogin/rexec | tcp/512-514 | A | Trust-based auth, cleartext | T1021 |
| NFS / portmapper | tcp/2049, tcp/111, udp/111 | A | Share exposure | T1039 |
| FTP | tcp/21 (+ data 20 / passive range) | B | Cleartext credentials; prefer SFTP | T1040, T1071.002 |
| SMTP (relay) | tcp/25, tcp/587 | B | Open relay; legitimate only on mail gateways | T1071.003 |
| HTTP admin panels | tcp/8080, tcp/8000, tcp/8888, tcp/9090, tcp/10000 | B | Jenkins, Tomcat manager, Webmin, Jupyter: RCE by design | T1190 |
| VPN / remote access gateways | udp/500, udp/4500, tcp/443, udp/1194, udp/51820 | B | Intended exposure; must be patched (frequent KEV) and MFA-protected | T1133 |
| Citrix / RD Gateway | tcp/443, udp/3391 | B | Intended exposure; patch + MFA | T1133 |
| SIP | udp/5060, tcp/5060-5061 | B | Toll fraud, scanning | — |
| DNS (recursive) | udp/53, tcp/53 | B | Open resolver amplification; authoritative servers are intended | T1498.002 |
| NTP | udp/123 | B | Amplification (monlist) | T1498.002 |
| Modbus / DNP3 / S7 / BACnet / EtherNet/IP | tcp/502, tcp/20000, tcp/102, udp/47808, tcp/44818 | A | ICS: direct process manipulation | ICS T0883, T0886 |
| MQTT | tcp/1883 (plain), tcp/8883 | B | IoT data/command exposure | — |
| RabbitMQ / Kafka / ZooKeeper | tcp/5672, tcp/15672, tcp/9092, tcp/2181 | A | Message broker takeover, data exposure | T1190 |
| Prometheus / Grafana / Kibana | tcp/9090, tcp/3000, tcp/5601 | B | Info disclosure, SSRF/RCE history | T1190 |
| SMBv1 / LLMNR / NBT-NS / mDNS across zones | udp/5355, udp/137, udp/5353 | C | Poisoning and relay; should not cross zones | T1557.001 |
| HTTP (cleartext) to apps with login | tcp/80 | C | Credential sniffing | T1040 |
| Any service, port range `1-65535` | any | — | Treat as containing every category A service | — |

## Egress (outbound) red flags for server/DMZ zones (FW-05)
- Server → internet `any` service: allows C2 on arbitrary ports and exfiltration (T1041, T1048).
- Server → internet tcp/25: spam/exfil from compromised hosts; only mail relays need it.
- Server → internet udp/53 to any resolver: DNS tunneling path; force internal resolvers (T1071.004).
- Server → internet tcp/22, tcp/3389, tcp/445: reverse tunnels, data theft (T1572).
- Workstations → internet tcp/445 or udp/137-139: NTLM hash leakage (T1187).
