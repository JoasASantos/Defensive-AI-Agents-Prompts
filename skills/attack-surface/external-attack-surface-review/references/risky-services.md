# Risky internet-facing services

Ports are defaults; services move. Classify by the identified service and product, not only the port.

## Remote access and admin protocols (risk row 3)
| Service | Default port(s) | Why it matters | Acceptable only if |
|---|---|---|---|
| RDP | 3389/tcp | Brute force, credential stuffing, frequent initial access for ransomware (T1133, T1110) | Never directly; use VPN/ZTNA or RD Gateway with MFA |
| SMB | 445/tcp, 139/tcp | Wormable vulns, NTLM relay/leak | Never |
| WinRM | 5985/5986 tcp | Remote execution | Never |
| SSH | 22/tcp | Brute force when password auth enabled | Key-only auth, allow-listed sources or bastion with MFA |
| VNC | 5900–5910/tcp | Weak or no auth | Never |
| Telnet | 23/tcp | Cleartext | Never |
| FTP | 21/tcp | Cleartext credentials | Replace with SFTP |

## Data stores and infrastructure APIs (risk row 2)
| Service | Default port(s) | Check |
|---|---|---|
| Elasticsearch / OpenSearch | 9200/tcp | Unauthenticated `/_cat/indices` = data exposure |
| MongoDB | 27017/tcp | Auth disabled |
| Redis | 6379/tcp | No `requirepass`, protected mode off |
| Memcached | 11211/tcp, udp | Also a DDoS amplification source |
| MySQL / PostgreSQL / MSSQL | 3306, 5432, 1433 tcp | Database directly on internet |
| Docker API | 2375/2376 tcp | Remote container creation = host takeover |
| Kubernetes API / kubelet / etcd | 6443, 10250, 2379 tcp | Anonymous auth, cluster takeover |
| RabbitMQ / Kafka management | 15672, 9092 tcp | Default creds, message access |
| SNMP | 161/udp | Default community strings leak config |

## Admin panels (risk row 4): fingerprints from titles and paths
- Hypervisor and infrastructure: vCenter/ESXi UI, Proxmox, iLO, iDRAC, IPMI/BMC (623/udp).
- Network/security appliances: firewall or VPN management UI on the same interface as the user portal.
- DevOps: Jenkins, GitLab/Gitea admin, Argo CD, Kubernetes Dashboard, Portainer, Rancher, Grafana, Kibana,
  Prometheus (9090), Jupyter, Airflow.
- Databases: phpMyAdmin, Adminer, pgAdmin, Mongo Express.
- CMS admin: `/wp-admin`, `/administrator`, `/user/login` on sites with unpatched cores/plugins.
- Exposed files: `/.git/HEAD`, `/.env`, `/backup.zip`, `/server-status`, `/actuator/env`, `/debug`.

## Edge devices (risk row 5)
VPN/SSL gateways, firewalls, load balancers, file-transfer appliances, and remote-support tools are
repeatedly listed in CISA KEV. Treat any version behind the vendor's latest security advisory as `high`,
and as `critical` if the advisory CVE is in KEV.

## Compensating controls (−1 severity when verified)
| Control | How to verify |
|---|---|
| Source IP allow-list | `fw.get_rules` / cloud security group shows narrow sources, not 0.0.0.0/0 |
| SSO + MFA in front (identity-aware proxy, ZTNA) | Unauthenticated request redirects to IdP |
| WAF with virtual patch | `waf.rules` shows a rule for the CVE/path in block mode |
| Client certificate (mTLS) | TLS handshake requires client cert |

A login page alone is **not** a compensating control.
