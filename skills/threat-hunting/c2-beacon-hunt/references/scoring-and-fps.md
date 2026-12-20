# Beacon scoring, heuristics and benign-beacon allowlist

Thresholds below are starting points. Calibrate on your own data: run the scoring over a week you believe is
clean and check how many pairs land in each band; adjust weights until the ≥ 75 band holds a reviewable
number of pairs (tens, not thousands).

## 1. Per-pair statistics

Given connection timestamps `t1 < t2 < … < tn` for one src→dst pair:

| Metric | Formula | Beacon-like | Notes |
|---|---|---|---|
| `deltas` | `t(i+1) − t(i)` in seconds | — | Drop deltas < 1 s (retries, parallel connections) before stats |
| `interval_median` | median(deltas) | any | The sleep time estimate |
| `interval_cv` | stdev(deltas) / mean(deltas) | < 0.1 strong, < 0.3 moderate | Sensitive to long gaps (laptop asleep): also compute on deltas ≤ 3 × median |
| `jitter_share` | share of deltas within ±J of median, J default 20% | ≥ 0.8 strong, ≥ 0.6 moderate | Cobalt Strike-style jitter is "up to N% reduction"; set J ≥ configured jitter of frameworks you track (often 10–50%) |
| `mad_ratio` | MAD(deltas) / median(deltas) | < 0.1 strong | Robust alternative to CV |
| `bowley_skew` | (Q1 + Q3 − 2·Q2) / (Q3 − Q1) | close to 0 | Used by RITA; symmetric distribution around the sleep value |
| `size_cv_out` | stdev(bytes_out)/mean(bytes_out) | < 0.1 | Check-in requests are near-constant |
| `size_mode_share` | share of the most common `bytes_out` value | ≥ 0.7 | Works when sizes repeat exactly |
| `hours_active_ratio` | distinct hours with ≥ 1 conn / hours in window | ≥ 0.8 | Beacons run nights and weekends |
| `conn_count` | n | ≥ 20 in window | Expected ≈ window / interval_median |
| `long_conn` | max duration, or sum(duration)/day | > 3600 s single, > 8 h/day sum | Tunnels, WebSocket, SSH reverse |
| `rarity` | distinct internal hosts contacting dst in 7 d | 1–3 | Use registered domain for SaaS |

## 2. Score (0–100)

```
score =  30 * regularity      # max(jitter_share, 1 - min(interval_cv,1)) ; 0 if conn_count < 20
       + 15 * size_consistency # max(size_mode_share, 1 - min(size_cv_out,1))
       + 10 * hours_active_ratio
       + 15 * rarity_factor    # 1.0 if ≤ 3 hosts, 0.5 if ≤ 10, 0 otherwise
       + 10 * dst_traits       # 1.0 if any of: domain age < 30 d, bare IP over HTTP(S), DGA-like, free DDNS,
                               #   non-standard port for protocol, self-signed/new cert, known C2 JA3S/JA4S/cert
       + 10 * client_traits    # 1.0 if any of: rare UA (≤ 2 hosts), empty UA, UA/JA3-JA4 mismatch,
                               #   process is LOLBin/script host/unsigned/user-writable path
       + 10 * long_conn_flag
cap at 100
```
Subtract 40 when the pair matches an allowlist entry bound to process+signer (keep it visible in coverage
counts rather than dropping silently, so allowlist abuse is still noticeable).

## 3. DNS heuristics

| Detector | Signal | Starting threshold |
|---|---|---|
| Tunneling: volume | unique subdomains per registered domain per host per day | > 200 |
| Tunneling: label length | mean length of leftmost label | > 30 chars (max label is 63) |
| Tunneling: entropy | Shannon entropy of leftmost label | > 3.5 bits/char (base32/hex/base64 payloads) |
| Tunneling: record types | TXT, NULL, CNAME, MX share of queries to the domain | > 20% |
| DGA | NXDOMAIN responses per host per hour | > 50, to > 10 distinct TLD/domain combos |
| DGA: lexical | consonant run ≥ 5, digit ratio > 0.3, low bigram dictionary score | combine, do not use alone |
| Fast flux | distinct A records for a name in 24 h with low TTL (< 300 s) | > 10 IPs across > 3 ASNs |
| DoH bypass | TLS/443 to public DoH resolver IPs/SNI, or TCP/853, from non-browser process or server | any, unless sanctioned |

Benign high-entropy DNS: AV/EDR reputation lookups (hash-encoded subdomains), anti-spam DNSBL lookups on mail
servers, CDN and cloud load-balancer names, Kerberos/LDAP SRV lookups, `_dmarc`/DKIM selectors, ad-tech
cookie sync. Allowlist by registered domain **and** querying process or server role.

## 4. Known C2 traits worth checking (do not rely on them alone)

- Default certificates/profiles of common frameworks (Cobalt Strike default cert, Metasploit, Sliver, Havoc,
  Mythic) are documented in public JA3S/JA4X/JARM and certificate datasets; use your TI to match.
  Operators change defaults, so absence proves nothing.
- HTTP check-ins with a fixed URI and a cookie/header carrying base64 data, GET for tasking and POST for output.
- Same-size small responses (no tasking) with occasional large responses (tasking delivered).
- Named pipes and SMB beacons (internal peer-to-peer C2) do not reach the egress logs: hunt them with
  `lateral-movement-hunt` and EDR named-pipe telemetry.

## 5. SaaS / legitimate service abuse (T1102, T1567)

| Service | Suspicious when | Benign when |
|---|---|---|
| `api.telegram.org`, `discord.com/api/webhooks`, `hooks.slack.com` | Called by `powershell`, `python`, `rundll32`, unsigned binaries, servers | Sanctioned chat client, approved bot/integration host |
| Google Drive/Sheets/Docs, Dropbox API, OneDrive/Graph | Regular polling by a non-sync process, from a server, at fixed intervals | Official sync clients and browsers |
| `raw.githubusercontent.com`, gists, Pastebin, paste-like sites | Periodic GETs from a script host | Developer workstations, CI runners |
| Tunneling services (ngrok, Cloudflare quick tunnels, localtunnel-type) | Any non-developer host; long-lived connection | Approved developer use |
| Notion, Trello, Airtable APIs | Non-browser process polling | Browser use |

## 6. Benign beacon allowlist (starting set; bind each to process + signer)

| Family | Examples of registered domains / behavior | Typical interval |
|---|---|---|
| OS update and time | Windows Update, `time.windows.com`, NTP (UDP/123), Apple software update, Linux package mirrors | minutes–hours |
| Certificate status | CRL/OCSP endpoints of public CAs | per TLS handshake, bursty |
| AV / EDR / XDR cloud | Vendor cloud lookups and heartbeats from the sensor process | 30 s–5 min, very regular |
| MDM / management | Intune, Jamf, Workspace ONE, SCCM/MECM management point | 5–60 min |
| Collaboration | Teams/Slack/Zoom presence, WNS/APNs/FCM push channels | long-lived + keepalives |
| Browser | Safe Browsing updates, extension update checks, sync | 30 min–hours |
| Telemetry / monitoring | OS telemetry, APM/monitoring agents, SIEM forwarders, backup agents | seconds–minutes |
| Cloud storage sync | OneDrive/Dropbox/Google Drive official clients | long-lived + polling |
| Network/infra | VPN keepalives, NAC agents, printers, IoT/cameras phoning home, load-balancer health checks | seconds–minutes |
| Software licensing | License servers, app store / auto-updaters (Chrome, Adobe, Zoom, Java) | hours |

Allowlist entry format (keep it reviewable, with an owner and expiry):
```yaml
- registered_domain: vendor-edr-cloud.example
  process: sensor.exe
  signer: "Vendor Inc."
  scope: all_workstations
  owner: soc-eng
  reason: EDR heartbeat every 60 s
  expires: 2027-01-01
```
