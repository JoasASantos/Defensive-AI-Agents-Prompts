# IOC TTL and Confidence Guidance

Indicators decay. Default TTLs below are starting points; tune them to your false-positive history.
TTL is counted from the **last_seen** date stated by the source (or publication date if none).

| Type | Pyramid of Pain level | Default TTL (block) | Default TTL (detect/hunt) | Notes |
|---|---|---|---|---|
| IPv4/IPv6 (dedicated VPS) | IP addresses | 30 days | 90 days | Re-assigned quickly; never block cloud/CDN ranges |
| IP (residential proxy, Tor exit, VPN) | IP addresses | do not block | 14 days | Context-only signal |
| Domain (actor-registered) | Domain names | 90 days | 1 year | Check registration date and sinkhole status |
| Domain (compromised legitimate) | Domain names | URL-only, 14 days | 30 days | Block path, not domain |
| Dynamic DNS subdomain | Domain names | 30 days | 90 days | Consider policy-level block of DDNS categories instead |
| URL | Domain names | 30 days | 90 days | Paths rotate fast |
| File hash (malware payload) | Hash values | 1 year | indefinite | Trivially changed; low value as long-term detection |
| File hash (legit tool) | n/a | never | n/a | Convert to behavior |
| Email sender address | Network/host artifacts | 30 days | 90 days | Spoofed senders → block display-name patterns via behavior |
| JA3/JA4, cert SHA1 | Network artifacts | 90 days | 1 year | JA3 collides across clients; never block JA3 alone |
| User agent | Network artifacts | n/a (detect only) | 1 year | Easily spoofed |
| Mutex, named pipe, service name | Host artifacts | n/a | indefinite | Good for hunts and EDR custom IOAs |
| Tool / technique / procedure | Tools, TTPs | n/a | indefinite | Highest value; feed detections |

## Confidence adjustments
| Condition | Adjustment |
|---|---|
| Two independent reliable sources report the same IOC | +1 |
| Our telemetry corroborates (seen with matching context) | +1 |
| Source reliability D/E/F or derivative-only | −1 |
| IOC older than TTL at the time of extraction | −1 and `action: hunt-only` |
| Shared hosting/cloud IP without path/port | −1, `action: detect` |
| Extraction ambiguity (OCR, broken defang) | set `low` |

## Lifecycle
1. On ingest: compute `expires = last_seen + ttl_days`.
2. Weekly: expire indicators past `expires`; remove from block lists (tier C change, approval per policy).
3. On a new sighting (own telemetry or new reliable report): extend `last_seen` and recompute.
4. Keep expired indicators in the TI platform for retro-hunting and attribution; just not in enforcement.
