# WAF virtual patch: per-vendor notes and rule design patterns

No vendor is required. Map `waf.change_rule` / `waf.block` in `capabilities.yaml`. Names below are commonly
documented features; confirm them against current vendor documentation and your plan/tier.

| Product | Custom rule feature | Staging (non-blocking) mode | Block action | IP block | Notes |
|---|---|---|---|---|---|
| Cloudflare | WAF custom rules (Rules language expressions) | `Log` action (Enterprise) or Managed Challenge as soft stage | `Block` | IP Access Rules / IP Lists in custom rule | Managed Rules get emergency CVE rules; check "Cloudflare Managed Ruleset" first; skip rules can bypass yours |
| Akamai App & API Protector / Kona | Custom rules / Adaptive Security Engine | `Alert` | `Deny` | Network lists (activate on staging then production network) | Config activation has its own staging network: test there first |
| AWS WAF | Rule in web ACL (match statements) | `Count` action | `Block` | IP set + rule | Watch WCU capacity; rule priority order; managed rule groups via `RuleActionOverrides` |
| Azure WAF (Front Door / App Gateway) | Custom rules (match conditions) | Policy `Detection` mode or `Log` action on custom rule | `Block` | Custom rule `RemoteAddr` match | Policy-level Detection affects all rules: prefer per-rule `Log` |
| F5 BIG-IP ASM/Advanced WAF / NGINX App Protect | Attack signatures (user-defined), iRules | Transparent mode / signature staging period | Blocking mode | IP address exceptions / IP intelligence | Signature staging defaults to 7 days: shorten for KEV |
| Imperva Cloud WAF | Custom security rules | `Alert` | `Block Request` / `Block IP` | IP blacklist | |
| Fastly Next-Gen WAF (Signal Sciences) | Request rules / virtual patches (built-in CVE virtual patches) | `Logging` | `Blocking` | Rule on IP / site list | Built-in virtual patches ship for high-profile CVEs |
| Google Cloud Armor | Security policy rules (CEL expressions), preconfigured WAF rules | `preview: true` | `deny(403)` | Rule on `inIpRange` | Preview mode logs `previewSecurityPolicy` |
| ModSecurity / OWASP CRS (self-hosted) | `SecRule` | `SecRuleEngine DetectionOnly` or `pass,log` | `deny,status:403` | `SecRule REMOTE_ADDR` | Use the local rule ID range (1–99,999 is reserved for local use; 9,000,000–9,099,999 belongs to CRS itself) |
| Barracuda, Radware, Fortinet FortiWeb, Check Point AppSec | Custom rules / signatures | Monitor / Detect | Block | Yes | |

## Rule design patterns (vendor-neutral logic)
| Class | Match | Avoid |
|---|---|---|
| Path traversal | Normalized (URL-decoded, twice) URI/args contain `../`, `..\`, `%2e%2e`, `%252e` on the vulnerable path | Blocking `..` site-wide (breaks legit URLs with dots in names) |
| SQLi on a parameter | Param value fails positive constraint (e.g., `^[0-9]{1,10}$`) on that path | Generic keyword lists (`select`, `union`) site-wide |
| Deserialization (Java/.NET/PHP) | Body/headers contain serialized magic (`rO0AB`, `aced0005`, `AAEAAAD/////`, `O:\d+:"`) on endpoints that never accept it | Inspecting only first N KB if the WAF truncates bodies: check body inspection limit |
| Template / expression injection (e.g., `${jndi:`) | Normalized headers, URI, body contain the lookup prefix and nested/obfuscated variants | Only matching the literal; attackers use `${${lower:j}ndi:` |
| Auth bypass via header/path | Block requests to the admin path with the abused header or path suffix (`;`, `%00`, `..;/`) | Blocking the whole admin path when admins need it: restrict by source instead |
| SSRF | Param containing URL with internal ranges, `169.254.169.254`, `metadata.google.internal`, `file://` | |
| Credential stuffing | Rate limit on `/login` by IP + by username + by fingerprint (JA3/JA4) | Static IP lists |

Always check: request body inspection size limit, header normalization, HTTP/2 and gRPC handling, and whether
traffic can reach the origin directly (origin not locked to WAF IPs = virtual patch bypassable).
