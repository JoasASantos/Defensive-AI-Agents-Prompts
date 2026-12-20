# Mail flow risk patterns

| Pattern ID | What it looks like | Why it is risky | Fix |
|---|---|---|---|
| `scl_bypass_sender_domain_only` | If sender domain is `partner.example` → set SCL -1 | `From:`/envelope domain is spoofable; attackers impersonate the partner and skip filtering | Condition on connector + sender IP/cert, or rely on DMARC-aligned auth; prefer tenant allow with spoof intelligence |
| `bypass_on_attacker_header` | If header `X-Approved: yes` exists → bypass | External senders can set any header | Strip the header at the edge or require internal-origin condition |
| `bypass_on_subject_keyword` | Subject contains "[SECURE]" → skip scanning | Trivially abused | Remove; use encryption policy instead |
| `external_redirect_bcc` | Redirect / BCC / add recipient to external address | Silent exfiltration, classic attacker persistence | Remove unless approved compliance target, internal only |
| `allow_own_domain` | Own domain in allowed senders | Spoofed internal mail delivered (if DMARC not at reject) | Remove; enforce DMARC |
| `allow_freemail` | `gmail.com`, `outlook.com`, `yahoo.com` in allow list | Anyone can register | Remove; allow specific addresses only with justification |
| `allow_wildcard_tld` | `*.com`, `*` or TLD entries | Disables filtering broadly | Remove immediately |
| `allow_shared_ip` | IP allow of an ESP/cloud range (e.g. a /16 of a hosting provider) | Other tenants of that provider send through it | Narrow to dedicated IPs or use DKIM-based trust |
| `connector_domain_only` | Inbound partner connector identified by sender domain | Spoofable; may skip filtering | Restrict by IP or TLS cert subject |
| `gateway_bypass_unrestricted` | Tenant trusts "mail from gateway" but MX of tenant is reachable directly | Direct-to-tenant delivery bypasses gateway | Restrict inbound connector to gateway IPs/cert; lock tenant to gateway (enhanced filtering / reject others) |
| `open_relay` | App/printer relay accepts any sender and any recipient | Spam/phish from your IPs, spoofing internally | Restrict by IP, authenticated SMTP, internal recipients only |
| `auto_forward_on` | Outbound policy allows automatic external forwarding | Mailbox compromise → silent exfil | Off by default; exception list by mailbox |
| `sim_override_broad` | Simulation override with broad domains/IPs or real URLs | Attackers mimicking the vendor skip filtering | Exact vendor IPs/domains and simulation URLs only |
| `rule_audit_mode_stale` | Rule in test/audit mode > 30 days | Forgotten control, false sense of protection | Enforce or delete |
| `rule_no_owner` | No description/owner/ticket | Nobody can say if it's needed | Assign owner or remove after 30-day notice |

## Signals of malicious change
- Created by an account with risky sign-ins, new IP/ASN, or outside business hours.
- Names that mimic system rules ("Microsoft default", ".", " ") or empty names.
- Conditions targeting finance keywords (invoice, payment, wire, bank) with redirect/delete/move actions.
- Forwarding to freemail or newly registered domains.
