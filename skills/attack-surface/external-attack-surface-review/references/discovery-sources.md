# Passive discovery sources

All sources below are passive: they read public or internal records and do not send traffic to the
targets. Where no capability exists, the skill runs in **manual mode**: it prints the search, the analyst
runs it and pastes the result.

| Source | What it yields | How (manual mode) | Notes |
|---|---|---|---|
| Certificate Transparency logs | Every hostname a public CA issued a cert for | crt.sh web search `%.example.com`, or its JSON output (`?q=%25.example.com&output=json`); CT monitoring in your ASM/CSPM tool | Includes expired and test names; wildcard certs hide the real host names |
| Authoritative DNS | Current records | Zone export from DNS provider / IaC repo (Terraform, Route 53, Azure DNS, Cloud DNS, Cloudflare) | Best source of truth; compare with CT to find unmanaged names |
| Passive DNS | Historical resolutions | `dns.logs` (internal resolver), or a pDNS provider | Shows names that once pointed elsewhere (useful for dangling records) |
| `dig` checks | Current resolution of a name list | `dig +short A name; dig +short CNAME name` | Resolution only, not a scan |
| WHOIS / RDAP | Registrant, registrar, expiry, name servers | `whois example.com` or RDAP `https://rdap.org/domain/example.com` | Find lookalike or forgotten registrations by registrant org/email |
| IP registration / ASN | Owned ranges | RIR WHOIS (ARIN, RIPE, APNIC, LACNIC, AFRINIC) by org handle | Confirms that an IP is yours before any active check |
| Cloud inventory | Public IPs, LBs, endpoints | `cloud.inventory` or CLI (see `queries.md` §1) | Cover all accounts/subscriptions/projects in the org |
| Public scan datasets / EASM tool | Open ports, banners, titles, tech | Export CSV/JSON from the tool | Data may be days or weeks old; check `last_seen` |
| Code and config repos | Hostnames in configs | Grep IaC and app config for domains | Internal; do not send to third parties |
| Search engines / archived pages | Forgotten apps, login pages | `site:example.com inurl:login` style searches | Light use; results are indicative only |

## Ownership attribution order
1. CMDB (`asset.lookup`) by hostname, IP, cloud resource ID.
2. Cloud tags: `owner`, `team`, `app`, `cost-center`, `environment`.
3. IaC repository blame (who added the DNS record / resource).
4. Certificate requester (internal CA / ACME account owner).
5. Billing owner of the cloud account.
6. Ask in the case; mark `owner_unknown` and escalate to the asset-management owner after 5 business days.

## Shadow-IT signals
- Hostname in CT or pDNS but not in the authoritative zone (registered elsewhere, or sub-delegated).
- Cloud account not in the organization's account list (personal or team-created accounts with company domain).
- Technologies not on the approved stack (a self-hosted wiki, a WordPress on a team subdomain).
- Certificates issued by an unexpected CA for your domain (check CAA records).
