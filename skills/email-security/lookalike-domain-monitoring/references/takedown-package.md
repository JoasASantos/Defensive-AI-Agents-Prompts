# Takedown evidence package

Prepared by the agent, reviewed and **submitted by a human** (brand protection / legal). Keep facts only.

```
Subject: Abuse report — phishing / brand impersonation — <defanged domain>

Reporter: <organization legal name>, <role mailbox>   (no individual employee names unless legal asks)
Domain: <domain> (punycode and Unicode forms)
Registrar: <registrar> | Registration date (RDAP): <UTC>
Hosting: <IP(s)> / <ASN> / <provider>
Abuse type: phishing | credential harvesting | brand impersonation | BEC infrastructure
Our legitimate domain/brand: <domain>, trademark reg. <number/jurisdiction> (if applicable)

Evidence (UTC):
1. <time> — TLS certificate issued (CT log entry id/link)
2. <time> — Page cloning our login portal (screenshot hash, scan link)
3. <time> — MX configured; phishing email received by our gateway (headers excerpt, recipients redacted)
4. <time> — URL(s): <defanged URLs>

Request: suspend the domain / remove content under your acceptable use policy.
```

## Abuse contacts
- Registrar: RDAP `entities` with role `abuse` (email/phone), or ICANN registrar abuse contact.
- Host: RDAP/WHOIS for the IP (`abuse-c`), or provider abuse form.
- Also report to: anti-phishing blocklists (e.g. browser safe-browsing reporting pages), the APWG eCrime exchange
  if a member, and the national CERT where relevant.
- UDRP / URS for long-term disputes: legal team only.

Track each submission: date, channel, ticket number, response, re-check date.
