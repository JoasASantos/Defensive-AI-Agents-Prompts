# DNS checks for email authentication

Run from a resolver you trust. Record the resolver and UTC time of each query as evidence.

## Commands
```bash
D=corp.example
dig +short TXT $D | grep -i 'v=spf1'
dig +short TXT _dmarc.$D
dig +short MX $D
dig +short TXT <selector>._domainkey.$D
dig +short TXT _mta-sts.$D
curl -s https://mta-sts.$D/.well-known/mta-sts.txt
dig +short TXT _smtp._tls.$D
dig +short TXT default._bimi.$D
# external report authorization when rua points to report-provider.example
dig +short TXT $D._report._dmarc.report-provider.example
```
PowerShell: `Resolve-DnsName -Type TXT _dmarc.corp.example`.

## SPF lookup counting
Count each `include`, `a`, `mx`, `ptr`, `exists`, `redirect` (and each one nested inside included records).
`ip4`, `ip6`, `all` do not count. `mx` also costs one lookup per MX host for address resolution (limit 10 MX names).
Script outline: resolve recursively, keep a counter and a visited set, stop at 10 and report the path.
Mitigation for > 10: remove dead vendors, move senders to subdomains (`news.corp.example` with its own SPF),
rely on DKIM alignment for ESPs. Avoid "SPF flattening" services unless they auto-refresh (stale IPs break mail).

## Common DKIM selectors to try (when unknown)
`selector1`, `selector2` (Microsoft 365), `google` (Google Workspace), `k1`, `k2` (Mailchimp/Mandrill),
`s1`, `s2` (SendGrid and others), `smtpapi`, `mte1`, `pm` (Postmark), `scph` (SparkPost), `zendesk1`, `zendesk2`,
`mxvault`, `default`, `dkim`, `mail`. Selectors in DMARC reports (`<dkim><selector>`) and real headers are authoritative.
Key length: decode the base64 `p=` value and read the modulus size (`openssl rsa -pubin -inform DER -text`).

## Record templates
Sending domain (target):
```
corp.example.        TXT "v=spf1 include:<esp> ip4:<owned/24> -all"
_dmarc.corp.example. TXT "v=DMARC1; p=reject; sp=reject; pct=100; adkim=r; aspf=r; rua=mailto:dmarc-rua@corp.example; fo=1"
_mta-sts.corp.example. TXT "v=STSv1; id=20261220T000000"
_smtp._tls.corp.example. TXT "v=TLSRPTv1; rua=mailto:tlsrpt@corp.example"
```
MTA-STS policy:
```
version: STSv1
mode: enforce
mx: mx1.corp.example
mx: *.mail.protection.example
max_age: 604800
```
Non-sending / parked domain:
```
parked.example.         TXT "v=spf1 -all"
_dmarc.parked.example.  TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc-rua@corp.example"
*._domainkey.parked.example. TXT "v=DKIM1; p="
parked.example.         MX  0 .      (RFC 7505 null MX)
```

## Change procedure
1. Lower TTL to 300 s at least one TTL period before the change.
2. Publish; verify from two resolvers; watch DMARC reports and gateway auth failures for 48 h.
3. Rollback = re-publish the previous value (kept in the change ticket).
