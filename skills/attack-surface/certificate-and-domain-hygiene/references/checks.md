# Manual-mode checks

Run from an approved analyst workstation. DNS, CT and RDAP queries are passive. `openssl s_client` performs a
single TLS handshake (benign, but still traffic: run only against owned endpoints). Full TLS scanners
(testssl.sh, sslyze) only under written authorization.

## Certificates
```bash
# Expiry, issuer, SANs, key and signature of a deployed cert
echo | openssl s_client -connect host.example.com:443 -servername host.example.com 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName -fingerprint -sha256
echo | openssl s_client -connect host.example.com:443 -servername host.example.com 2>/dev/null \
  | openssl x509 -noout -text | grep -E "Public-Key|Signature Algorithm" | sort -u
# Expires within 14 days? (exit code 1 = yes)
echo | openssl s_client -connect host.example.com:443 -servername host.example.com 2>/dev/null \
  | openssl x509 -noout -checkend $((14*86400))
```
CT search (passive): crt.sh `https://crt.sh/?q=%25.example.com&output=json` → fields `name_value`,
`issuer_name`, `not_before`, `not_after`, `serial_number`. Filter out expired entries before expiry analysis;
keep them for issuer review.

## TLS configuration (authorized scans only)
```bash
testssl.sh --jsonfile-pretty out.json --severity LOW https://host.example.com
sslyze host.example.com:443 --json_out=out.json
```
Baseline (NIST SP 800-52r2): TLS 1.2 required, TLS 1.3 supported; no SSLv2/v3, TLS 1.0/1.1; AEAD suites with
ECDHE; RSA ≥ 2048 / ECDSA P-256+; SHA-256+ signatures; HSTS `max-age` ≥ 31536000 on app/login domains.

## DNS
```bash
dig +short CNAME name.example.com
dig +short A name.example.com
dig NS sub.example.com +trace        # check delegation answers authoritatively
dig CAA example.com +short
dig DS example.com +short            # DNSSEC delegation present?
dig TXT example.com +short | grep spf
dig TXT _dmarc.example.com +short
dig TXT <selector>._domainkey.example.com +short
```
Signals: `status: NXDOMAIN` for a CNAME target; `SERVFAIL`/`REFUSED` from delegated NS (lame delegation).

## Domain registration (RDAP)
```bash
curl -s https://rdap.org/domain/example.com | jq '{events: .events, status: .status, ns: [.nameservers[].ldhName]}'
```
`events[eventAction=="expiration"]` = expiry. Status values to expect on production domains:
`client transfer prohibited`, `client update prohibited`, `client delete prohibited`; top-tier: also
`server transfer prohibited` etc. (registry lock).

## SPF lookup count
Count `include:`, `a`, `mx`, `ptr`, `exists:`, `redirect=` mechanisms recursively; > 10 = `permerror`
(SPF fails for receivers).

## Thresholds summary
| Check | Threshold |
|---|---|
| Cert reminder windows | 30 / 14 / 7 days; auto-renewed certs flagged at < 20 days |
| Public cert max validity | 398 days |
| Domain expiry alert | 90 days (critical at 30 days with auto-renew off) |
| DMARC `p=none` grace | 90 days, then move to quarantine/reject |
| DKIM key | ≥ 1024 bits, prefer 2048 |
