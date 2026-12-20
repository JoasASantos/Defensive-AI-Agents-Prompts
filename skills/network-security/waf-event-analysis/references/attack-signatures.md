# WAF attack signatures, success indicators and false-positive patterns

Patterns are for **reading and classifying** logged requests. Payload examples are shortened and inert as written here.
Always decode first: URL (`%27`), double URL (`%2527`), HTML entities, `\uXXXX`, base64 in JSON fields, and
multipart/chunked bodies. Evasion signs (mixed case, inline comments `/**/`, null bytes `%00`, overlong UTF-8,
parameter pollution `id=1&id=2`) indicate a human or a tuned tool, which pushes toward `targeted`.

## 1. Rule family map (OWASP CRS v3/v4 IDs; other vendors map by category)
| CRS range | Family |
|---|---|
| 913xxx | Scanner detection (UA/headers) |
| 920xxx | Protocol enforcement (malformed requests, missing headers) |
| 921xxx | Protocol attack (request smuggling, response splitting) |
| 930xxx | LFI / path traversal |
| 931xxx | RFI |
| 932xxx | RCE / command injection (Unix 932100s, Windows 932110s, PowerShell 932120) |
| 933xxx | PHP injection |
| 934xxx | Node.js / generic (SSRF and prototype pollution in CRS v4) |
| 941xxx | XSS |
| 942xxx | SQLi |
| 943xxx | Session fixation |
| 944xxx | Java attacks (deserialization, Log4Shell 944150) |
| 949110 / 959100 | Inbound/outbound anomaly score threshold (blocking decision) |
| 950xxx–956xxx | Outbound data leakage (SQL errors 951xxx, Java 952xxx, PHP 953xxx, IIS 954xxx, web shells 955xxx) |

Outbound rules (95xxxx) firing on the **response** are strong success signals: the app leaked an error or a web shell answered.

## 2. Attack classes

### SQL injection (T1190)
- Patterns: `' OR '1'='1`, `" OR 1=1--`, `UNION SELECT`, `ORDER BY 10--`, `SLEEP(`, `BENCHMARK(`, `WAITFOR DELAY '0:0:5'`,
  `pg_sleep(`, `extractvalue(`, `updatexml(`, `information_schema`, `@@version`, `CHAR(`/`CONCAT(0x`, stacked `;`.
- Tool tells: `sqlmap` UA or param order with `AND 1234=1234`, random tokens like `qkvxq`.
- Success: DB error strings, size delta on boolean pairs, timing = sleep value, sudden large 200 on export/list endpoints, outbound rule 951xxx.
- FP sources: free-text search boxes and comments with SQL words ("select", "union", "drop"), apostrophes in names (`O'Brien`),
  base64/JWT values that contain `--`, code snippets in support tickets, SQL in legitimate admin reporting tools.

### Cross-site scripting
- Patterns: `<script`, `javascript:`, `onerror=`, `onload=`, `<svg/onload`, `<img src=x`, `"><`, `alert(`/`prompt(`/`confirm(`,
  `document.cookie`, template-literal payloads, polyglots.
- Success: unencoded reflection in response; stored payload rendered to other users (later requests from many users to the page, external beacon).
- FP sources: rich-text editors (HTML in body), markdown, email templates, analytics/tag managers posting HTML, SAML responses.

### Command injection / RCE (T1059, T1190)
- Patterns: `;id`, `|whoami`, `` `uname -a` ``, `$(curl …)`, `&& ping -c`, `wget http`, `curl … | sh`, `/bin/sh -c`, `powershell -enc`,
  `cmd /c`, `certutil -urlcache`, `nc -e`, `/dev/tcp/`, PHP `system(`/`passthru(`/`eval(`, `assert(`.
- Success: command output in response, timing match, OAST callback, web server spawning shells (EDR).
- FP sources: DevOps/CI portals posting scripts, documentation/wiki pages, monitoring agents posting shell output, `ping`/`curl` words in support text.

### Path traversal / LFI / RFI
- Patterns: `../`, `..%2f`, `%2e%2e/`, `..\\`, `....//`, `/etc/passwd`, `/proc/self/environ`, `win.ini`, `boot.ini`, `WEB-INF/web.xml`,
  `php://filter`, `file://`, `expect://`, `data://`, RFI `=http://`.
- Success: size matches target file, content-type mismatch, outbound 930/950 rules.
- FP sources: file managers with relative paths, legit `../` in REST client libraries, URLs in query params (RFI rules on redirect/return URLs).

### SSRF (T1552.005 when targeting metadata)
- Patterns: parameters named `url`, `uri`, `dest`, `redirect`, `callback`, `webhook`, `feed`, `image` containing `169.254.169.254`,
  `metadata.google.internal`, `100.100.100.200`, `[fd00:ec2::254]`, `localhost`, `127.0.0.1`, decimal/hex IPs (`2130706433`, `0x7f000001`),
  `gopher://`, `dict://`, DNS-rebinding domains (`*.nip.io`, `*.sslip.io`).
- Success: 200 with credentials-like body, cloud audit logs showing the instance role used from outside the cloud (follow up in cloud skills).
- FP sources: legitimate webhooks/URL preview features, image proxies; check the destination, not the parameter name.

### JNDI / Log4Shell (CVE-2021-44228, CVE-2021-45046)
- Patterns: `${jndi:ldap://`, `rmi://`, `dns://`, obfuscations `${${lower:j}ndi:`, `${${::-j}${::-n}di:`, `${env:`, `${sys:`, `${date:'j'}` in any header (UA, X-Api-Version, Referer, X-Forwarded-For), body, or path.
- Success: egress LDAP/RMI/DNS from the app host to the payload domain within seconds; Java child process.
- FP sources: nearly none in production traffic; security scanners and bug-bounty researchers are common (still verify egress).

### Server-side template injection
- Patterns: `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `{{config}}`, `{{''.__class__.__mro__}}`, `*{T(java.lang.Runtime)}`.
- Success: `49` in the response where the payload was; class dumps.
- FP sources: template authoring UIs, Angular/Vue literals in CMS content.

### Deserialization
- Patterns: Java serialized `rO0AB` (base64) / `ac ed 00 05` (hex), .NET `AAEAAAD/////`, `__type`/`$type` with `System.` gadget names,
  PHP `O:8:"stdClass"`, Python pickle `gASV`, YAML `!!python/object`, `ysoserial` gadget names (`CommonsCollections`).
- Success: 500 with gadget class stack traces, callbacks, child processes.
- FP sources: legitimate ViewState (.NET, check MAC validation), Java RMI/JMX internal APIs exposed by mistake (that is itself a finding).

### XXE
- Patterns: `<!DOCTYPE`, `<!ENTITY`, `SYSTEM "file://`, `SYSTEM "http://`, parameter entities `%xxe;`, in XML, SOAP, SVG, DOCX/XLSX uploads.
- Success: file content in response, outbound fetch of DTD.

### File upload / web shell (T1505.003)
- Patterns: multipart filename with `.php`, `.phtml`, `.jsp`, `.jspx`, `.aspx`, `.ashx`, `.war`, double extensions `x.jpg.php`, null byte `x.php%00.jpg`,
  content-type mismatch, magic bytes `GIF89a` + `<?php`.
- Follow-up: GET/POST to the uploaded path; small POSTs with parameters like `cmd`, `c`, `pass`, `z0` (China Chopper), encrypted bodies to a new `.jsp` (Behinder/Godzilla-style).
- Success: 200 on the uploaded script path, new file in web root (EDR file events), web shell outbound rules 955xxx.

### Credential stuffing / brute force (T1110.004, T1110.003)
- Signals: POST to `/login`, `/oauth/token`, `/api/auth` at > 10 req/min per client or > 100 distinct usernames per IP/ASN/JA4 per hour,
  failure ratio > 80%, many IPs sharing one JA4/UA, residential proxy ASNs, credential lists matching breach-corpus formats.
- Success: login success (302 to app, token issued) from the cluster, then profile/payment changes, new MFA device, gift-card redemption.
- Handoff: successful accounts → `identity-compromise-investigation`.

### API abuse (OWASP API Top 10 2023)
- BOLA/IDOR (API1): sequential or enumerated object IDs from one principal, 200 for IDs outside their tenant.
- Broken authentication (API2): token reuse across IPs/countries, unsigned/`alg:none` JWTs.
- Broken object property level authorization (API3): mass-assignment fields in body (`isAdmin`, `role`, `price`, `tenantId`).
- Unrestricted resource consumption (API4): `limit=100000`, deep GraphQL queries, batch queries, introspection in prod.
- Unrestricted access to sensitive business flows (API6): scalping/checkout automation.
- Success: response sizes and 200 ratio for enumerated IDs; data returned outside the principal's scope.

### Recon / scanner noise (T1595.002, T1595.003)
- Paths: `/.env`, `/.git/HEAD`, `/.git/config`, `/.aws/credentials`, `/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin/`, `/actuator/env`,
  `/server-status`, `/cgi-bin/`, `/vendor/phpunit/…/eval-stdin.php`, `/boaform/`, `/HNAP1`, `/owa/auth/`, `/remote/fgt_lang`, `/.DS_Store`, `*.bak`/`*.zip`/`*.sql`.
- UAs: `zgrab`, `masscan`, `Nuclei`, `Nikto`, `sqlmap`, `Go-http-client` (generic), `python-requests` (generic), `Mozilla/5.0 zgrab`, `curl/`.
- Escalate only if a recon path returned **200 with non-error size** (exposed secrets, source code, admin panel).

## 3. Response baselines for success checks
- Compute per endpoint (method + normalized path, IDs replaced by `{id}`) over 7 days of successful (2xx) requests: median and MAD of bytes and response time.
- Outlier: bytes > median + 3×MAD **and** > 2× median; time > median + sleep value − 0.5 s.
- WAF block pages have a fixed size: exclude them from baselines.

## 4. Known false-positive hot spots (check before tuning)
| Source | Typical rules | Narrow fix |
|---|---|---|
| Rich-text/CMS editors | 941xxx XSS, 942xxx | Exclude the editor field from XSS rules on the authenticated save endpoint only; enforce server-side sanitizer |
| Search boxes | 942xxx SQLi | Exclude `ARGS:q` from specific 942 rules at PL2+; keep PL1 SQLi rules |
| JWT / SAML / base64 blobs in cookies/headers | 942xxx, 920xxx | Exclude the specific cookie/header name from content rules |
| Password fields with special characters | 942xxx, 932xxx | Exclude `ARGS:password` from injection rules (passwords are hashed, never interpolated); verify |
| File uploads of office docs/PDF | 920xxx (multipart), 944xxx | Exclude `FILES_TMP_CONTENT` inspection on the upload endpoint; scan uploads with AV/sandbox instead |
| Monitoring/health checks | 913xxx, 920xxx (missing headers) | Allow by source CIDR + path + UA combination, not by UA alone |
| GraphQL bodies | 942xxx, 932xxx | Parse-aware inspection or exclude `ARGS:query` with GraphQL-specific depth/complexity limits |
| Legacy clients (no `Accept`, HTTP/1.0) | 920xxx | Accept the specific client via a scoped rule |
