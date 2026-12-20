# Web attack success indicators

| Attack | Attempt signals (edge) | Success signals (lower layers) |
|---|---|---|
| SQL injection | `UNION SELECT`, `' OR 1=1`, `SLEEP(`, `WAITFOR DELAY`, `extractvalue(`, sqlmap UA/`--batch` tamper patterns | DB audit: app account querying `information_schema`/`sys.tables`/`pg_catalog`, `SELECT` row counts >> baseline; responses 200 with size outliers; time-based: response time ≈ sleep value repeatedly; app logs: SQL errors from one IP followed by clean 200s |
| Command injection / RCE | `;id`, `$(…)`, `` ` ``, `|nslookup`, `${jndi:`, OGNL/SpEL expressions, deserialization gadgets (`rO0AB`, `AAEAAAD/////`) | Web process children (`sh`, `cmd.exe`, `powershell`), outbound DNS/HTTP to payload callback domain, new files in `/tmp`, `C:\Windows\Temp` |
| File upload → webshell | Multipart uploads with `.php`, `.aspx`, `.jsp`, double extensions (`.jpg.php`), `Content-Type` spoofing | New script file in web-served dir, then GET/POST to it from external IPs returning 200, small consistent responses, `cmd=`/`c=`/`pass=` params, POST bodies base64 |
| Path traversal / LFI | `../`, `%2e%2e%2f`, `..%c0%af`, `/etc/passwd`, `win.ini`, `php://filter` | 200 responses with sizes matching target files; follow-up use of secrets read (config DB creds used from new host) |
| SSRF | URL params pointing to `169.254.169.254`, `metadata.google.internal`, `localhost`, internal ranges, `gopher://`, `file://` | Web host requesting IMDS paths `/latest/meta-data/iam/security-credentials/`; cloud audit: instance-role credentials used from external IP |
| XXE | `<!DOCTYPE`, `<!ENTITY … SYSTEM` | Outbound to attacker DTD host; file content in responses |
| IDOR / BOLA | Sequential or enumerated object IDs from one session | Same session gets 200 for many objects owned by other users; data volume per session >> baseline |
| Credential stuffing (OAT-008) | Many distinct usernames per IP/ASN/JA4, residential proxy ASNs, low success rate (0.1–2%) | Successful logins from the campaign infrastructure; post-login changes (email, phone, MFA, payout, shipping address) |
| Session hijack | Same session ID from two ASNs/UAs within minutes | Sensitive actions from the new fingerprint |
| Password-reset abuse | Reset requests for many accounts; host header injection in reset links | Reset token redeemed from IP ≠ requester; reset followed by MFA change |

## Webshell traits (static review as data only)
- PHP: `eval(`, `assert(`, `base64_decode(`, `gzinflate(`, `str_rot13(`, `preg_replace` with `/e`, `$_POST[...]($_POST[...])`, `system`, `passthru`, `shell_exec`.
- ASP.NET: `Process.Start`, `Assembly.Load(Convert.FromBase64String(`, `Request.Form` passed to compilers; China Chopper style one-liners `eval(Request.Item[...])`.
- JSP: `Runtime.getRuntime().exec(`, `ProcessBuilder`, `defineClass` with base64 (memory shells), `ClassLoader` abuse.
- Memory-resident shells (Java filter/servlet/listener injection, IIS modules): no file on disk; look for new filters/listeners registered at runtime, unusual `w3wp` loaded modules, request patterns to non-existent paths returning 200.
- Typical locations: upload dirs, `wp-content/uploads`, `aspnet_client`, `/images/`, IIS `inetpub\wwwroot`, Exchange `FrontEnd\HttpProxy\owa\auth`, Tomcat `webapps/`.

## ATO metrics thresholds (starting points, tune per app)
- > 20 distinct usernames from one IP in 10 min, or > 100 per ASN per hour on login.
- Login failure ratio > 90% for an IP with ≥ 50 attempts.
- Successful logins from IPs that had > 10 failures for other usernames in the prior 24 h.
