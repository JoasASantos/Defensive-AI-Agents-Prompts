# Vulnerability classes: sinks, correct defenses, secure patterns

| Class (CWE) | Typical sinks | Correct defense (context!) | Insufficient / wrong defense |
|---|---|---|---|
| SQL injection (CWE-89) | `execute(f"...{x}")`, `Statement.executeQuery(s+x)`, `$wpdb->query`, raw ORM (`.raw()`, `.extra()`, `knex.raw`) | Parameterized queries / bound parameters; allowlist for identifiers (ORDER BY column) | Escaping quotes manually, HTML-encoding, blocklists |
| OS command injection (CWE-78) | `os.system`, `subprocess(..., shell=True)`, `Runtime.exec(String)`, `child_process.exec`, backticks | Argument arrays without shell (`subprocess.run([...])`, `execFile`), allowlist values | Quoting with regex, stripping `;` |
| Code injection / eval (CWE-94/95) | `eval`, `exec`, `Function()`, template engines rendering user templates (SSTI) | Do not evaluate user input; sandboxed template with no user-supplied templates | Blocklisting keywords |
| XSS (CWE-79) | `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `|safe`, `Html.Raw`, `<%-` | Auto-escaping templates; context-aware encoding (HTML body, attribute, JS, URL); DOMPurify for rich HTML; CSP as defense in depth | Input blocklist of `<script>` |
| Path traversal (CWE-22) | `open(base + name)`, `File(…)`, `sendFile`, zip extraction (Zip Slip) | Canonicalize then verify prefix; map IDs to files; reject `..` after decoding | Replacing `../` once |
| SSRF (CWE-918) | HTTP clients fetching user URLs, PDF/image renderers, webhooks | Allowlist destinations; resolve DNS and block private/link-local (169.254.169.254, IMDSv2 required); disable redirects | Blocklisting `localhost` string |
| Insecure deserialization (CWE-502) | `pickle.loads`, `yaml.load` (unsafe loader), Java `ObjectInputStream`, .NET `BinaryFormatter`, `unserialize` | Data-only formats (JSON) with schema; safe loaders (`yaml.safe_load`); type allowlists | Signing without key management |
| XXE (CWE-611) | XML parsers with DTD enabled | Disable DTDs/external entities | Filtering `<!ENTITY` |
| Open redirect (CWE-601) | `redirect(request.args['next'])` | Relative paths only or allowlist | `startswith("https://our")` (bypass: `ourdomain.evil`) |
| Broken access control / IDOR (CWE-639, CWE-862) | Handlers fetching by ID without ownership check | Authorization check on every object access, policy layer | Hidden fields, UUIDs as "security" |
| Weak crypto (CWE-327/328/338) | MD5/SHA1 for passwords or signatures; ECB; `Math.random` for tokens | Argon2id/bcrypt/scrypt for passwords; AES-GCM; CSPRNG (`secrets`, `crypto.randomBytes`, `SecureRandom`) | Adding salt to MD5 |
| Hardcoded credentials (CWE-798) | Literals in code | Secret manager / workload identity | Base64 "encoding" → route to `secret-leak-response` |
| Log injection (CWE-117) | Logging raw user input | Structured logging, encode CR/LF | — |
| Mass assignment (CWE-915) | `Model(**request.json)`, `@ModelAttribute` binding | Explicit field allowlist / DTOs | — |

## Secure pattern examples

**Python SQL**
```python
# vulnerable
cur.execute(f"SELECT * FROM users WHERE id = {request.args['id']}")
# secure
cur.execute("SELECT * FROM users WHERE id = %s", (request.args['id'],))
```

**Node.js command**
```js
// vulnerable
exec(`convert ${req.query.file} out.png`)
// secure
execFile('convert', [path.basename(req.query.file), 'out.png'])
```

**Java path traversal**
```java
Path base = Paths.get("/srv/uploads").toRealPath();
Path p = base.resolve(name).normalize();
if (!p.startsWith(base)) throw new SecurityException("path traversal");
```

## Regression test idea template
"Given input `<payload class, e.g. ' OR '1'='1>` on `<route/param>`, the handler returns `<expected safe
behavior>` and the query/command log shows the value bound as a parameter." Keep payloads benign and
limited to test environments.
