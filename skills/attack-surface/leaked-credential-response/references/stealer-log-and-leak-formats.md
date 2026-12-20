# Leak sources, formats and dating

## Source types
| Type | Typical content | Freshness signal | Implies infected device? |
|---|---|---|---|
| `infostealer` | Per-victim archive: saved browser passwords (URL, user, password), cookies, autofill, system info, screenshot | Capture date in system info / folder timestamp | **Yes** (the victim machine ran the stealer) |
| `breach_dump` | Third-party site database: email, hash or password, profile | Breach date announced by site or researcher | No (third-party site was breached) |
| `combo_list` | `email:password` lines aggregated from many old breaches | Usually unknown; often years old | No |
| `paste` | Ad hoc dumps on paste sites/forums | Paste date | Depends on content |
| `code_repo` | Credentials or keys committed in public repos | Commit date | No (developer mistake), but check developer device if other signs |

## Typical infostealer log fields (names vary by family and by provider)
- `System.txt` / `Information.txt` / `UserInformation.txt`: computer name, Windows user, IP, country, OS,
  HWID, malware build/path, install/capture date, AV list.
- `Passwords.txt` / `All Passwords.txt`: `URL`, `Username`/`Login`, `Password`, `Application` (browser).
- `Cookies/*.txt`: Netscape cookie format, domain, expiry, name, value.
- `Autofills`, `CreditCards`, `Wallets`, `FileGrabber`: additional data; note presence, do not copy content.

Providers usually normalize these into: `victim_id, computer_name, os_user, ip, country, malware_family,
capture_date, credentials[{url, login, password_present}], cookies[{domain, expires}]`.

**Device matching keys (strongest first):** HWID/device ID if your EDR or MDM stores it → computer name +
OS user → public IP + capture date ±1 day vs VPN/IdP sign-ins → malware path seen in EDR telemetry.

## Dating rules
- Use the capture or breach date, never the feed's ingestion date.
- If several dates exist, use the latest credible one for risk (freshest) and the earliest for the sign-in
  lookback start.
- Unknown date: assume 90 days before first-seen for risk, but extend the sign-in lookback to the maximum log
  retention.

## Corporate app indicators in stealer logs
IdP login pages, SSO portals, VPN/remote-access gateways, webmail, VDI portals, admin consoles of SaaS and
cloud providers, code hosting, password managers' web vaults, internal hostnames. A log with any of these
for an org identity is `corporate_app=true`.

## User notification template (send out of band)
```
Subject: Action taken on your account after a credential exposure

Our security team found that a password or session linked to your work account appeared in
<source type: e.g., a third-party data breach / malware log> dated <date>.
What we did: <reset your password / signed you out of all sessions> on <date, UTC>.
What you should do:
- Do not reuse your work password on any other site; change it anywhere you reused it.
- If you saved work passwords in a personal browser or used a personal device, tell us: <contact>.
- Report any unexpected MFA prompt immediately to <contact>.
We will never ask you for your password.
```
For infostealer cases on personal devices, add: "the device may be infected; please do not use it for work
until it has been cleaned (we can help: <contact>)".
