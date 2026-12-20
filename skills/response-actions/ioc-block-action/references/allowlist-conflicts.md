# Allowlist conflict patterns (check before every block)

Maintain an org-specific list (`allowlist.yaml` or a SIEM lookup) and use this file as the baseline.

## 1. Shared infrastructure (never block by IP)
- CDNs / reverse proxies: Cloudflare, Akamai, Fastly, Amazon CloudFront, Azure Front Door/CDN, Google Cloud CDN,
  Imperva, StackPath, Bunny. Their published IP ranges change: fetch the current lists (each provider publishes
  them, e.g., Cloudflare `ips-v4`, AWS `ip-ranges.json`, Azure Service Tags JSON, Google `cloud.json`/`goog.json`).
- Cloud provider compute ranges (AWS EC2, Azure, GCP, OCI, DigitalOcean, Linode, Vultr, Hetzner, OVH): an IP
  block is acceptable only short-term (≤ 7 days) because addresses are reassigned.
- Tor exit nodes: block by policy (category), not per incident IP.

## 2. Business SaaS (never block; tenant abuse is handled differently)
Identity (Okta, Entra ID login endpoints, Ping), productivity (M365, Google Workspace), collaboration (Slack,
Teams, Zoom, Webex), CRM/ITSM (Salesforce, ServiceNow), code (GitHub, GitLab, Bitbucket), security tools
(EDR clouds, SIEM ingestion endpoints). Keep the org's SaaS inventory as the authoritative source.

## 3. Platforms abused for hosting (block URL/path or exact subdomain only)
`*.sharepoint.com`, `onedrive.live.com`, `1drv.ms`, `drive.google.com`, `docs.google.com`, `storage.googleapis.com`,
`*.blob.core.windows.net`, `*.web.core.windows.net`, `*.s3.amazonaws.com`, `*.cloudfront.net`, `*.firebaseapp.com`,
`*.web.app`, `*.github.io`, `raw.githubusercontent.com`, `*.pages.dev`, `*.workers.dev`, `*.netlify.app`,
`*.vercel.app`, `*.herokuapp.com`, `*.azurewebsites.net`, `dropbox.com`, `wetransfer.com`, `pastebin.com`,
`discord.com`/`cdn.discordapp.com`, `t.me`, `notion.site`, `*.ngrok.io`/`*.ngrok-free.app` (often blocked by policy anyway),
`*.trycloudflare.com`.
Rule: block the full hostname when it is a unique attacker subdomain (e.g., `evil-123.pages.dev`), never the parent.

## 4. Redirectors and shorteners
`bit.ly`, `t.co`, `tinyurl.com`, `lnkd.in`, `ow.ly`, `goo.gl`, `rebrand.ly`, safe-links wrappers
(`*.safelinks.protection.outlook.com`, `urldefense.com`, `*.mimecast.com` link rewrite). Expand first; block the
final URL; block the shortener path only.

## 5. Always-escalate list
- Our domains, subsidiaries, brand domains, and our public IP ranges.
- Partner, supplier, bank and payment-processor domains (supplier list from procurement): a malicious message
  from them means a compromised partner → `sender-block-action` with partner notification, IR.
- Public DNS resolvers and NTP servers.
- Update/CRL/OCSP endpoints (Windows Update, Apple, OS package mirrors, certificate authorities): blocking breaks
  patching and TLS validation.

## 6. Output of the check
For each indicator: `allowlist_conflict: null | {category, matched_pattern, alternative}`.
