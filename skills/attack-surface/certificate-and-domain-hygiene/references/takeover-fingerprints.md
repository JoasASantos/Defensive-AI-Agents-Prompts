# Subdomain takeover patterns

A record is **dangling** when it points at a resource the org no longer controls. It is **claimable** when the
provider lets any customer create a resource with that name. Provider behavior changes over time: verify
against the provider's current documentation and the community-maintained "can-i-take-over-xyz" project
before rating a record as claimable. Never claim a resource outside the org's own accounts.

| Target pattern (CNAME) | Provider | Dangling signal | Typically claimable? |
|---|---|---|---|
| `*.s3.amazonaws.com`, `*.s3-website-<region>.amazonaws.com` | AWS S3 static site | HTTP 404 `NoSuchBucket` | Yes (bucket names are global) |
| `*.cloudfront.net` | AWS CloudFront | Error "The request could not be satisfied" / bad request for the CNAME | Depends; alternate domain names are now validated |
| `*.elasticbeanstalk.com` | AWS Elastic Beanstalk | NXDOMAIN on target | Yes (if environment name free in region) |
| `*.azurewebsites.net` | Azure App Service | NXDOMAIN on target | Yes (app names are global); Azure supports domain-verification TXT (`asuid`) to prevent it |
| `*.cloudapp.net`, `*.cloudapp.azure.com` | Azure Cloud Services / public IP DNS label | NXDOMAIN | Yes |
| `*.trafficmanager.net` | Azure Traffic Manager | NXDOMAIN | Yes |
| `*.blob.core.windows.net`, `*.web.core.windows.net` | Azure Storage | NXDOMAIN / `ResourceNotFound` | Yes |
| `*.azureedge.net` | Azure CDN | NXDOMAIN | Yes |
| `*.storage.googleapis.com`, `c.storage.googleapis.com` | Google Cloud Storage | `NoSuchBucket` | Yes, but bucket names matching domains require domain verification |
| `*.herokuapp.com`, `*.herokudns.com` | Heroku | "No such app" | Varies |
| `*.github.io` | GitHub Pages | 404 "There isn't a GitHub Pages site here" | Possible unless the domain is verified in the GitHub org |
| `*.myshopify.com`, Zendesk, Fastly, Netlify, Vercel, Ghost, Webflow, Unbounce | SaaS custom domains | Vendor-specific "not configured" page | Varies by vendor; check current status |

## A/AAAA records to cloud IPs
Released elastic/public IPs return to the provider's pool and can be allocated to another customer. Compare
every A/AAAA pointing into cloud provider ranges with the org's currently allocated IPs (`cloud.inventory`).
Not ours → high; serving someone else's content → critical (incident).

## NS delegations
Sub-delegation to a cloud DNS provider (Route 53, Azure DNS, Cloud DNS, others) where the hosted zone was
deleted: on some providers another customer can create a hosted zone that lands on the same name servers and
take over the whole subdomain. Signal: `SERVFAIL`/`REFUSED` from the delegated name servers.

## Safe remediation (owner actions, approval required)
1. Preferred: **delete the DNS record** if the service is retired (confirm with `dns.logs` that it is not used).
2. If the service is still needed: **recreate/reclaim the resource in the org's own account**, then add the
   provider's domain-verification record (e.g., Azure `asuid` TXT, GitHub verified domains).
3. Process fix: decommissioning checklists must remove DNS **before** deleting the cloud resource; IaC should
   manage both together.
4. If content is already served by a third party: treat as incident — capture evidence (screenshot metadata,
   HTTP headers, certificate), remove the record, check for cookies scoped to the parent domain, hunt for
   phishing sent from or linking to the hostname.
