# Wiz query cookbook

Wiz has no text query language. You query it in two ways:
1. **GraphQL API** (`https://api.<dc>.app.wiz.io/graphql`): typed queries such as `issuesV2`,
   `vulnerabilityFindings`, plus a Security Graph search query.
2. **Security Graph query** (console Explorer / API `graphSearch`): a JSON tree of entity `type`s, `where`
   filters and `relationships`. The console can **export any graph query as JSON**: build it in
   Explorer, copy it, and pass it to `wiz_api.py graph --query-file`.

Confirmation status: `issuesV2` and `vulnerabilityFindings` with the fields below are confirmed from an
open-source Wiz client (`cartography-cncf/cartography`, `cartography/intel/wiz/`), because the official Wiz API
reference is behind the customer login. Anything marked `TODO-verify` must be checked in your tenant's GraphQL
schema (Wiz docs > API, or introspection where allowed). Filter enum values: `TODO-verify` where marked.

## Natural-language questions (MCP)
When the Wiz MCP server is connected, ask the question directly and record the tool call. Good phrasings:
- "List open critical Wiz Issues created in the last 24 hours with their resources and projects."
- "Show the Security Graph path from the internet to resource `<provider id>`."
- "Which identities can read bucket `<name>`?"
- "List active Wiz Defend threats in the last 7 days with actor and source IP."

## GraphQL queries

### Q1. Open critical/high Issues changed in the last 24 h (confirmed fields)
```graphql
query Issues($first: Int, $after: String, $filterBy: IssueFilters) {
  issuesV2(filterBy: $filterBy, first: $first, after: $after) {
    nodes {
      id createdAt updatedAt statusChangedAt status severity type
      control { id name description resolutionRecommendation }
      sourceRule { id name }
      project { id name }
      entitySnapshot { id type nativeType name cloudPlatform region subscriptionExternalId subscriptionName providerId externalId }
    }
    pageInfo { hasNextPage endCursor }
  }
}
```
Variables:
```json
{"first": 100, "filterBy": {"status": ["OPEN", "IN_PROGRESS"], "severity": ["CRITICAL", "HIGH"],
 "statusChangedAt": {"after": "2026-12-19T00:00:00Z"}}}
```

### Q2. Toxic combinations only
Same as Q1 with `"type": ["TOXIC_COMBINATION"]`.

### Q3. Wiz Defend / runtime threats (Issues of type THREAT_DETECTION)
Same as Q1 with `"type": ["THREAT_DETECTION"]`. For the underlying detections and cloud events (actor, IP,
event names) use the MCP server or the console Threats page: the `detections` / `cloudEvents` queries are
`TODO-verify`.

### Q4. Issues on one resource
Add an entity filter to Q1. The filter key name is `TODO-verify` (for example `relatedEntity: {id: "<wiz id>"}`).
Workaround without the key: pull Q1 and filter client-side on `entitySnapshot.providerId`.

### Q5. Exploitable vulnerabilities (confirmed fields)
```graphql
query Vulns($first: Int, $after: String, $filterBy: VulnerabilityFindingFilters) {
  vulnerabilityFindings(filterBy: $filterBy, first: $first, after: $after) {
    nodes {
      id name CVSSSeverity score hasExploit hasCisaKevExploit status
      firstDetectedAt lastDetectedAt fixedVersion detailedName version locationPath portalUrl
      vulnerableAsset { ... on VulnerableAssetBase { id type name region providerUniqueId cloudPlatform subscriptionExternalId } }
    }
    pageInfo { hasNextPage endCursor }
  }
}
```
Filter `hasExploit` / `hasCisaKevExploit` client-side (`wiz_api.py vulns --kev-only`) unless your schema exposes
server-side filters (`TODO-verify`).

### Q6. One CVE across the estate
Q5 with a filter on the vulnerability name (`filterBy.vulnerabilityExternalId: ["CVE-2026-XXXX"]`, key name
`TODO-verify`) or client-side filter on `name`.

## Security Graph queries (`graphSearch`, JSON body `TODO-verify` against your Explorer export)

Shape used by the Explorer export (check yours before use):
```json
{"type": ["<ENTITY_TYPE>"], "select": true, "where": {"<field>": {"EQUALS": ["value"]}},
 "relationships": [{"type": [{"type": "<REL>"}], "with": {"type": ["<OTHER_TYPE>"], "select": true}}]}
```

### G1. Internet-exposed VMs with a critical vulnerability that has an exploit
Build in Explorer: *Virtual Machine* → "exposed to internet" → *Vulnerability* where severity = Critical and
has exploit. Export JSON and run it.

### G2. Buckets / storage that are public **and** hold sensitive data
Explorer: *Bucket* where public = true → *Data Finding* (classifier: PII / secrets / financial).

### G3. Who can reach this data store (CIEM)
Explorer: *User Account / Service Account / Role* → "has effective permission (data read/write/admin)" → *Bucket
or Database* where external ID = `<id>`.

### G4. Admin identities on internet-exposed compute (lateral blast radius)
*Virtual Machine / Container* exposed to internet → *uses identity* → identity with admin permissions.

### G5. Access keys older than 90 days with admin permissions
*Access Key* where `lastRotated` older than 90 d → *owned by* → *User Account* with admin.

### G6. Privileged Kubernetes workloads
*Kubernetes Pod / Container* where privileged = true or hostPath mounted → *in cluster* → cluster name.

### G7. Cross-account trust to unknown accounts
*Role* → "trusts" → *external account* not in your organization.

### G8. Resources reachable from a compromised identity (incident scope)
*Identity* where name = `<principal>` → "has effective permission" → any resource (group by type). Use this to
scope `cloud-incident-investigation`.

## Recording queries
Paste the exact JSON / GraphQL and variables into `queries_run` in the output envelope so others can reproduce.
