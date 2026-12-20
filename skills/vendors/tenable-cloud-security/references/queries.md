# Tenable Cloud Security query cookbook

Tenable Cloud Security has no text query language: use the **MCP server** (natural language) or the **GraphQL
API**. Objects and filter keys below come from the Tenable developer portal examples; enum spellings and
filter input types are `TODO-verify` against your tenant's API explorer.

## MCP prompts (record the tool and arguments the client shows)
1. "List open critical and high findings in account `<id>` created in the last 7 days, with policy and resources."
2. "What are the net effective permissions of `<principal ARN / object ID / service account>`? Highlight
   privilege-escalation and data-access permissions."
3. "Which identities can read or write storage `<bucket / storage account / GCS bucket>`?"
4. "Which principals have permissions unused for more than 90 days and admin-level access?"
5. "Who can assume role `<role>` or impersonate service account `<sa>`, including external accounts?"
6. "List publicly exposed compute with critical VPR vulnerabilities."
7. "Show Kubernetes clusters with privileged workloads or cluster-admin bindings to service accounts."
8. "Compliance posture of account `<id>` against CIS: failing controls only."

## GraphQL

### Q1. Open high/critical findings
```graphql
{ Findings(first: 100, after: null, filter: {Severities: [Critical, High], Statuses: [Open]}) {
    nodes { Id Policy Severity Status SubStatus AccountId AccountName AccountPath Provider Resources
            CreationTime OpenTime StatusUpdateTime Description Remediation Link }
    pageInfo { hasNextPage endCursor } } }
```

### Q2. Findings for one account
Q1 with `filter: {AccountIds: ["<account id>"]}`.

### Q3. Findings by provider
Q1 with `filter: {Providers: [Aws]}` (enum values `TODO-verify`: `Aws`, `Azure`, `Gcp`, `Oci`).

### Q4. Vulnerability findings only
Q1 with `filter: {Types: [<vulnerability finding types>]}` (type names `TODO-verify` from the portal page
"Vulnerability Findings Only").

### Q5. Findings by category / family
Q1 with `filter: {Categories: [...]}` or `filter: {Families: [...]}` (values `TODO-verify`).

### Q6. Inventory for one account
```graphql
{ Entities(first: 100, after: null, filter: {AccountIds: ["<account id>"]}) {
    nodes { Id Name Type: __typename AccountId AccountName Provider Region CreationTime SyncTime Tags Labels }
    pageInfo { hasNextPage endCursor } } }
```

### Q7. AWS resources with ARNs
Q6 plus `... on AwsResource { Arn }` (fragment field name `TODO-verify`).

### Q8. Critical/high VPR vulnerability instances (unresolved)
```graphql
{ VulnerabilityInstances(first: 100, after: null, filter: {VprSeverities: [Critical, High], Resolved: false}) {
    nodes { Id } pageInfo { hasNextPage endCursor } } }
```
Add node fields from your schema (VM, CVE, VPR score, EPSS: `TODO-verify`).

### Q9. Vulnerabilities with CVSS / VPR / EPSS
`Vulnerabilities(first: 1000, filter: {VprSeverities: [Critical]})` with the score fields from your schema
(`TODO-verify`).

### Q10. Stale data check
Q6 sorted client-side by `SyncTime`; anything older than 24 h means the connector may be broken.
