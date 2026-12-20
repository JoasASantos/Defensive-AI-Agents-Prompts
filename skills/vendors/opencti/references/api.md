# OpenCTI GraphQL API reference (for the agent)

Docs: https://filigran.io/docs/develop/apis/graphql/ (moved from docs.opencti.io/latest/reference/api), MCP:
https://filigran.io/docs/xtm-one/use/in-opencti/. Python client: `pycti` (not used here: stdlib only). Checked 2026-12.

## Auth
- `Authorization: Bearer $OPENCTI_TOKEN`. Tokens (`flgrn_octi_tkn_…`) are created under **Profile > API access**
  with 30/60/90-day, 1-year or unlimited lifetime; the user's role needs **Allow token usage**.
- Basic auth (`login:password`) exists but needs extra platform settings and does not work for SSO users: avoid.
- Base URL: your platform, `$OPENCTI_URL` (self-hosted or Filigran SaaS tenant URL). One endpoint: `POST /graphql`
  (GET → 405). Playground: `/public/graphql`. Schema download: `/schema`.
- Permissions = the user's role capabilities, organisation and max marking definitions.

## Read operations (GraphQL queries; field sets in `queries.md`)
| Use case | Query |
|---|---|
| Health / identity | `about { version }`, `me { name }` |
| Observables by value | `stixCyberObservables(search:, filters:, first:, after:)` |
| Indicators | `indicators(search:, filters:, first:, after:, orderBy:, orderMode:)` |
| Reports | `reports(filters:, first:, after:, orderBy: published, orderMode: desc)` (example confirmed in docs) |
| Domain objects by type (intrusion sets, malware, actors, vulnerabilities) | `stixDomainObjects(types:, search:, first:)` |
| Relationships | `stixCoreRelationships(...)` (argument names TODO-verify per version) |
| Sightings | `stixSightingRelationships(filters:)` (TODO-verify filter keys) |
| Cases | `caseIncidents(search:, first:)` |

Only the `reports` query shape and the `about/me` example are copied verbatim from the docs; the others follow the
public schema conventions and must be validated against `/schema` on first use (TODO-verify).

## Write operations (not in the script)
Mutations (`indicatorAdd`, `stixCyberObservableAdd`, `caseIncidentAdd`, `noteAdd`, `stixSightingRelationshipAdd`,
`…FieldPatch`, `…Delete`) exist in the schema; names TODO-verify against `/schema`.
| Action | Tier | Rule |
|---|---|---|
| Case / note / sighting create or update | R* | Analyst approval; dedicated write user |
| Indicator create, observable → indicator promotion, score or validity raise | C | May reach blocking controls through connectors |
| Revoke indicator / set `valid_until` = now | C | This is also the rollback for an unwanted block |
| Delete anything | D | Deny for the agent |

## Pagination
Connections: `first` (default 500, capped at 5,000) + `after` = previous `pageInfo.endCursor`; stop when
`hasNextPage` is false. `globalCount` gives the total. Keep `orderBy`/`filters` identical across pages.

## Rate limits
Rate protection per client address + user agent (defaults: 10,000 req/s; 30,000 req / 60 s with secure HTTP
defaults; configurable). Over the limit → HTTP 429 `{"message":"Too many requests, please try again later."}`.
Request bodies > 10 MB are refused. The script backs off on 429.

## curl examples
```bash
curl -s "$OPENCTI_URL/graphql" -H "Authorization: Bearer $OPENCTI_TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "{ about { version } me { name user_email } }"}'

curl -s "$OPENCTI_URL/graphql" -H "Authorization: Bearer $OPENCTI_TOKEN" -H "Content-Type: application/json" \
  -d '{"query":"query($s:String){ indicators(search:$s, first:10){ edges { node { id name pattern x_opencti_score valid_until } } } }","variables":{"s":"evil.example"}}'
```
