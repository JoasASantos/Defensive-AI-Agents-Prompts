# OpenCTI GraphQL cookbook

Send each query as `POST $OPENCTI_URL/graphql` with `{"query": "...", "variables": {...}}`.
Filters use the 6.x+ `FilterGroup` shape: `{"mode":"and","filters":[{"key":"…","values":["…"],"operator":"eq","mode":"or"}],"filterGroups":[]}`.
Operators include `eq`, `not_eq`, `gt`, `gte`, `lt`, `lte`, `nil`, `not_nil`, `starts_with`, `contains` (check the
Filters page of your version). Introspection is off by default; download the schema from `$OPENCTI_URL/schema`
to validate field names. Fields below are common in 6.x/7.x; anything uncertain is marked.

## 1. Observable by value
```graphql
query Obs($s: String) { stixCyberObservables(search: $s, first: 10) { edges { node {
  id standard_id entity_type observable_value x_opencti_score created_at
  objectLabel { value } objectMarking { definition } createdBy { name } } } } }
```
## 2. Indicator by value (search hits pattern and name)
```graphql
query Ind($s: String) { indicators(search: $s, first: 20) { edges { node {
  id standard_id name pattern pattern_type x_opencti_score x_opencti_detection valid_from valid_until revoked confidence
  createdBy { name } objectMarking { definition } objectLabel { value } } } } }
```
## 3. Latest reports (last N days)
```graphql
query R($f: FilterGroup) { reports(filters: $f, first: 25, orderBy: published, orderMode: desc) {
  pageInfo { hasNextPage endCursor globalCount }
  edges { node { id name published report_types confidence createdBy { name } objectMarking { definition } } } } }
```
Variables: `{"f":{"mode":"and","filters":[{"key":"published","values":["2026-12-13T00:00:00Z"],"operator":"gt"}],"filterGroups":[]}}`
## 4. Reports containing an entity
Same as 3 with filter `{"key":"objects","values":["<internal-id>"]}` (values are internal IDs, not names).
## 5. Intrusion set / malware / threat actor by name
```graphql
query E($types: [String], $s: String) { stixDomainObjects(types: $types, search: $s, first: 10) { edges { node {
  id standard_id entity_type ... on IntrusionSet { name aliases description first_seen last_seen }
  ... on Malware { name aliases is_family malware_types } ... on ThreatActor { name aliases } } } } }
```
Variables: `{"types":["Intrusion-Set"],"s":"APT29"}` (also `Malware`, `Threat-Actor-Group`, `Campaign`, `Tool`).
## 6. Relationships around an entity (one hop)
```graphql
query Rel($id: [String]) { stixCoreRelationships(fromOrToId: $id, first: 100) { edges { node {
  relationship_type confidence start_time stop_time
  from { ... on BasicObject { id entity_type } ... on StixDomainObject { representative { main } } }
  to   { ... on BasicObject { id entity_type } ... on StixDomainObject { representative { main } } } } } } }
```
(`fromOrToId` argument and `representative` field: TODO-verify on your version; fall back to `fromId`/`toId` filters.)
## 7. ATT&CK techniques used by an intrusion set
Query 6 with `relationship_type` filter `uses` and `toTypes: ["Attack-Pattern"]` (TODO-verify arg name), then read
`x_mitre_id` on the Attack-Pattern nodes.
## 8. High-score, still-valid indicators from the last 30 days (hunt export)
```graphql
query X($f: FilterGroup, $after: ID) { indicators(filters: $f, first: 500, after: $after, orderBy: created_at, orderMode: desc) {
  pageInfo { hasNextPage endCursor globalCount } edges { node { id name pattern pattern_type x_opencti_score valid_until x_opencti_main_observable_type } } } }
```
Filters: `x_opencti_score gte 70`, `created_at gt <date>`, `revoked eq false`.
## 9. Indicators linked to a malware family
Filter `indicates` relations from query 6 on the malware ID, or `indicators` with filter key `regardingOf`
(`{"key":"regardingOf","values":[{"key":"id","values":["<malware-id>"]},{"key":"relationship_type","values":["indicates"]}]}`; TODO-verify).
## 10. Sightings of an indicator
```graphql
query S($f: FilterGroup) { stixSightingRelationships(filters: $f, first: 50) { edges { node {
  first_seen last_seen attribute_count from { ... on Indicator { name } } to { ... on Identity { name } } } } } }
```
Filter `fromId eq <indicator-id>` (TODO-verify key name).
## 11. Incident-response cases
```graphql
query C($s: String) { caseIncidents(search: $s, first: 20, orderBy: created, orderMode: desc) { edges { node {
  id name severity priority created status { template { name } } objectAssignee { name } } } } }
```
## 12. Vulnerability context
`stixDomainObjects(types:["Vulnerability"], search:"CVE-2024-3400")` then query 6 for `targets`/`uses` relations.
## 13. Platform health / identity
`{ about { version } me { name user_email } }`
