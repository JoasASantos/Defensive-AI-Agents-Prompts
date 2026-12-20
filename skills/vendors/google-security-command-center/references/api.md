# Google Security Command Center: API reference

Checked: 2026-12. Endpoints not confirmed in Google docs are marked `TODO-verify`.

## Auth
- OAuth 2.0 bearer token with scope `https://www.googleapis.com/auth/cloud-platform` (SCC also accepts
  `https://www.googleapis.com/auth/securitycenter`).
- Get a token: `gcloud auth print-access-token` (user or impersonated SA:
  `gcloud auth print-access-token --impersonate-service-account=scc-reader@<proj>.iam.gserviceaccount.com`),
  or the metadata server on GCE/GKE/Cloud Run. Service-account JSON keys are discouraged; prefer impersonation or
  workload identity federation.
- Header `Authorization: Bearer <token>`; set `x-goog-user-project: <project>` when quota must bill to a specific
  project (user credentials).

## Base URLs
| Service | Base | Notes |
|---|---|---|
| Security Command Center v2 | `https://securitycenter.googleapis.com/v2/` | Regional endpoints exist for data residency (`me-central2`, `us`, `eu` listed in docs); host format TODO-verify |
| Cloud Asset Inventory | `https://cloudasset.googleapis.com/v1/` | |
| Cloud Logging | `https://logging.googleapis.com/v2/` | |
| Compute Engine | `https://compute.googleapis.com/compute/v1/` | Response actions |
| IAM | `https://iam.googleapis.com/v1/` | Response actions |

## Read endpoints (tier R)

| Use case | Method + path | Doc |
|---|---|---|
| List findings (all sources) | `GET /v2/{parent}/sources/-/locations/global/findings?filter=&orderBy=&pageSize=&pageToken=&fieldMask=` where parent = `organizations/{id}` / `folders/{id}` / `projects/{id}` | https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.locations.findings/list |
| Group findings (counts by property) | `POST /v2/{parent}/sources/-/locations/global/findings:group` body `{"filter":"...","groupBy":"category"}` | https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources.locations.findings/group (TODO-verify exact path page) |
| List sources | `GET /v2/{parent}/sources` | https://cloud.google.com/security-command-center/docs/reference/rest/v2/organizations.sources/list |
| Attack paths (Premium/Enterprise) | `GET /v2/{parent}/simulations/{sim}/.../attackPaths` | TODO-verify; use MCP `list_attack_paths` |
| Search resources | `GET /v1/{scope}:searchAllResources?query=&assetTypes=&pageSize=&pageToken=` | https://cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources |
| Search IAM policies | `GET /v1/{scope}:searchAllIamPolicies?query=&pageSize=&pageToken=` | https://cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllIamPolicies |
| Audit / log entries | `POST /v2/entries:list` body `{"resourceNames":["projects/p"],"filter":"...","orderBy":"timestamp desc","pageSize":1000}` | https://cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list |

Findings list notes (confirmed): `pageSize` default 10, max 1000; filter is AIP-160 (`AND`, `OR`, `-` negation,
`=` and `:` operators; comparisons on integers and event time); orderBy fields include `eventTime`, `createTime`,
`severity`, `category`, `state`, `findingClass`, `attackExposure.score`. IAM permission `securitycenter.findings.list`.
v2 has **no findings.get**: list with `filter=name="<full name>"`.

## State changes on findings (tier R*)

| Action | Method + path | Body | Permission |
|---|---|---|---|
| Mute / unmute | `POST /v2/{findingName}:setMute` | `{"mute":"MUTED"}` or `UNMUTED` | `securitycenter.findings.setMute` |
| Active / inactive | `POST /v2/{findingName}:setState` | `{"state":"INACTIVE"}` | `securitycenter.findings.setState` (TODO-verify name) |
| Security marks | `PATCH /v2/{findingName}/securityMarks` | `{"marks":{"case":"INC-123"}}` | TODO-verify path |

Muting can hide an active threat from default views: require a verdict and approval before muting `THREAT` findings.

## Response actions (tier C/D): outside SCC
SCC has no containment endpoints. Use the resource APIs, after approval.

| Action | Tier | Method + path | Doc |
|---|---|---|---|
| Disable a service-account key | C | `POST /v1/projects/{p}/serviceAccounts/{sa}/keys/{keyId}:disable` (iam) | https://cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys/disable |
| Disable a service account | C | `POST /v1/projects/{p}/serviceAccounts/{sa}:disable` (iam) | https://cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/disable |
| Snapshot a disk (forensics) | R* | `POST /compute/v1/projects/{p}/zones/{z}/disks/{disk}/createSnapshot` | https://cloud.google.com/compute/docs/reference/rest/v1/disks/createSnapshot |
| Network-quarantine a VM | C | `POST /compute/v1/projects/{p}/global/firewalls` (deny-all ingress/egress, high priority, `targetTags:["quarantine"]`) + `POST .../instances/{i}/setTags` | https://cloud.google.com/compute/docs/reference/rest/v1/firewalls/insert |
| Stop a VM | C | `POST /compute/v1/projects/{p}/zones/{z}/instances/{i}/stop` (loses memory: snapshot/collect first) | https://cloud.google.com/compute/docs/reference/rest/v1/instances/stop |
| Remove an IAM binding | C | `getIamPolicy` → edit → `setIamPolicy` with `etag` on the resource | Resource-specific |
| Delete key / resource | D | manual only | - |

The script implements only `set-mute` and `set-state`, both dry-run unless `--execute --confirm <findingId>`.

## Pagination
All three services use `pageToken` / `nextPageToken`. CAI `pageSize` max 500 (TODO-verify); Logging max 1000.

## Rate limits
Per-project quotas per API (see the Quotas page of each API in the console). HTTP 429 / `RESOURCE_EXHAUSTED` →
exponential backoff; the script retries 429/500/503 up to 6 times. Logging `entries.list` has a low read quota
(TODO-verify current value): narrow filters and time ranges.

## curl examples
```bash
TOKEN=$(gcloud auth print-access-token)
ORG=organizations/${GCP_ORG_ID}

# Active high/critical threat findings in the last 24 h
curl -s -H "Authorization: Bearer $TOKEN" -G \
  "https://securitycenter.googleapis.com/v2/${ORG}/sources/-/locations/global/findings" \
  --data-urlencode 'filter=state="ACTIVE" AND finding_class="THREAT" AND (severity="HIGH" OR severity="CRITICAL")' \
  --data-urlencode 'pageSize=100'

# Public IAM bindings org-wide
curl -s -H "Authorization: Bearer $TOKEN" -G \
  "https://cloudasset.googleapis.com/v1/${ORG}:searchAllIamPolicies" --data-urlencode 'query=policy:(allUsers OR allAuthenticatedUsers)'

# Admin Activity audit logs for one principal
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  https://logging.googleapis.com/v2/entries:list \
  -d '{"resourceNames":["projects/'"${GOOGLE_CLOUD_PROJECT}"'"],"filter":"logName:\"cloudaudit.googleapis.com%2Factivity\" AND protoPayload.authenticationInfo.principalEmail=\"suspect@example.com\"","orderBy":"timestamp desc","pageSize":200}'
```
