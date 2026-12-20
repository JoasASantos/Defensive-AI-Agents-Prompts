# Prisma Cloud CSPM API reference (agent use)

Source: https://pan.dev/prisma-cloud/api/cspm/ (checked 2026-12). Only endpoints confirmed on pan.dev are listed;
everything else is `TODO-verify`. Script: `scripts/prisma_cloud_api.py`.

## Auth flow

1. `POST {PRISMA_API_URL}/login` with JSON `{"username": "<access key ID>", "password": "<secret key>"}`
   (optional `customerName` or `prismaId` for multi-tenant logins). Response: `{"token": "<JWT>", ...}`.
   Doc: https://pan.dev/prisma-cloud/api/cspm/app-login/
2. Send the JWT on every call as header **`x-redlock-auth: <JWT>`**.
3. Extend before the session times out: `GET /auth_token/extend` (same header) returns a new JWT.
   Doc: https://pan.dev/prisma-cloud/api/cspm/extend-session/

```bash
TOKEN=$(curl -s -X POST "$PRISMA_API_URL/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$PRISMA_ACCESS_KEY_ID\",\"password\":\"$PRISMA_SECRET_KEY\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
```

## Base URLs (stacks)

From the pan.dev operation pages: `https://api.prismacloud.io`, `https://api2.prismacloud.io`,
`https://api3.prismacloud.io`, `https://api4.prismacloud.io`, `https://api.anz.prismacloud.io`,
`https://api.eu.prismacloud.io`, `https://api2.eu.prismacloud.io`, `https://api.gov.prismacloud.io`,
`https://api.prismacloud.cn`, `https://api.ca.prismacloud.io`, `https://api.sg.prismacloud.io`,
`https://api.uk.prismacloud.io`, `https://api.ind.prismacloud.io`, `https://api.jp.prismacloud.io`,
`https://api.fr.prismacloud.io`. Use the stack matching your console (`app2` → `api2`).

## Read endpoints (tier R)

| Use case | Method + path | Key parameters | Doc |
|---|---|---|---|
| List alerts | `GET /v2/alert` | required `timeType=relative`, `timeAmount`, `timeUnit` (`minute`..`year`), `detailed`; filters `alert.status`, `policy.severity`, `policy.type` (`config`, `network`, `audit_event`), `policy.name`, `policy.id`, `cloud.type`, `cloud.account`, `cloud.accountId`, `account.group`, `cloud.region`, `resource.id`, `resource.name`, `resource.type`, `policy.remediable`; `limit` (≤10 000), `pageToken` | https://pan.dev/prisma-cloud/api/cspm/get-alerts-v-2/ |
| Alert details | `GET /alert/{id}?detailed=true` | | https://pan.dev/prisma-cloud/api/cspm/get-alert/ |
| Config (asset) search | `POST /search/config` | body `query` (RQL), `timeRange`, `limit`, `withResourceJson`, `heuristicSearch`, `sort` | https://pan.dev/prisma-cloud/api/cspm/search-config/ |
| Audit event search | `POST /search/event` | body `query` (RQL), `timeRange`, `limit`, `sort` (`time`, `user`, `operation`...), `filters` | https://pan.dev/prisma-cloud/api/cspm/search-events/ |
| Network (flow) search | `POST /search` | body `query` (RQL), `timeRange`, `cloudType` | https://pan.dev/prisma-cloud/api/cspm/search-network/ |
| Next search page, raw event data, CSV export, IAM query, policies | `TODO-verify` paths | | pan.dev Search / IAM / Policy sections |

`timeRange` body object: `{"type": "relative", "value": {"unit": "hour", "amount": 24}}`.

Responses: `/v2/alert` → `items[]`, `nextPageToken`, `totalRows`. Searches → `data.items[]`, `data.totalRows`,
`data.nextPageToken`. Config items carry `rrn`, `id`, `name`, `accountId`, `cloudType`, `regionId`, `resourceType`,
`tags`, `data` (raw JSON). Event items carry `eventTs`, `subject`, `subjectType`, `name` (operation), `ip`,
`accessKey`, `accessKeyUsed`, `role`, `success`, `account`, `regionName`, `countryName`, `userAgentOs`, `rawEvent`.

```bash
curl -s "$PRISMA_API_URL/v2/alert?timeType=relative&timeAmount=24&timeUnit=hour&detailed=false&alert.status=open&policy.severity=high&limit=100" \
  -H "x-redlock-auth: $TOKEN"

curl -s -X POST "$PRISMA_API_URL/search/event" -H "x-redlock-auth: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"query":"event from cloud.audit_logs where operation IN ( '\''CreateAccessKey'\'' )","timeRange":{"type":"relative","value":{"unit":"day","amount":7}},"limit":100}'
```

## State-changing endpoints

| Action | Tier | Method + path | Body | Doc |
|---|---|---|---|---|
| Dismiss alerts | R* | `POST /alert/dismiss` | `alerts[]` (IDs), `dismissalNote`, `filter` (required object), optional `policies[]` | https://pan.dev/prisma-cloud/api/cspm/dismiss-alerts/ |
| Snooze alerts | R* | `POST /alert/dismiss` with `dismissalTimeRange` (`relative` / `absolute` / `to_now`) | as above | same |
| Reopen alerts | R* | `POST /alert/reopen` | `alerts[]`, `filter` (`TODO-verify` required fields) | https://pan.dev/prisma-cloud/api/cspm/reopen-alerts/ |
| Remediate alert (runs the policy's CLI remediation in the cloud account) | **C** | `PATCH /alert/remediation/{id}` (optional `findingId`) | — | https://pan.dev/prisma-cloud/api/cspm/perform-remediation-for-alert/ |

The exact `filter.timeRange` shape the script sends with dismiss/reopen (`{"type":"to_now","value":"epoch"}`) is
`TODO-verify`. Dismissing hides risk: always include the case ID in `dismissalNote`.

Prisma has no host isolation or key-disable endpoints; containment goes through the cloud provider pack.

## Pagination

- `/v2/alert`: pass the previous response's `nextPageToken` as `pageToken` (script does this).
- RQL searches: `data.nextPageToken` → "Get The Next Config Search Page" / "Get The Next Event Search Page"
  (`TODO-verify` method and path). The script returns the first page; narrow the query or raise `--limit`.

## Rate limits

Per user (keyed from the auth token; all tokens of a user share it), per endpoint, with request rate and burst
rate. `GET /v2/alert`: 2 req/s, burst 10/s. Over the limit: **HTTP 429** and `X-RateLimit-Remaining: 0`.
Doc: https://pan.dev/prisma-cloud/api/cspm/rate-limits/ . The script backs off exponentially on 429/5xx.

## Required permissions

Read: role type **Account Group Read Only**. Dismiss/reopen/remediate: **Account Group Admin** on the relevant account
groups, and remediation needs the onboarded cloud account in read-write mode (`TODO-verify` per tenant).

## Cortex Cloud

Tenants migrated to Cortex Cloud use the Cortex public API (API key + key ID headers) and the Cortex MCP Server;
endpoints are `TODO-verify` (https://cortex-docs.paloaltonetworks.com/). This script does not cover them.
