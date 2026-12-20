# Mimecast Email Security API 2.0 reference

Checked: 2026-12. The developer portal (https://developer.services.mimecast.com) is JavaScript-rendered and the
older reference (integrations.mimecast.com) now redirects to marketing pages, so paths were confirmed through
vendor integration docs that reproduce Mimecast's reference: Rapid7 InsightIDR (https://docs.rapid7.com/insightidr/mimecast/),
Google SecOps (https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/mimecast-mail-v2) and the
Swimlane Mimecast connector schema (https://docs.swimlane.com/connectors/mimecast-security). Validate request
bodies in the developer portal before relying on them in automation.

## Authentication

| Item | Value |
|---|---|
| Base URL | `https://api.services.mimecast.com` (global, nearest instance + failover) |
| Data-residency hosts | `https://uk-api.services.mimecast.com`, `https://us-api.services.mimecast.com` |
| Token | `POST /oauth/token`, form body `grant_type=client_credentials&client_id=...&client_secret=...` |
| Call auth | `Authorization: Bearer <access_token>`; token lifetime in `expires_in` (cache it) |
| Credential | API 2.0 application (Administration Console → Integrations → API and Platform Integrations) with a custom role |
| Env vars (script) | `MIMECAST_CLIENT_ID`, `MIMECAST_CLIENT_SECRET`, optional `MIMECAST_BASE_URL` |

API 1.0 (regional hosts like `eu-api.mimecast.com`, HMAC `x-mc-*` signed headers) is legacy; do not mix the two.

```bash
TOKEN=$(curl -s -X POST "https://api.services.mimecast.com/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode client_id="$MIMECAST_CLIENT_ID" \
  --data-urlencode client_secret="$MIMECAST_CLIENT_SECRET" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
```

## Envelope, pagination, errors
- Requests are `POST` with JSON `{"meta": {"pagination": {"pageSize": 100, "pageToken": "..."}}, "data": [ {filters} ]}`.
- Responses: `{"meta": {"status": 200, "pagination": {"pageSize", "next"}}, "data": [...], "fail": [...]}`.
  Pass `meta.pagination.next` back as `pageToken` until it is absent.
- **HTTP 200 with a non-empty `fail` array is an error** (bad field, missing permission). The script exits non-zero.
- 429 on rate limit. API 1.0 docs return `X-RateLimit-Reset` (ms); 2.0 headers `TODO-verify`. Limits are per endpoint
  and per application (`TODO-verify` values).

## Read endpoints (tier R / E)

| Use case | Method + path | Main `data[0]` fields | Response list | Permission | Confirmed by |
|---|---|---|---|---|---|
| URL Protection clicks | `POST /api/ttp/url/get-logs` | `from`, `to`, `route` (all/internal/outbound/inbound), `scanResult` (all/clean/malicious), `oldestFirst` | `data[0].clickLogs[]` | Monitoring → URL Protection: Read | Rapid7, FortiSIEM, Mimecast reference |
| Attachment Protection (sandbox) | `POST /api/ttp/attachment/get-logs` | `from`, `to`, `route`, `result` (all/malicious/safe/timeout), `oldestFirst` | `data[0].attachmentLogs[]` | Monitoring → Attachment Protection: Read | Rapid7 |
| Impersonation Protection | `POST /api/ttp/impersonation/get-logs` | `from`, `to`, `taggedMalicious`, `searchField`, `query`, `identifiers`, `actions` (`TODO-verify` filters) | `data[0].impersonationLogs[]` | Monitoring → Impersonation Protection: Read | Rapid7 |
| SIEM batch events (CG) | `GET /siem/v1/batch/events/cg` | query params `type`, `dateRangeStartsAt`, `dateRangeEndsAt`, `pageSize` (`TODO-verify`) | list of downloadable batch files (`TODO-verify`) | Security Events and Data Retrieval → Threat and Security Events (SIEM): Read | Rapid7 (path only) |
| Message tracking | `POST /api/message-finder/search` | `start`, `end`, `searchReason`, `messageId`, `route`, `status`, `advancedTrackAndTraceOptions` {`from`,`to`,`subject`,`senderIP`,`url`}, `attachments` | `data[0].trackedEmails[]` (`TODO-verify` key) | Message tracking read (`TODO-verify` label) | Swimlane schema |
| Message detail | `POST /api/message-finder/get-message-info` | `id` (`TODO-verify`) | delivery/routing detail | same | community SDK only: `TODO-verify` |
| Remediation incidents | `POST /api/ttp/remediation/find-incidents` | `start`, `end`, `searchBy` [{`fieldName`,`value`}], `filterBy` [...] | `data[]` | Threat Remediation: Read (`TODO-verify`) | Swimlane schema, Mimecast reference title "Find Remediation Incidents" |
| Admin audit events | `POST /api/audit/get-audit-events` | `startDateTime`, `endDateTime`, `query`, `categories` (`TODO-verify`) | `data[]` | Logs/Audit read (`TODO-verify`) | community server, `TODO-verify` |

Message Finder covers about 30 days. Send a meaningful `searchReason`: it is written to the Mimecast audit log.

## Response endpoints (tier C/D)

| Action | Capability | Tier | Method + path | Body | Rollback |
|---|---|---|---|---|---|
| Block a sender for a recipient | `email.block_sender` | C | `POST /api/managedsender/permit-or-block-sender` | `{"data":[{"sender":"x@evil.example","to":"user@corp.example","action":"block"}]}` | Console: remove the managed sender entry (API removal `TODO-verify`) |
| Remediate (remove) messages from mailboxes | `email.purge` | D | `POST /api/ttp/remediation/create` | `{"data":[{"searchBy":"hash|url|messageId","hashOrMessageId":"...","url":"...","reason":"...","start":"...","end":"..."}]}` (`searchBy` values `TODO-verify`) | Restore via the remediation incident in the console (`TODO-verify` API) |
| Release a held message | (no contract capability) | C | `POST /api/gateway/hold-release` `{"data":[{"id":"..."}]}` | n/a | Cannot un-deliver: use remediation |
| Reject a held message | (no contract capability) | C | `POST /api/gateway/hold-reject` `{"data":[{"ids":["..."],"message":"...","reasonType":"...","notify":false}]}` | n/a | n/a |
| Org-wide blocked senders policy | `email.block_sender` | C | Blocked Senders policy endpoints `TODO-verify` | n/a | Delete policy |

The script implements **only** `block-sender` (gated with `--execute --confirm <sender>`). Purge, release and reject
are left to the console or a reviewed SOAR playbook because of their impact.

## curl examples (placeholders only)

```bash
B=https://api.services.mimecast.com
# Malicious URL clicks, last 24 h
curl -s -X POST "$B/api/ttp/url/get-logs" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"meta":{"pagination":{"pageSize":100}},"data":[{"from":"2026-12-01T00:00:00+0000","to":"2026-12-02T00:00:00+0000","route":"all","scanResult":"malicious","oldestFirst":false}]}'

# Track messages from a sender
curl -s -X POST "$B/api/message-finder/search" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"data":[{"start":"2026-11-25T00:00:00+0000","end":"2026-12-02T00:00:00+0000","searchReason":"IR-123","advancedTrackAndTraceOptions":{"from":"attacker@example.net"}}]}'

# Tier C (approval required): block sender for one recipient
curl -s -X POST "$B/api/managedsender/permit-or-block-sender" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"data":[{"sender":"attacker@example.net","to":"user@corp.example","action":"block"}]}'
```
