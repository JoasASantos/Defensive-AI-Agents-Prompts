#!/usr/bin/env python3
"""SentinelOne Singularity API helper for blue-team agents (Python 3 standard library only). READ-ONLY.

Status: NOT tested against a live tenant.
SentinelOne's API reference is behind the console login (https://<console>/api-doc/). The endpoints used here
were taken from SentinelOne's own open-source MCP server (https://github.com/Sentinel-One/purple-mcp, MIT,
checked 2026-12):
  - Unified Alerts GraphQL      POST {console}/web/api/v2.1/unifiedalerts/graphql
  - Singularity Data Lake (PQ)  POST {sdl}/v2/api/queries, GET/DELETE {sdl}/v2/api/queries/{id}  (sdl = {console}/sdl)
  - Unified asset inventory     GET  {console}/web/api/v2.1/xdr/assets[/surface/<surface>]?limit=&skip=
`rest-get` calls any classic REST v2.1 GET path (e.g. /web/api/v2.1/threats, /agents, /activities). Those paths
are TODO-verify against your console's /api-doc before you rely on them.

Environment:
  S1_CONSOLE_URL   https://<tenant>.sentinelone.net
  S1_API_TOKEN     Service User / console API token, Account- or Site-scoped, Viewer role (never printed)
  S1_SDL_URL       optional dedicated SDL base URL (default: $S1_CONSOLE_URL/sdl)
  S1_ACCOUNT_IDS   optional comma list; scopes PowerQuery to these accounts (tenant=false)

Examples:
  sentinelone_api.py alerts --since 24h --severity HIGH,CRITICAL --limit 100
  sentinelone_api.py alert <alert-id>
  sentinelone_api.py powerquery "event.type = 'Process Creation' | group n = count() by endpoint.name | sort -n | limit 20" --since 24h
  sentinelone_api.py assets --surface endpoint --limit 200
  sentinelone_api.py rest-get /web/api/v2.1/threats --param limit=50 --param resolved=false
No response actions are implemented: isolate, mitigate and blocklist are done through the console or a reviewed
SOAR action after human approval (see references/api.md).
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_RETRIES = 6

ALERT_FIELDS = """id externalId severity status name description detectedAt firstSeenAt lastSeenAt
analystVerdict classification confidenceLevel detectionSource { product vendor } asset { id name type }
assignee { userId email fullName } noteExists result storylineId ticketId"""

LIST_ALERTS = """query SearchAlerts($filters: [FilterInput!], $first: Int!, $after: String) {
  alerts(filters: $filters, first: $first, after: $after) {
    edges { node { %s } cursor }
    pageInfo { hasNextPage endCursor }
    totalCount
  }
}""" % ALERT_FIELDS

GET_ALERT = "query GetAlert($alertId: ID!) { alert(id: $alertId) { %s } }" % ALERT_FIELDS


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def env(name, required=True):
    val = os.environ.get(name, "").strip()
    if required and not val:
        die(f"environment variable {name} is not set")
    return val


def console():
    url = env("S1_CONSOLE_URL").rstrip("/")
    if not url.startswith("https://"):
        die("S1_CONSOLE_URL must start with https://")
    return url


def since_ms(value):
    m = re.fullmatch(r"(\d+)([smhd])", value or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    secs = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return int((time.time() - secs) * 1000)


def request(method, url, body=None, scheme="Bearer", extra_headers=None, want_headers=False):
    headers = {"Authorization": f"{scheme} {env('S1_API_TOKEN')}", "Accept": "application/json",
               "User-Agent": "defensive-ai-agents-prompts/1.0"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)
    delay = 2
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read().decode() or "{}"
                parsed = json.loads(raw)
                return (parsed, resp.headers) if want_headers else parsed
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503, 504) and attempt < MAX_RETRIES - 1:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            die(f"HTTP {e.code} on {method} {urllib.parse.urlsplit(url).path}: {e.read().decode(errors='replace')[:500]}")
        except urllib.error.URLError as e:
            die(f"connection error: {e.reason}")
    die("giving up after retries")


def graphql(query, variables):
    res = request("POST", console() + "/web/api/v2.1/unifiedalerts/graphql", {"query": query, "variables": variables})
    if res.get("errors"):
        die("GraphQL errors: " + json.dumps(res["errors"])[:800])
    return res.get("data", {})


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def cmd_alerts(a):
    filters = [{"fieldId": "createdAt", "dateTimeRange": {"start": since_ms(a.since), "startInclusive": True}}]
    if a.severity:
        filters.append({"fieldId": "severity", "stringIn": {"values": a.severity.upper().split(",")}})
    if a.status:
        filters.append({"fieldId": "status", "stringIn": {"values": a.status.upper().split(",")}})
    out, after = [], None
    while len(out) < a.limit:
        data = graphql(LIST_ALERTS, {"filters": filters, "first": min(50, a.limit - len(out)), "after": after})
        conn = data.get("alerts") or {}
        out.extend(e["node"] for e in conn.get("edges", []))
        page = conn.get("pageInfo") or {}
        if not page.get("hasNextPage"):
            break
        after = page.get("endCursor")
    emit(out[:a.limit])


def cmd_alert(a):
    emit(graphql(GET_ALERT, {"alertId": a.alert_id}).get("alert"))


def cmd_powerquery(a):
    sdl = (os.environ.get("S1_SDL_URL") or console() + "/sdl").rstrip("/")
    body = {"startTime": str(since_ms(a.since)), "endTime": str(int(time.time() * 1000)),
            "queryType": "PQ", "queryPriority": "LOW",
            "pq": {"query": a.query, "resultType": "TABLE", "frequency": "LOW"},
            "queryOrigin": "defensive_ai_agents"}
    accounts = os.environ.get("S1_ACCOUNT_IDS", "").strip()
    if accounts:
        body["tenant"] = False
        body["accountIds"] = [x.strip() for x in accounts.split(",") if x.strip()]
    else:
        body["tenant"] = True
    res, hdrs = request("POST", sdl + "/v2/api/queries", body, want_headers=True)
    tag = hdrs.get("X-Dataset-Query-Forward-Tag")
    qid = res.get("id")
    if res.get("error"):
        die("PowerQuery error: " + json.dumps(res["error"])[:800])
    extra = {"X-Dataset-Query-Forward-Tag": tag} if tag else {}
    deadline = time.time() + a.timeout
    while qid and res.get("stepsCompleted", 0) < res.get("totalSteps", 1):
        if time.time() > deadline:
            die(f"PowerQuery {qid} not finished after {a.timeout}s")
        time.sleep(1)
        res = request("GET", f"{sdl}/v2/api/queries/{urllib.parse.quote(qid)}?lastStepSeen=0", extra_headers=extra)
        if res.get("error"):
            die("PowerQuery error: " + json.dumps(res["error"])[:800])
    if qid:
        try:
            request("DELETE", f"{sdl}/v2/api/queries/{urllib.parse.quote(qid)}", extra_headers=extra)
        except SystemExit:
            print("warning: could not delete finished query", file=sys.stderr)
    data = res.get("data") or {}
    cols = [c.get("name") for c in data.get("columns", [])]
    rows = [dict(zip(cols, r)) for r in data.get("values", [])]
    emit({"query": a.query, "window": a.since, "row_count": len(rows),
          "resolved_time_range": res.get("resolvedTimeRange"), "rows": rows[:a.limit]})


def cmd_assets(a):
    base = console() + "/web/api/v2.1/xdr/assets"
    if a.surface:
        base += "/surface/" + a.surface.lower()
    out, skip = [], 0
    while len(out) < a.limit:
        page = min(100, a.limit - len(out))
        res = request("GET", f"{base}?{urllib.parse.urlencode({'limit': page, 'skip': skip})}")
        items = res.get("data") or []
        out.extend(items)
        skip += len(items)
        if len(items) < page:
            break
    emit(out[:a.limit])


def cmd_rest_get(a):
    if not a.path.startswith("/web/api/v2.1/"):
        die("rest-get only allows paths under /web/api/v2.1/")
    params = dict(p.split("=", 1) for p in (a.param or []))
    out, cursor = [], None
    while len(out) < a.limit:
        q = dict(params)
        q.setdefault("limit", str(min(1000, a.limit)))
        if cursor:
            q["cursor"] = cursor
        res = request("GET", f"{console()}{a.path}?{urllib.parse.urlencode(q)}", scheme="ApiToken")
        data = res.get("data")
        if not isinstance(data, list):
            emit(res)
            return
        out.extend(data)
        cursor = (res.get("pagination") or {}).get("nextCursor")
        if not cursor or not data:
            break
    emit(out[:a.limit])


def main():
    p = argparse.ArgumentParser(description="SentinelOne read-only API helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="Unified Alerts (GraphQL), newest window first")
    s.add_argument("--since", default="24h")
    s.add_argument("--severity", help="comma list: LOW,MEDIUM,HIGH,CRITICAL")
    s.add_argument("--status", help="comma list: NEW,IN_PROGRESS,RESOLVED")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("alert", help="one Unified Alert by ID")
    s.add_argument("alert_id")
    s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("powerquery", help="run a PowerQuery over Singularity Data Lake")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=300)
    s.set_defaults(fn=cmd_powerquery)

    s = sub.add_parser("assets", help="unified asset inventory")
    s.add_argument("--surface", choices=["endpoint", "cloud", "identity", "network_discovery"])
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_assets)

    s = sub.add_parser("rest-get", help="GET a classic REST v2.1 path (TODO-verify paths in /api-doc)")
    s.add_argument("path")
    s.add_argument("--param", action="append", help="key=value query parameter (repeatable)")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_rest_get)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
