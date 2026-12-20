#!/usr/bin/env python3
"""Rapid7 InsightIDR read-only CLI for blue-team agents (Python 3 standard library only).

Status: not tested against a live tenant. Endpoints from Rapid7's published OpenAPI specs (checked 2026-12):
  https://help.rapid7.com/insightidr/en-us/api/v1/insightidr-api-v1.json
  https://help.rapid7.com/insightidr/en-us/api/v2/insightidr-api-v2.json
Log Search paths from https://docs.rapid7.com/insightidr/log-search-api/ and Rapid7's Log Search API blog post.
See references/api.md. Items marked TODO-verify there are flagged in subcommand help.

Auth: env R7_API_KEY (header X-Api-Key), R7_REGION (us, us2, us3, eu, ca, au, ap). Optional R7_API_BASE overrides
the base URL. Use a key of a Read Only user; this script never changes InsightIDR state.

Examples:
  rapid7_insightidr_api.py investigations --since 24h --status OPEN,INVESTIGATING --limit 200
  rapid7_insightidr_api.py investigation <rrn-or-id>
  rapid7_insightidr_api.py alerts <rrn-or-id>
  rapid7_insightidr_api.py users --name jdoe
  rapid7_insightidr_api.py assets --name ws-0142
  rapid7_insightidr_api.py logs
  rapid7_insightidr_api.py leql --log <log_key> --since 24h "where(result=FAILED_BAD_PASSWORD) groupby(destination_account) calculate(count)"
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-rapid7-insightidr-cli/1.0"
REGIONS = ["us", "us2", "us3", "eu", "ca", "au", "ap"]
MAX_RETRIES = 6


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def base_url():
    if os.environ.get("R7_API_BASE"):
        return os.environ["R7_API_BASE"].rstrip("/")
    region = os.environ.get("R7_REGION", "")
    if region not in REGIONS:
        die("set R7_REGION to one of %s (or R7_API_BASE)" % ", ".join(REGIONS))
    return "https://%s.api.insight.rapid7.com" % region


def request(method, url, params=None, body=None):
    key = os.environ.get("R7_API_KEY")
    if not key:
        die("R7_API_KEY is not set")
    if params:
        q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        url += ("&" if "?" in url else "?") + q
    data = json.dumps(body).encode() if body is not None else None
    headers = {"X-Api-Key": key, "Accept": "application/json", "User-Agent": UA}
    if data is not None:
        headers["Content-Type"] = "application/json"
    delay = 2
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read().decode("utf-8", "replace")
                out = json.loads(raw) if raw.strip() else {}
                return resp.status, out
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503, 504) and attempt < MAX_RETRIES:
                wait = e.headers.get("Retry-After")
                wait = int(wait) if wait and wait.isdigit() else delay
                print("HTTP %d, retrying in %ss" % (e.code, wait), file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die("HTTP %d on %s %s: %s" % (e.code, method, url.split("?")[0], detail))
        except urllib.error.URLError as e:
            die("Network error: %s" % e.reason)
    die("Retries exhausted")


def since_to_dt(s):
    m = re.fullmatch(r"(\d+)([mhd])", s or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, u = int(m.group(1)), m.group(2)
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[u]
    return dt.datetime.now(dt.timezone.utc) - delta


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def paged(method, path, params=None, body=None, limit=500, size=100):
    """index/size pagination used by /idr/v1 and /idr/v2."""
    out, index = [], 0
    while True:
        p = dict(params or {}, index=index, size=min(size, max(1, limit - len(out))))
        _, r = request(method, base_url() + path, p, body)
        data = r.get("data", [])
        out += data
        meta = r.get("metadata") or {}
        total_pages = meta.get("total_pages", 0)
        if not data or len(out) >= limit or index + 1 >= total_pages:
            return {"count": len(out[:limit]), "total": meta.get("total_data"), "data": out[:limit]}
        index += 1


def search_body(field, value, op="CONTAINS"):
    return {"search": [{"field": field, "operator": op, "value": value}]} if value else {"search": []}


def cmd_investigations(a):
    params = {"statuses": a.status, "priorities": a.priority, "sources": a.source,
              "assignee.email": a.assignee, "start_time": iso(since_to_dt(a.since)), "sort": a.sort}
    return paged("GET", "/idr/v2/investigations", params, limit=a.limit)


def cmd_search_investigations(a):
    body = {"search": json.loads(a.search_json) if a.search_json else [],
            "start_time": iso(since_to_dt(a.since))}
    return paged("POST", "/idr/v2/investigations/_search", None, body, limit=a.limit)


def cmd_investigation(a):
    return request("GET", base_url() + "/idr/v2/investigations/" + urllib.parse.quote(a.id, safe=""))[1]


def cmd_alerts(a):
    return paged("GET", "/idr/v2/investigations/%s/alerts" % urllib.parse.quote(a.id, safe=""), limit=a.limit)


def cmd_users(a):
    return paged("POST", "/idr/v1/users/_search", None, search_body("name", a.name), limit=a.limit)


def cmd_user(a):
    return request("GET", base_url() + "/idr/v1/users/" + urllib.parse.quote(a.rrn, safe=""))[1]


def cmd_accounts(a):
    return paged("POST", "/idr/v1/accounts/_search", None, search_body("name", a.name), limit=a.limit)


def cmd_assets(a):
    return paged("POST", "/idr/v1/assets/_search", None, search_body("name", a.name), limit=a.limit)


def cmd_asset(a):
    return request("GET", base_url() + "/idr/v1/assets/" + urllib.parse.quote(a.rrn, safe=""))[1]


def cmd_comments(a):
    return paged("GET", "/idr/v1/comments", {"target": a.target}, limit=a.limit)


def cmd_health(a):
    return paged("GET", "/idr/v2/health-metrics", {"resourceTypes": a.types}, limit=a.limit)


def cmd_logs(a):
    return request("GET", base_url() + "/log_search/management/logs")[1]


def cmd_logsets(a):
    # TODO-verify: list endpoint (blog confirms /log_search/management/logsets/{id})
    path = "/log_search/management/logsets" + ("/" + urllib.parse.quote(a.id, safe="") if a.id else "")
    return request("GET", base_url() + path)[1]


def cmd_leql(a):
    if bool(a.log) == bool(a.logset):
        die("give exactly one of --log or --logset")
    if a.log:
        url = base_url() + "/log_search/query/logs/" + urllib.parse.quote(a.log, safe="")
    else:  # TODO-verify: logset query path/params (used by Cortex XSOAR integration)
        url = base_url() + "/log_search/query/logsets/" + urllib.parse.quote(a.logset, safe="")
    params = {"query": a.query, "per_page": a.per_page}
    if a.time_range:
        params["time_range"] = a.time_range
    else:  # from/to epoch ms (TODO-verify in Log Search spec)
        now = dt.datetime.now(dt.timezone.utc)
        params["from"] = int(since_to_dt(a.since).timestamp() * 1000)
        params["to"] = int(now.timestamp() * 1000)
    events, stats = [], None
    status, r = request("GET", url, params)
    deadline = time.time() + a.timeout
    while True:
        events += r.get("events", [])
        if r.get("statistics"):
            stats = r["statistics"]
        links = r.get("links") or []
        nxt = next((l.get("href") for l in links if l.get("href")), None)
        if not nxt or len(events) >= a.limit:
            break
        if status == 202:
            if time.time() > deadline:
                die("LEQL query still running after %ss; rerun with a narrower range" % a.timeout)
            time.sleep(2)
        status, r = request("GET", nxt)
    return {"query": a.query, "count": len(events[:a.limit]), "truncated": len(events) > a.limit,
            "statistics": stats, "events": events[:a.limit]}


def main():
    p = argparse.ArgumentParser(description="Rapid7 InsightIDR read-only client (JSON to stdout)")
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("investigations", help="GET /idr/v2/investigations")
    x.add_argument("--since", default="24h"); x.add_argument("--status", help="OPEN,INVESTIGATING,CLOSED")
    x.add_argument("--priority", help="CRITICAL,HIGH,MEDIUM,LOW,UNSPECIFIED"); x.add_argument("--source", help="ALERT,MANUAL,HUNT")
    x.add_argument("--assignee", help="assignee email"); x.add_argument("--sort", default="priority,DESC")
    x.add_argument("--limit", type=int, default=200); x.set_defaults(f=cmd_investigations)
    x = s.add_parser("search-investigations", help="POST /idr/v2/investigations/_search")
    x.add_argument("--search-json", help='[{"field":"title","operator":"CONTAINS","value":"powershell"}]')
    x.add_argument("--since", default="7d"); x.add_argument("--limit", type=int, default=200); x.set_defaults(f=cmd_search_investigations)
    x = s.add_parser("investigation", help="GET /idr/v2/investigations/{id}"); x.add_argument("id"); x.set_defaults(f=cmd_investigation)
    x = s.add_parser("alerts", help="GET /idr/v2/investigations/{id}/alerts"); x.add_argument("id")
    x.add_argument("--limit", type=int, default=500); x.set_defaults(f=cmd_alerts)
    x = s.add_parser("users", help="POST /idr/v1/users/_search (name CONTAINS)"); x.add_argument("--name")
    x.add_argument("--limit", type=int, default=100); x.set_defaults(f=cmd_users)
    x = s.add_parser("user", help="GET /idr/v1/users/{rrn}"); x.add_argument("rrn"); x.set_defaults(f=cmd_user)
    x = s.add_parser("accounts", help="POST /idr/v1/accounts/_search (name CONTAINS)"); x.add_argument("--name")
    x.add_argument("--limit", type=int, default=100); x.set_defaults(f=cmd_accounts)
    x = s.add_parser("assets", help="POST /idr/v1/assets/_search (name CONTAINS)"); x.add_argument("--name")
    x.add_argument("--limit", type=int, default=100); x.set_defaults(f=cmd_assets)
    x = s.add_parser("asset", help="GET /idr/v1/assets/{rrn}"); x.add_argument("rrn"); x.set_defaults(f=cmd_asset)
    x = s.add_parser("comments", help="GET /idr/v1/comments?target=<rrn>"); x.add_argument("target")
    x.add_argument("--limit", type=int, default=200); x.set_defaults(f=cmd_comments)
    x = s.add_parser("health", help="GET /idr/v2/health-metrics"); x.add_argument("--types", help="resourceTypes filter")
    x.add_argument("--limit", type=int, default=500); x.set_defaults(f=cmd_health)
    x = s.add_parser("logs", help="GET /log_search/management/logs (log keys and names)"); x.set_defaults(f=cmd_logs)
    x = s.add_parser("logsets", help="GET /log_search/management/logsets[/{id}] (list path TODO-verify)")
    x.add_argument("id", nargs="?"); x.set_defaults(f=cmd_logsets)
    x = s.add_parser("leql", help="LEQL query on a log (or logset: TODO-verify); async polling + pages")
    x.add_argument("query"); x.add_argument("--log", help="log key"); x.add_argument("--logset", help="logset id (TODO-verify)")
    x.add_argument("--since", default="24h", help="relative window, sent as from/to epoch ms (TODO-verify)")
    x.add_argument("--time-range", help='server-side range instead of --since, e.g. "Last 24 hours"')
    x.add_argument("--per-page", type=int, default=500); x.add_argument("--limit", type=int, default=2000)
    x.add_argument("--timeout", type=int, default=300, help="max seconds to wait for a running query")
    x.set_defaults(f=cmd_leql)
    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
