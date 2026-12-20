#!/usr/bin/env python3
"""Read-only Graylog helper for blue-team agents.

Status: NOT tested against a live instance. Python 3 standard library only.
Docs: https://go2docs.graylog.org/current/making_sense_of_your_log_data/simple_search_scripting_api.htm
      https://go2docs.graylog.org/current/setting_up_graylog/configure_mcp.htm (token auth format)
      API browser on your node: <GRAYLOG_URL>/api/api-browser

Environment:
  GRAYLOG_URL        e.g. https://graylog.example.com  (no trailing /api)
  GRAYLOG_API_TOKEN  API token of a read-only user (sent as HTTP Basic "<token>:token")
  GRAYLOG_CA_BUNDLE  optional path to a CA bundle for self-signed node certificates
Required permissions: Reader role + read on the streams to search (+ Graylog Security read for events).

Every subcommand is read-only (POST is only used for search bodies). JSON to stdout, errors to stderr,
non-zero exit on failure.

Examples:
  graylog_api.py search 'source:dc01 AND event_id:4625' --since 24h --limit 500
  graylog_api.py search 'user_name:jdoe' --stream 5f1e... --fields timestamp,source,message
  graylog_api.py aggregate 'event_id:4625' --group-by source_ip --metric count --since 24h
  graylog_api.py events --since 24h --query 'priority:3'
  graylog_api.py streams
  graylog_api.py system
"""
import argparse
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def base():
    u = os.environ.get("GRAYLOG_URL")
    if not u:
        die("GRAYLOG_URL must be set")
    return re.sub(r"/api/?$", "", u.rstrip("/"))


def auth_header():
    t = os.environ.get("GRAYLOG_API_TOKEN")
    if not t:
        die("GRAYLOG_API_TOKEN must be set")
    return "Basic " + base64.b64encode(f"{t}:token".encode()).decode()


def ssl_ctx():
    ca = os.environ.get("GRAYLOG_CA_BUNDLE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def http(method, path, params=None, body=None):
    url = base() + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Authorization": auth_header(), "Accept": "application/json", "Content-Type": "application/json",
            "X-Requested-By": "defensive-ai-agents-prompts", "User-Agent": "defensive-ai-agents-prompts/1.0"}
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=120, context=ssl_ctx()) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                wait = e.headers.get("Retry-After") or 2 ** attempt
                try:
                    wait = min(float(wait), 60.0)
                except ValueError:
                    wait = 2 ** attempt
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"HTTP {e.code} {method} {path}: {e.read().decode(errors='replace')[:2000]}")
        except urllib.error.URLError as e:
            die(f"connection error: {e.reason}")
    die(f"gave up after {MAX_RETRIES} retries")


def since_seconds(since):
    m = re.fullmatch(r"(\d+)([smhd])", since)
    if not m:
        die(f"--since must look like 30m, 24h, 7d (got {since!r})")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def timerange(args):
    if args.start and args.end:
        return {"type": "absolute", "from": args.start, "to": args.end}
    return {"type": "relative", "range": since_seconds(args.since)}


def search(args):
    """POST /api/search/messages, paging with from/size."""
    page = min(args.page_size, args.limit)
    rows, schema, offset = [], None, 0
    while len(rows) < args.limit:
        body = {"query": args.query, "timerange": timerange(args), "from": offset,
                "size": min(page, args.limit - len(rows)), "sort": "timestamp", "sort_order": "desc"}
        if args.stream:
            body["streams"] = args.stream
        if args.fields:
            body["fields"] = [f.strip() for f in args.fields.split(",") if f.strip()]
        resp = http("POST", "/api/search/messages", body=body)
        schema = schema or resp.get("schema")
        batch = resp.get("datarows", [])
        rows.extend(batch)
        if len(batch) < body["size"]:
            break
        offset += len(batch)
    cols = [c.get("field") or c.get("name") for c in (schema or [])]
    records = [dict(zip(cols, r)) for r in rows] if cols and all(cols) else rows
    return {"query": args.query, "timerange": timerange(args), "count": len(records), "results": records}


def aggregate(args):
    body = {"query": args.query, "timerange": timerange(args),
            "group_by": [{"field": g, "limit": args.top} for g in args.group_by],
            "metrics": [{"function": args.metric, **({"field": args.metric_field} if args.metric_field else {})}]}
    if args.stream:
        body["streams"] = args.stream
    return http("POST", "/api/search/aggregate", body=body)


def events(args):
    # Endpoint documented in Graylog API browser / community; body shape TODO-verify on your version.
    body = {"query": args.query or "", "page": 1, "per_page": min(args.limit, 500),
            "sort_by": "timestamp", "sort_direction": "desc",
            "timerange": {"type": "relative", "range": since_seconds(args.since)}}
    out = []
    while len(out) < args.limit:
        resp = http("POST", "/api/events/search", body=body)
        batch = resp.get("events", [])
        out.extend(batch)
        if len(batch) < body["per_page"]:
            break
        body["page"] += 1
    return {"count": len(out[:args.limit]), "events": out[:args.limit]}


def main():
    ap = argparse.ArgumentParser(description="Read-only Graylog API helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_time(p, default="1h"):
        p.add_argument("--since", default=default, help="relative range, e.g. 30m, 24h, 7d")
        p.add_argument("--start", help="absolute start (ISO 8601), with --end")
        p.add_argument("--end", help="absolute end (ISO 8601)")
        p.add_argument("--stream", action="append", help="stream ID (repeatable)")

    s = sub.add_parser("search", help="Search messages")
    s.add_argument("query")
    add_time(s)
    s.add_argument("--fields", help="comma-separated fields to return")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--page-size", type=int, default=500)

    a = sub.add_parser("aggregate", help="Aggregate messages")
    a.add_argument("query")
    add_time(a)
    a.add_argument("--group-by", action="append", required=True, help="field (repeatable)")
    a.add_argument("--top", type=int, default=20)
    a.add_argument("--metric", default="count", help="count, min, max, sum, average, latest, percentile, ...")
    a.add_argument("--metric-field")

    e = sub.add_parser("events", help="Search alerts/events (POST /api/events/search)")
    e.add_argument("--query", default="")
    e.add_argument("--since", default="24h")
    e.add_argument("--limit", type=int, default=100)

    sub.add_parser("streams", help="List streams (GET /api/streams)")
    sub.add_parser("system", help="Node/cluster info (GET /api/system)")

    args = ap.parse_args()
    if args.cmd == "search":
        result = search(args)
    elif args.cmd == "aggregate":
        result = aggregate(args)
    elif args.cmd == "events":
        result = events(args)
    elif args.cmd == "streams":
        result = http("GET", "/api/streams")
    elif args.cmd == "system":
        result = http("GET", "/api/system")
    else:
        die("unknown command")
    json.dump(result, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
