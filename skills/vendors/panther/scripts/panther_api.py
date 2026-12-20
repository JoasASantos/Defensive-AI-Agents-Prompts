#!/usr/bin/env python3
"""Read-only Panther helper for blue-team agents.

Status: NOT tested against a live tenant. Python 3 standard library only.
Docs: https://docs.panther.com/panther-developer-workflows/api/rest
      https://docs.panther.com/panther-developer-workflows/api/rest/alerts
      https://docs.panther.com/panther-developer-workflows/api/rest/rules
      https://docs.panther.com/panther-developer-workflows/api/graphql/data-lake-queries

Environment:
  PANTHER_API_URL    The "API URL" shown in Settings > Developer Tools > API Tokens
                     (usually ends with /public/graphql). Used as is for GraphQL.
  PANTHER_REST_URL   Optional. REST base URL. Default: PANTHER_API_URL without /public/graphql
                     (SaaS). Cloud Connected / self-hosted: include /v1 as shown in the console.
  PANTHER_API_TOKEN  API token (header X-API-Key)
Required token permissions (read only): Read Alerts, View Rules, Query Data Lake.

Every subcommand is read-only. JSON to stdout, errors to stderr, non-zero exit on failure.

Examples:
  panther_api.py alerts --since 24h --status OPEN --severity HIGH --limit 200
  panther_api.py alert <alert_id>
  panther_api.py alert-events <alert_id> --limit 100
  panther_api.py rules --state enabled --log-type AWS.CloudTrail
  panther_api.py rule AWS.Console.RootLogin
  panther_api.py sql "SELECT p_event_time, eventname FROM panther_logs.public.aws_cloudtrail WHERE p_occurs_since('1 day') LIMIT 50"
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

MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def token():
    t = os.environ.get("PANTHER_API_TOKEN")
    if not t:
        die("PANTHER_API_TOKEN must be set")
    return t


def graphql_url():
    u = os.environ.get("PANTHER_API_URL")
    if not u:
        die("PANTHER_API_URL must be set (API URL from Settings > Developer Tools > API Tokens)")
    u = u.rstrip("/")
    if not u.endswith("/public/graphql"):
        u += "/public/graphql"
    return u


def rest_url():
    u = os.environ.get("PANTHER_REST_URL")
    if u:
        return u.rstrip("/")
    return re.sub(r"/public/graphql/?$", "", graphql_url())


def http(method, url, params=None, body=None):
    if params:
        params = {k: v for k, v in params.items() if v is not None}
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"X-API-Key": token(), "Accept": "application/json", "Content-Type": "application/json",
            "User-Agent": "defensive-ai-agents-prompts/1.0"}
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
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
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {e.read().decode(errors='replace')[:2000]}")
        except urllib.error.URLError as e:
            die(f"connection error: {e.reason}")
    die(f"gave up after {MAX_RETRIES} retries")


def since_to_iso(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        return since
    n, u = int(m.group(1)), m.group(2)
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[u]
    return (dt.datetime.now(dt.timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def rest_list(path, params, limit, page_max):
    """Cursor pagination: response carries 'results' and 'next'."""
    out, cursor = [], None
    while len(out) < limit:
        p = dict(params)
        p["limit"] = min(page_max, limit - len(out))
        if cursor:
            p["cursor"] = cursor
        resp = http("GET", rest_url() + path, params=p)
        items = resp.get("results", [])
        out.extend(items)
        cursor = resp.get("next")
        if not cursor or not items:
            break
    return out[:limit]


def gql(query, variables=None):
    resp = http("POST", graphql_url(), body={"query": query, "variables": variables or {}})
    if resp.get("errors"):
        die("GraphQL error: " + json.dumps(resp["errors"])[:2000])
    return resp.get("data", {})


def run_sql(sql, limit, timeout):
    q_exec = "mutation($sql: String!) { executeDataLakeQuery(input: {sql: $sql}) { id } }"
    qid = gql(q_exec, {"sql": sql})["executeDataLakeQuery"]["id"]
    q_res = ("query($id: ID!, $cursor: String) { dataLakeQuery(id: $id) { message status "
             "results(input: {cursor: $cursor}) { edges { node } pageInfo { endCursor hasNextPage } } } }")
    deadline = time.time() + timeout
    rows, cursor = [], None
    while True:
        dq = gql(q_res, {"id": qid, "cursor": cursor})["dataLakeQuery"]
        status = (dq.get("status") or "").lower()
        if status == "running":
            if time.time() > deadline:
                die(f"query {qid} still running after {timeout}s")
            time.sleep(2)
            continue
        if status == "failed":
            die(f"query {qid} failed: {dq.get('message')}")
        res = dq.get("results") or {}
        rows.extend(e.get("node") for e in res.get("edges", []))
        info = res.get("pageInfo") or {}
        if len(rows) >= limit or not info.get("hasNextPage"):
            return {"query_id": qid, "rows": rows[:limit]}
        cursor = info.get("endCursor")


def main():
    ap = argparse.ArgumentParser(description="Read-only Panther API helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("alerts", help="List alerts (GET /alerts)")
    a.add_argument("--since", default="24h", help="e.g. 24h, 7d or ISO 8601")
    a.add_argument("--until", default=None)
    a.add_argument("--status", action="append", help="OPEN, TRIAGED, CLOSED, RESOLVED (repeatable)")
    a.add_argument("--severity", action="append", help="INFO, LOW, MEDIUM, HIGH, CRITICAL (repeatable)")
    a.add_argument("--detection-id")
    a.add_argument("--name-contains")
    a.add_argument("--log-type")
    a.add_argument("--limit", type=int, default=100)

    g = sub.add_parser("alert", help="Get one alert (GET /alerts/{id})")
    g.add_argument("alert_id")

    e = sub.add_parser("alert-events", help="List events of an alert (GET /alerts/{id}/events)")
    e.add_argument("alert_id")
    e.add_argument("--limit", type=int, default=50)

    r = sub.add_parser("rules", help="List rules (GET /rules)")
    r.add_argument("--state", choices=["enabled", "disabled"])
    r.add_argument("--log-type")
    r.add_argument("--severity")
    r.add_argument("--name-contains")
    r.add_argument("--limit", type=int, default=500)

    gr = sub.add_parser("rule", help="Get one rule (GET /rules/{id})")
    gr.add_argument("rule_id")

    q = sub.add_parser("sql", help="Run a data lake SQL query (GraphQL executeDataLakeQuery)")
    q.add_argument("sql")
    q.add_argument("--limit", type=int, default=1000)
    q.add_argument("--timeout", type=int, default=300)

    args = ap.parse_args()
    if args.cmd == "alerts":
        params = {"created-after": since_to_iso(args.since), "created-before": since_to_iso(args.until) if args.until else None,
                  "status": args.status, "severity": args.severity, "detection-id": args.detection_id,
                  "name-contains": args.name_contains, "log-type": args.log_type}
        result = rest_list("/alerts", params, args.limit, 50)
    elif args.cmd == "alert":
        result = http("GET", rest_url() + "/alerts/" + urllib.parse.quote(args.alert_id, safe=""))
    elif args.cmd == "alert-events":
        result = rest_list("/alerts/" + urllib.parse.quote(args.alert_id, safe="") + "/events", {}, args.limit, 50)
    elif args.cmd == "rules":
        params = {"state": args.state, "log-type": args.log_type, "severity": args.severity, "name-contains": args.name_contains}
        result = rest_list("/rules", params, args.limit, 100)
    elif args.cmd == "rule":
        result = http("GET", rest_url() + "/rules/" + urllib.parse.quote(args.rule_id, safe=""))
    elif args.cmd == "sql":
        if not re.match(r"^\s*(select|with)\b", args.sql, re.I):
            die("only SELECT / WITH queries are allowed by this read-only helper")
        result = run_sql(args.sql, args.limit, args.timeout)
    else:
        die("unknown command")
    json.dump(result, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
