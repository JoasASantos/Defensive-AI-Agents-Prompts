#!/usr/bin/env python3
"""Read-only Datadog Cloud SIEM helper for blue-team agents.

Status: NOT tested against a live tenant. Python 3 standard library only.
Docs: https://docs.datadoghq.com/api/latest/security-monitoring/
      https://docs.datadoghq.com/api/latest/logs/

Environment:
  DD_SITE             e.g. datadoghq.com (default), us3.datadoghq.com, us5.datadoghq.com, datadoghq.eu,
                      ap1.datadoghq.com, ap2.datadoghq.com, uk1.datadoghq.com
  DD_API_KEY          API key           (header DD-API-KEY)
  DD_APP_KEY          Application key   (header DD-APPLICATION-KEY), scoped to read permissions
Required permissions / scopes (read only):
  security_monitoring_signals_read, logs_read_data, security monitoring rules / suppressions / findings read.

Every subcommand is read-only. Prints JSON to stdout, errors to stderr, exit code != 0 on failure.

Examples:
  datadog_cloud_siem_api.py signals --since 24h --query 'status:(high OR critical)' --limit 200
  datadog_cloud_siem_api.py signal AQAAAYx...
  datadog_cloud_siem_api.py logs '@usr.name:jdoe @evt.outcome:failure' --since 6h --limit 500
  datadog_cloud_siem_api.py rules --limit 500
  datadog_cloud_siem_api.py suppressions
  datadog_cloud_siem_api.py findings --param 'filter[evaluation]=fail'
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


def base_url():
    site = os.environ.get("DD_SITE", "datadoghq.com").strip()
    site = re.sub(r"^(https?://)?(app\.|api\.)?", "", site).rstrip("/")
    return "https://api." + site


def headers():
    api, app = os.environ.get("DD_API_KEY"), os.environ.get("DD_APP_KEY")
    if not api or not app:
        die("DD_API_KEY and DD_APP_KEY must be set in the environment")
    return {
        "DD-API-KEY": api,
        "DD-APPLICATION-KEY": app,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "defensive-ai-agents-prompts/1.0",
    }


def request(method, path, params=None, body=None):
    url = base_url() + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=headers())
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode() or "{}"
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                wait = e.headers.get("X-RateLimit-Reset") or e.headers.get("Retry-After") or 2 ** attempt
                try:
                    wait = min(float(wait), 60.0)
                except ValueError:
                    wait = 2 ** attempt
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            detail = e.read().decode(errors="replace")[:2000]
            die(f"HTTP {e.code} {method} {path}: {detail}")
        except urllib.error.URLError as e:
            die(f"connection error: {e.reason}")
    die(f"gave up after {MAX_RETRIES} retries: {method} {path}")


def since_to_iso(since):
    m = re.fullmatch(r"(\d+)([mhd])", since)
    if not m:
        return since  # assume ISO 8601 or Datadog relative ("now-24h")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[unit]
    return (dt.datetime.now(dt.timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def cursor_search(path, query, since, until, limit, extra_filter=None):
    """POST search with filter/page/sort, following meta.page.after."""
    out, cursor = [], None
    while len(out) < limit:
        body = {
            "filter": {"query": query or "*", "from": since_to_iso(since), "to": until or "now"},
            "page": {"limit": min(1000, limit - len(out))},
            "sort": "-timestamp",
        }
        if extra_filter:
            body["filter"].update(extra_filter)
        if cursor:
            body["page"]["cursor"] = cursor
        resp = request("POST", path, body=body)
        out.extend(resp.get("data", []))
        cursor = (resp.get("meta") or {}).get("page", {}).get("after")
        if not cursor or not resp.get("data"):
            break
    return out[:limit]


def page_number_list(path, limit, extra=None):
    """GET list with page[size]/page[number] (rules, suppressions)."""
    out, page = [], 0
    while len(out) < limit:
        params = {"page[size]": min(100, limit - len(out)), "page[number]": page}
        params.update(extra or {})
        resp = request("GET", path, params=params)
        data = resp.get("data", [])
        out.extend(data)
        if len(data) < params["page[size]"]:
            break
        page += 1
    return out[:limit]


def parse_params(pairs):
    params = {}
    for p in pairs or []:
        if "=" not in p:
            die(f"--param must be key=value, got {p!r}")
        k, v = p.split("=", 1)
        params[k] = v
    return params


def main():
    ap = argparse.ArgumentParser(description="Read-only Datadog Cloud SIEM API helper")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("signals", help="Search security signals")
    s.add_argument("--query", default="*", help="Signal search query, e.g. 'status:high @workflow.rule.name:*Okta*'")
    s.add_argument("--since", default="24h")
    s.add_argument("--until", default=None)
    s.add_argument("--limit", type=int, default=100)

    g = sub.add_parser("signal", help="Get one signal by ID")
    g.add_argument("signal_id")

    lg = sub.add_parser("logs", help="Search indexed logs")
    lg.add_argument("query")
    lg.add_argument("--since", default="1h")
    lg.add_argument("--until", default=None)
    lg.add_argument("--limit", type=int, default=100)
    lg.add_argument("--index", action="append", help="Log index (repeatable); default all")

    r = sub.add_parser("rules", help="List detection rules")
    r.add_argument("--limit", type=int, default=500)

    sp = sub.add_parser("suppressions", help="List suppression rules")

    f = sub.add_parser("findings", help="List security findings (GET /api/v2/security/findings)")
    f.add_argument("--param", action="append", help="Extra query parameter key=value (repeatable)")

    args = ap.parse_args()

    if args.cmd == "signals":
        result = cursor_search("/api/v2/security_monitoring/signals/search", args.query, args.since, args.until, args.limit)
    elif args.cmd == "signal":
        result = request("GET", "/api/v2/security_monitoring/signals/" + urllib.parse.quote(args.signal_id, safe=""))
    elif args.cmd == "logs":
        extra = {"indexes": args.index} if args.index else None
        result = cursor_search("/api/v2/logs/events/search", args.query, args.since, args.until, args.limit, extra)
    elif args.cmd == "rules":
        result = page_number_list("/api/v2/security_monitoring/rules", args.limit)
    elif args.cmd == "suppressions":
        result = request("GET", "/api/v2/security_monitoring/configuration/suppressions")
    elif args.cmd == "findings":
        result = request("GET", "/api/v2/security/findings", params=parse_params(args.param))
    else:
        die("unknown command")
    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
