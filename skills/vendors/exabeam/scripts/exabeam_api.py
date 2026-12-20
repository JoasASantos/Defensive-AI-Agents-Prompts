#!/usr/bin/env python3
"""Read-only CLI for the Exabeam New-Scale REST API (Search, Threat Center, Context Management).

Tested status: NOT tested against a live tenant. Endpoints from the official reference (checked 2026-12):
  https://developers.exabeam.com/exabeam/reference
  https://docs.exabeam.com/en/threat-center/all/threat-center-guide/threat-center-apis.html
Required permissions: an API key whose role can view Search, Threat Center and Context Management
(no write permissions needed; this script performs no write calls).

Environment:
  EXABEAM_BASE_URL       e.g. https://api.us-west.exabeam.cloud
  EXABEAM_CLIENT_ID      API key
  EXABEAM_CLIENT_SECRET  API key secret

Output: JSON on stdout, errors on stderr, non-zero exit code on failure. Python 3 standard library only.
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

UA = "defensive-ai-agents-prompts/exabeam-cli"
MAX_RETRIES = 5


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def env(name):
    val = os.environ.get(name, "").strip()
    if not val:
        die(f"environment variable {name} is not set")
    return val


def parse_since(text):
    m = re.fullmatch(r"(\d+)([smhd])", text.strip())
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    return dt.timedelta(**{units[unit]: n})


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Client:
    def __init__(self):
        self.base = env("EXABEAM_BASE_URL").rstrip("/")
        if not self.base.startswith("https://"):
            die("EXABEAM_BASE_URL must start with https://")
        self.cid = env("EXABEAM_CLIENT_ID")
        self.secret = env("EXABEAM_CLIENT_SECRET")
        self.token = None

    def _raw(self, method, path, body=None, auth=True, params=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": "application/json", "User-Agent": UA}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        return urllib.request.urlopen(req, timeout=120)

    def login(self):
        body = {"client_id": self.cid, "client_secret": self.secret, "grant_type": "client_credentials"}
        try:
            with self._raw("POST", "/auth/v1/token", body, auth=False) as r:
                self.token = json.load(r)["access_token"]
        except urllib.error.HTTPError as e:
            die(f"token request failed: HTTP {e.code}")
        except (KeyError, ValueError):
            die("token response did not contain access_token")

    def call(self, method, path, body=None, params=None):
        if not self.token:
            self.login()
        refreshed = False
        for attempt in range(MAX_RETRIES):
            try:
                with self._raw(method, path, body, params=params) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 401 and not refreshed:
                    refreshed = True
                    self.login()
                    continue
                if e.code == 429 or 500 <= e.code < 600:
                    wait = e.headers.get("Retry-After")
                    delay = int(wait) if wait and wait.isdigit() else 2 ** attempt
                    print(f"warn: HTTP {e.code}, retrying in {delay}s", file=sys.stderr)
                    time.sleep(delay)
                    continue
                detail = e.read().decode(errors="replace")[:500]
                die(f"{method} {path} failed: HTTP {e.code}: {detail}")
            except urllib.error.URLError as e:
                die(f"{method} {path} failed: {e.reason}")
        die(f"{method} {path} failed after {MAX_RETRIES} retries")


def window(args):
    end = dt.datetime.now(dt.timezone.utc)
    return end - parse_since(args.since), end


def csv_list(text, default=None):
    return [x.strip() for x in text.split(",") if x.strip()] if text else default


def cmd_search(c, args):
    start, end = window(args)
    fields = csv_list(args.fields, ["*"])
    slices = [(start, end)]
    if args.slice:
        step, slices, t = parse_since(args.slice), [], start
        while t < end:
            slices.append((t, min(t + step, end)))
            t += step
    rows, truncated = [], False
    for s, e in slices:
        body = {"filter": args.query, "fields": fields, "startTime": iso(s), "endTime": iso(e), "limit": args.limit}
        if args.group_by:
            body["groupBy"] = csv_list(args.group_by)
        if args.order_by:
            body["orderBy"] = [args.order_by]
        res = c.call("POST", "/search/v2/events", body)
        got = res.get("rows", [])
        if len(got) >= args.limit:
            truncated = True
        rows.extend(got)
    return {"query": args.query, "start": iso(start), "end": iso(end), "slices": len(slices),
            "rows": rows, "row_count": len(rows), "possibly_truncated": truncated}


def cmd_cases(c, args):
    start, end = window(args)
    body = {"filter": args.filter, "fields": csv_list(args.fields, ["*"]), "startTime": iso(start),
            "endTime": iso(end), "limit": args.limit, "orderBy": [args.order_by]}
    return c.call("POST", "/threat-center/v1/search/cases", body)


def cmd_alerts(c, args):
    start, end = window(args)
    body = {"filter": args.filter, "fields": csv_list(args.fields, ["*"]), "startTime": iso(start),
            "endTime": iso(end), "limit": args.limit}
    return c.call("POST", "/threat-center/v1/search/alerts", body)


def cmd_case(c, args):
    return c.call("GET", "/threat-center/v1/cases/" + urllib.parse.quote(args.case_id, safe=""))


def cmd_alert(c, args):
    return c.call("GET", "/threat-center/v1/alerts/" + urllib.parse.quote(args.alert_id, safe=""))


def cmd_tables(c, args):
    return c.call("GET", "/context-management/v1/tables")


def cmd_records(c, args):
    out, offset = [], 0
    while len(out) < args.max:
        page = c.call("GET", f"/context-management/v1/tables/{urllib.parse.quote(args.table_id, safe='')}/records",
                      params={"limit": args.limit, "offset": offset})
        items = page.get("records", page if isinstance(page, list) else [])
        if not isinstance(items, list) or not items:
            if not out:
                return page  # unknown shape: return as-is
            break
        out.extend(items)
        if len(items) < args.limit:
            break
        offset += len(items)
    return {"table_id": args.table_id, "records": out[: args.max], "count": min(len(out), args.max)}


def main():
    p = argparse.ArgumentParser(description="Read-only Exabeam New-Scale API client (JSON to stdout).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="POST /search/v2/events")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--fields", help="comma-separated, default *")
    s.add_argument("--group-by")
    s.add_argument("--order-by", help='e.g. "count DESC"')
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--slice", help="split the window into slices, e.g. 1h, to work around the row limit")
    s.set_defaults(fn=cmd_search)

    s = sub.add_parser("cases", help="POST /threat-center/v1/search/cases")
    s.add_argument("--since", default="24h")
    s.add_argument("--filter", default='NOT stage:"CLOSED"')
    s.add_argument("--fields")
    s.add_argument("--order-by", default="riskScore DESC")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_cases)

    s = sub.add_parser("alerts", help="POST /threat-center/v1/search/alerts")
    s.add_argument("--since", default="24h")
    s.add_argument("--filter", required=True, help="Exabeam filter expression (field names: check tenant)")
    s.add_argument("--fields")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("case", help="GET /threat-center/v1/cases/{caseId}")
    s.add_argument("case_id")
    s.set_defaults(fn=cmd_case)

    s = sub.add_parser("alert", help="GET /threat-center/v1/alerts/{alertId}")
    s.add_argument("alert_id")
    s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("context-tables", help="GET /context-management/v1/tables")
    s.set_defaults(fn=cmd_tables)

    s = sub.add_parser("context-records", help="GET /context-management/v1/tables/{id}/records")
    s.add_argument("table_id")
    s.add_argument("--limit", type=int, default=500, help="page size")
    s.add_argument("--max", type=int, default=5000, help="maximum records to return")
    s.set_defaults(fn=cmd_records)

    args = p.parse_args()
    client = Client()
    json.dump(args.fn(client, args), sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
