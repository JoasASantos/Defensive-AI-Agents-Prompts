#!/usr/bin/env python3
"""Read-only CLI for Sumo Logic (Search Job API and Cloud SIEM API).

Tested status: NOT tested against a live tenant. Written from Sumo Logic's public docs and OpenAPI spec.
Docs: https://www.sumologic.com/help/docs/api/search-job/ , https://api.sumologic.com/docs/sec/
Required: an access ID/key of a service user whose role has "Run Log Search" and Cloud SIEM view
capabilities (viewCse, cseViewRules). No manage capabilities are needed.

Environment:
  SUMO_ACCESS_ID, SUMO_ACCESS_KEY  access key pair (HTTP Basic)
  SUMO_API_ENDPOINT                e.g. https://api.sumologic.com (US1) or https://api.us2.sumologic.com

Standard library only. JSON on stdout; errors on stderr with a non-zero exit code. Never changes state
(the only write is creating and deleting its own search job).
"""
import argparse
import base64
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_since(since):
    units = {"m": "minutes", "h": "hours", "d": "days"}
    try:
        return datetime.now(timezone.utc) - timedelta(**{units[since[-1]]: int(since[:-1])})
    except (ValueError, KeyError):
        die("--since must look like 30m, 24h or 7d")


class Client:
    def __init__(self):
        aid, key = os.environ.get("SUMO_ACCESS_ID"), os.environ.get("SUMO_ACCESS_KEY")
        base = os.environ.get("SUMO_API_ENDPOINT")
        if not (aid and key and base):
            die("SUMO_ACCESS_ID, SUMO_ACCESS_KEY and SUMO_API_ENDPOINT must be set")
        self.base = base.rstrip("/")
        if self.base.endswith("/api"):
            self.base = self.base[:-4]
        token = base64.b64encode(f"{aid}:{key}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}
        # Search Job API needs the session cookies returned by the create call.
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, params=None, body=None, retries=6):
        url = f"{self.base}/api/{path}"
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        headers = dict(self.headers)
        if data is not None:
            headers["Content-Type"] = "application/json"
        delay = 2
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with self.opener.open(req, timeout=120) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code in (429, 503) and attempt < retries:
                    wait = int(e.headers.get("Retry-After", delay))
                    print(f"warn: HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    delay = min(delay * 2, 60)
                    continue
                die(f"HTTP {e.code} for {path}: {e.read().decode('utf-8', 'replace')[:2000]}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        die("retries exhausted")

    def sec_list(self, path, q, limit, extra=None):
        """Cloud SIEM token pagination via /<path>/all."""
        out, token = [], None
        while len(out) < limit:
            params = dict(extra or {}, q=q, nextPageToken=token)
            data = self.call("GET", f"sec/v1/{path}/all", params).get("data", {})
            out.extend(data.get("objects", []))
            token = data.get("nextPageToken")
            if not token:
                break
            time.sleep(0.3)  # stay under 4 req/s
        return out[:limit]

    def search(self, query, since, limit, timeout):
        start = parse_since(since)
        end = datetime.now(timezone.utc)
        job = self.call("POST", "v1/search/jobs", body={
            "query": query, "from": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "to": end.strftime("%Y-%m-%dT%H:%M:%S"), "timeZone": "UTC"})
        jid = job.get("id")
        if not jid:
            die(f"no job id returned: {job}")
        try:
            deadline, wait = time.time() + timeout, 2
            while True:
                st = self.call("GET", f"v1/search/jobs/{jid}")
                state = st.get("state")
                if state == "DONE GATHERING RESULTS":
                    break
                if state == "CANCELLED":
                    die(f"search job cancelled: {st}")
                if time.time() > deadline:
                    die(f"search job still '{state}' after {timeout}s")
                time.sleep(wait)
                wait = min(wait * 2, 10)
            kind = "records" if st.get("recordCount", 0) > 0 else "messages"
            total = st.get(f"{kind[:-1]}Count", 0)
            out, offset = [], 0
            while offset < min(total, limit):
                page = self.call("GET", f"v1/search/jobs/{jid}/{kind}",
                                 {"offset": offset, "limit": min(10000, limit - offset)})
                items = page.get(kind, [])
                if not items:
                    break
                out.extend(items)
                offset += len(items)
            return {"job_id": jid, "kind": kind, "total": total, "returned": len(out),
                    "truncated": total > len(out), "from": start.isoformat(), "to": end.isoformat(), kind: out}
        finally:
            try:
                req = urllib.request.Request(f"{self.base}/api/v1/search/jobs/{jid}", method="DELETE",
                                             headers=self.headers)
                self.opener.open(req, timeout=30).close()
            except Exception:  # cleanup is best effort
                pass


def main():
    p = argparse.ArgumentParser(description="Read-only Sumo Logic API CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="Run a log search job")
    s.add_argument("query")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)
    s.add_argument("--timeout", type=int, default=600)

    for name, hlp in (("insights", "List Cloud SIEM Insights"), ("signals", "List Cloud SIEM Signals"),
                      ("entities", "List Cloud SIEM Entities")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("--query", default=None, help='Cloud SIEM DSL, e.g. status:in("new","inprogress")')
        s.add_argument("--limit", type=int, default=100)

    for name in ("insight", "signal", "entity", "rule"):
        s = sub.add_parser(name, help=f"Get one {name}")
        s.add_argument("id")

    s = sub.add_parser("insight-comments", help="Comments of an Insight")
    s.add_argument("id")

    s = sub.add_parser("rules", help="List Cloud SIEM rules")
    s.add_argument("--query", default=None)
    s.add_argument("--limit", type=int, default=200)

    args = p.parse_args()
    c = Client()

    if args.cmd == "search":
        data = c.search(args.query, args.since, args.limit, args.timeout)
        if data["truncated"]:
            print("warn: results truncated; narrow the window or aggregate", file=sys.stderr)
    elif args.cmd in ("insights", "signals", "entities"):
        data = c.sec_list(args.cmd, args.query, args.limit)
    elif args.cmd in ("insight", "signal", "entity", "rule"):
        path = {"insight": "insights", "signal": "signals", "entity": "entities", "rule": "rules"}[args.cmd]
        data = c.call("GET", f"sec/v1/{path}/{urllib.parse.quote(args.id, safe='')}")
    elif args.cmd == "insight-comments":
        data = c.call("GET", f"sec/v1/insights/{urllib.parse.quote(args.id, safe='')}/comments")
    elif args.cmd == "rules":
        out, offset = [], 0
        while len(out) < args.limit:
            page = c.call("GET", "sec/v1/rules", {"q": args.query, "offset": offset,
                                                  "limit": min(100, args.limit - len(out))}).get("data", {})
            objs = page.get("objects", [])
            out.extend(objs)
            offset += len(objs)
            if not objs or offset >= page.get("total", 0):
                break
            time.sleep(0.3)
        data = out[:args.limit]
    else:
        die("unknown command")

    json.dump(data, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
