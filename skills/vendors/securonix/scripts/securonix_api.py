#!/usr/bin/env python3
"""Read-only CLI for the Securonix (Unified Defense SIEM / SNYPR) REST web services.

Tested status: NOT tested against a live tenant. Paths: token generation from Securonix public docs
(https://documentation-securonix.github.io/doc/docs/example/Web-Services/REST_api/); incident, Spotter and
watchlist paths as used by the vendor-maintained Cortex XSOAR integration (checked 2026-12). Verify against your
tenant's API documentation.
Required permissions: read-only API user with Spotter search and incident view (no write rights needed;
this script performs no write calls).

Environment:
  SECURONIX_BASE_URL   e.g. https://<tenant>.securonix.net/Snypr/ws
  SECURONIX_TOKEN      pre-generated token (preferred), or
  SECURONIX_USERNAME / SECURONIX_PASSWORD   to generate a 1-day token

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

UA = "defensive-ai-agents-prompts/securonix-cli"
V6 = "application/vnd.snypr.app-v6.0+json"
MAX_RETRIES = 5


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_since(text):
    m = re.fullmatch(r"(\d+)([smhd])", text.strip())
    if not m:
        die("--since must look like 30m, 24h or 7d")
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    return dt.timedelta(**{units[m.group(2)]: int(m.group(1))})


def spotter_time(t):
    return t.strftime("%m/%d/%Y %H:%M:%S")


class Client:
    def __init__(self):
        self.base = os.environ.get("SECURONIX_BASE_URL", "").strip().rstrip("/")
        if not self.base:
            die("environment variable SECURONIX_BASE_URL is not set")
        if not self.base.startswith("https://"):
            die("SECURONIX_BASE_URL must start with https://")
        self.token = os.environ.get("SECURONIX_TOKEN", "").strip() or None
        self.user = os.environ.get("SECURONIX_USERNAME", "").strip()
        self.pwd = os.environ.get("SECURONIX_PASSWORD", "")
        if not self.token and not (self.user and self.pwd):
            die("set SECURONIX_TOKEN, or SECURONIX_USERNAME and SECURONIX_PASSWORD")

    def _open(self, path, params=None, headers=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        h = {"User-Agent": UA, "Accept": "application/json"}
        h.update(headers or {})
        return urllib.request.urlopen(urllib.request.Request(url, headers=h, method="GET"), timeout=180)

    def login(self):
        if not (self.user and self.pwd):
            die("token rejected and no SECURONIX_USERNAME/SECURONIX_PASSWORD to regenerate it")
        try:
            with self._open("/token/generate", headers={"username": self.user, "password": self.pwd,
                                                        "validity": "1", "Accept": "text/plain"}) as r:
                self.token = r.read().decode().strip()
        except urllib.error.HTTPError as e:
            die(f"token generation failed: HTTP {e.code}")
        if not self.token:
            die("token generation returned an empty body")

    def get(self, path, params=None, accept=None):
        if not self.token:
            self.login()
        regenerated = False
        for attempt in range(MAX_RETRIES):
            headers = {"token": self.token}
            if accept:
                headers["Accept"] = accept
            try:
                with self._open(path, params, headers) as r:
                    raw = r.read().decode(errors="replace")
                try:
                    data = json.loads(raw) if raw else {}
                except ValueError:
                    return {"raw": raw}
                if isinstance(data, dict) and data.get("error"):
                    die(f"GET {path}: API error: {str(data.get('error'))[:300]}")
                return data
            except urllib.error.HTTPError as e:
                if e.code in (401, 403) and not regenerated and self.user:
                    regenerated = True
                    self.login()
                    continue
                if e.code == 429 or 500 <= e.code < 600:
                    wait = e.headers.get("Retry-After")
                    delay = int(wait) if wait and wait.isdigit() else 2 ** attempt
                    print(f"warn: HTTP {e.code}, retrying in {delay}s", file=sys.stderr)
                    time.sleep(delay)
                    continue
                die(f"GET {path} failed: HTTP {e.code}: {e.read().decode(errors='replace')[:300]}")
            except urllib.error.URLError as e:
                die(f"GET {path} failed: {e.reason}")
        die(f"GET {path} failed after {MAX_RETRIES} retries")


def window(since):
    end = dt.datetime.now(dt.timezone.utc)
    return end - parse_since(since), end


def unwrap(res):
    if isinstance(res, dict) and isinstance(res.get("result"), dict):
        res = res["result"]
        if isinstance(res.get("data"), dict):
            return res["data"]
    return res


def cmd_incidents(c, a):
    start, end = window(a.since)
    items, offset, total = [], 0, None
    while len(items) < a.limit:
        page = min(200, a.limit - len(items))
        data = unwrap(c.get("/incident/get", {
            "type": "list", "from": int(start.timestamp() * 1000), "to": int(end.timestamp() * 1000),
            "rangeType": a.status, "max": page, "offset": offset, "order": "asc"}, accept=V6))
        batch = data.get("incidentItems", []) if isinstance(data, dict) else []
        total = data.get("totalIncidents", total) if isinstance(data, dict) else total
        items.extend(batch)
        if len(batch) < page:
            break
        offset += len(batch)
    return {"from": start.isoformat(), "to": end.isoformat(), "rangeType": a.status,
            "totalIncidents": total, "count": len(items), "incidentItems": items}


def cmd_incident(c, a):
    return unwrap(c.get("/incident/get", {"type": "metaInfo", "incidentId": a.incident_id}, accept=V6))


def cmd_incident_type(kind):
    def run(c, a):
        return unwrap(c.get("/incident/get", {"type": kind, "incidentId": a.incident_id}))
    return run


def spotter(c, a, index, time_from, time_to):
    start, end = window(a.since)
    query = a.query if re.search(r"index\s*=\s*\w+", a.query) else f"index={index} AND {a.query}"
    events, query_id, total, pages = [], a.query_id, None, 0
    while len(events) < a.max and pages < a.max_pages:
        params = {"query": query, time_from: spotter_time(start), time_to: spotter_time(end),
                  "max": min(a.max - len(events), 1000), "prettyJson": "true", "queryId": query_id}
        res = c.get("/spotter/index/search", params)
        batch = res.get("events") or []
        total = res.get("totalDocuments", total)
        events.extend(batch)
        pages += 1
        new_qid = res.get("queryId")
        query_id = new_qid
        if not batch or not new_qid:
            break
    return {"query": query, "from": spotter_time(start), "to": spotter_time(end), "totalDocuments": total,
            "count": len(events), "next_query_id": query_id,
            "possibly_truncated": bool(total and isinstance(total, int) and total > len(events)), "events": events}


def cmd_activity(c, a):
    return spotter(c, a, "activity", "eventtime_from", "eventtime_to")


def cmd_violations(c, a):
    return spotter(c, a, "violation", "generationtime_from", "generationtime_to")


def cmd_watchlists(c, a):
    return unwrap(c.get("/incident/listWatchlist"))


def cmd_check_watchlist(c, a):
    return c.get("/incident/checkIfWatchlisted", {"entityId": a.entity, "watchlistname": a.watchlist})


def main():
    p = argparse.ArgumentParser(description="Read-only Securonix REST client (JSON to stdout).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("incidents", help="GET /incident/get?type=list")
    s.add_argument("--since", default="24h")
    s.add_argument("--status", default="opened", choices=["opened", "updated", "closed"], help="rangeType")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_incidents)

    s = sub.add_parser("incident", help="GET /incident/get?type=metaInfo")
    s.add_argument("incident_id")
    s.set_defaults(fn=cmd_incident)

    for name, kind in (("incident-status", "status"), ("incident-workflow", "workflow"),
                       ("incident-actions", "actions")):
        s = sub.add_parser(name, help=f"GET /incident/get?type={kind}")
        s.add_argument("incident_id")
        s.set_defaults(fn=cmd_incident_type(kind))

    for name, fn, hlp in (("activity", cmd_activity, "Spotter search on index=activity"),
                          ("violations", cmd_violations, "Spotter search on index=violation")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("query", help="Spotter query; index=<x> is added when missing")
        s.add_argument("--since", default="24h")
        s.add_argument("--max", type=int, default=500, help="maximum events to return")
        s.add_argument("--max-pages", type=int, default=20)
        s.add_argument("--query-id", help="continue from a previous queryId")
        s.set_defaults(fn=fn)

    s = sub.add_parser("watchlists", help="GET /incident/listWatchlist")
    s.set_defaults(fn=cmd_watchlists)

    s = sub.add_parser("check-watchlist", help="GET /incident/checkIfWatchlisted")
    s.add_argument("entity")
    s.add_argument("--watchlist", required=True)
    s.set_defaults(fn=cmd_check_watchlist)

    a = p.parse_args()
    out = a.fn(Client(), a)
    json.dump(out, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
