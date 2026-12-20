#!/usr/bin/env python3
"""netskope_api.py - read-first Netskope REST API v2 helper for blue-team agents.

Status: NOT tested against a live tenant. Endpoints from
https://docs.netskope.com/en/using-the-rest-ap-v2-datasearch-endpoint ,
https://docs.netskope.com/en/using-the-rest-api-v2-dataexport-iterator-endpoints and
https://docs.netskope.com/en/netskope-tenant-plugin . Check your tenant Swagger at https://<tenant>/apidocs/.

Environment:
  NETSKOPE_TENANT             tenant hostname, e.g. acme.goskope.com
  NETSKOPE_API_TOKEN          REST API v2 token, Read-only endpoints
  NETSKOPE_RESPONSE_API_TOKEN separate token with Read+Write on /api/v2/policy/urllist and /api/v2/policy/urllist/deploy

Token endpoints: read = /api/v2/events/datasearch/*, /api/v2/incidents/dlpincidents, /api/v2/policy/urllist, /api/v2/scim/Users
                 response (tier C) = /api/v2/policy/urllist (RW), /api/v2/policy/urllist/deploy (RW)

Tier C action block-url runs only with --execute AND --confirm <same url>; otherwise dry run.
The URL list append path (PATCH /api/v2/policy/urllist/{id}/append) is TODO-verify: check Swagger first.
Standard library only. JSON on stdout, errors on stderr, non-zero exit on failure.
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

UA = "defensive-ai-agents-netskope/1.0"
EVENT_TYPES = ["alert", "application", "page", "network", "incident", "audit", "infrastructure"]


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def since_seconds(value):
    m = re.fullmatch(r"(\d+)([mhd])", value)
    if not m:
        die("--since must look like 30m, 24h or 7d")
    return int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]


class Client:
    def __init__(self, response=False):
        host = os.environ.get("NETSKOPE_TENANT")
        if not host:
            die("missing environment variable NETSKOPE_TENANT")
        self.base = "https://" + re.sub(r"^https?://", "", host).rstrip("/")
        var = "NETSKOPE_RESPONSE_API_TOKEN" if response else "NETSKOPE_API_TOKEN"
        self.token = os.environ.get(var)
        if not self.token:
            die(f"missing environment variable {var}")

    def call(self, method, path, params=None, body=None, retries=5):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, method=method, headers={
                "Netskope-Api-Token": self.token, "Accept": "application/json",
                "Content-Type": "application/json", "User-Agent": UA})
            try:
                with urllib.request.urlopen(req, timeout=200) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else None
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < retries:
                    wait = e.headers.get("ratelimit-reset") or e.headers.get("Retry-After") or "1"
                    try:
                        wait = min(max(float(wait), 0.5), 60.0)
                    except ValueError:
                        wait = 2 ** attempt
                    print(f"rate limited, sleeping {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                die(f"{method} {path}: HTTP {e.code} {e.read().decode('utf-8', 'replace')[:500]}")
            except (urllib.error.URLError, ValueError) as e:
                die(f"{method} {path}: {e}")
        die(f"{method} {path}: retries exhausted")

    def datasearch(self, etype, query, since, limit, fields=None, groupbys=None, page=1000):
        now = int(time.time())
        params = {"query": query, "starttime": now - since_seconds(since), "endtime": now,
                  "fields": fields, "groupbys": groupbys}
        res, offset = [], 0
        while len(res) < limit:
            params.update({"limit": min(page, limit - len(res)), "offset": offset})
            r = self.call("GET", f"/api/v2/events/datasearch/{etype}", params) or {}
            items = r.get("result", []) if isinstance(r, dict) else r
            res.extend(items)
            if len(items) < params["limit"]:
                break
            offset += len(items)
            time.sleep(0.3)  # stay under 4 req/s per endpoint
        return res


def main():
    p = argparse.ArgumentParser(description="Netskope REST API v2 read-first helper")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("events", help="datasearch events")
    s.add_argument("type", choices=EVENT_TYPES); s.add_argument("--query"); s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500); s.add_argument("--fields"); s.add_argument("--groupbys")
    s = sub.add_parser("alerts", help="alerts, optionally filtered by alert_type")
    s.add_argument("--type", help="alert_type value, e.g. DLP, malware, malsite, uba"); s.add_argument("--user")
    s.add_argument("--query", help="extra datasearch expression"); s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("forensics", help="DLP incident forensics (sensitive)"); s.add_argument("incident_id")
    s = sub.add_parser("urllists", help="list URL lists"); s.add_argument("--id")
    s = sub.add_parser("scim-users", help="SCIM users"); s.add_argument("--filter"); s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("block-url", help="tier C: append URL to a URL list and deploy")
    s.add_argument("list_id"); s.add_argument("url"); s.add_argument("--execute", action="store_true"); s.add_argument("--confirm")
    s.add_argument("--no-deploy", action="store_true")
    a = p.parse_args()

    if a.cmd == "block-url":
        plan = {"action": "netskope.urllist_append_and_deploy", "target": a.url, "list_id": a.list_id,
                "tier": "C", "requires_approval": True,
                "calls": [f"PATCH /api/v2/policy/urllist/{a.list_id}/append (TODO-verify)",
                          None if a.no_deploy else "POST /api/v2/policy/urllist/deploy"]}
        if not a.execute or a.confirm != a.url:
            plan.update(dry_run=True, note="re-run with --execute --confirm <url> after human approval")
            out(plan)
            return
        c = Client(response=True)
        current = c.call("GET", f"/api/v2/policy/urllist/{urllib.parse.quote(a.list_id)}") or {}
        name = current.get("name") if isinstance(current, dict) else None
        ltype = ((current.get("data") or {}).get("type") if isinstance(current, dict) else None) or "exact"
        plan["append"] = c.call("PATCH", f"/api/v2/policy/urllist/{urllib.parse.quote(a.list_id)}/append",
                                body={"name": name, "data": {"urls": [a.url], "type": ltype}})
        plan["deploy"] = None if a.no_deploy else c.call("POST", "/api/v2/policy/urllist/deploy")
        plan["dry_run"] = False
        out(plan)
        return

    c = Client()
    if a.cmd == "events":
        out(c.datasearch(a.type, a.query, a.since, a.limit, a.fields, a.groupbys))
    elif a.cmd == "alerts":
        parts = []
        if a.type:
            parts.append(f"alert_type eq '{a.type}'")
        if a.user:
            parts.append(f"user eq '{a.user}'")
        if a.query:
            parts.append(f"({a.query})")
        out(c.datasearch("alert", " and ".join(parts) or None, a.since, a.limit))
    elif a.cmd == "forensics":
        out(c.call("GET", f"/api/v2/incidents/dlpincidents/{urllib.parse.quote(a.incident_id)}/forensics"))
    elif a.cmd == "urllists":
        out(c.call("GET", "/api/v2/policy/urllist" + (f"/{urllib.parse.quote(a.id)}" if a.id else "")))
    elif a.cmd == "scim-users":
        res, start = [], 1
        while len(res) < a.limit:
            r = c.call("GET", "/api/v2/scim/Users", {"filter": a.filter, "startIndex": start, "count": 100}) or {}
            items = r.get("Resources", [])
            res.extend(items)
            if not items or len(res) >= int(r.get("totalResults", 0) or 0):
                break
            start += len(items)
        out(res[:a.limit])


if __name__ == "__main__":
    main()
