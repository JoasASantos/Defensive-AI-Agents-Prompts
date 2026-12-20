#!/usr/bin/env python3
"""Sophos Central API helper for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant. Endpoint paths were taken from the official
developer portal (checked 2026-12): https://developer.sophos.com/apis
Request bodies marked TODO-verify in references/api.md should be checked against the reference
before you rely on them.

Auth: OAuth2 client credentials -> https://id.sophos.com/api/v2/oauth2/token, then
GET https://api.central.sophos.com/whoami/v1 to find tenant id and data region.

Environment variables:
  SOPHOS_CLIENT_ID, SOPHOS_CLIENT_SECRET   (required)
  SOPHOS_TENANT_ID                         (required for partner/organization credentials)
  SOPHOS_DATA_REGION                       (e.g. https://api-eu01.central.sophos.com; required with SOPHOS_TENANT_ID
                                            when the credential is not tenant-level)
Required role: Read-only for read commands. Response commands (isolate, release, block-sha256,
ack-alert) need a separate credential with endpoint isolation / settings permissions.

Read-only by default: response commands only print the planned request unless both
--execute and --confirm "<target>" (exactly matching the target) are given.

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_URL = "https://id.sophos.com/api/v2/oauth2/token"
WHOAMI_URL = "https://api.central.sophos.com/whoami/v1"
UA = "defensive-ai-agents-prompts/sophos-central-cli"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def parse_since(s):
    """'24h', '7d', '30m' or ISO-8601 -> epoch seconds."""
    units = {"m": 60, "h": 3600, "d": 86400}
    if s and s[-1] in units and s[:-1].isdigit():
        return int(time.time()) - int(s[:-1]) * units[s[-1]]
    try:
        return int(time.mktime(time.strptime(s.replace("Z", ""), "%Y-%m-%dT%H:%M:%S")) - time.timezone)
    except ValueError:
        die(f"cannot parse time '{s}' (use 24h, 7d, 30m or YYYY-MM-DDTHH:MM:SSZ)")


def iso(epoch):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(epoch))


class Client:
    def __init__(self):
        self.cid = os.environ.get("SOPHOS_CLIENT_ID")
        self.secret = os.environ.get("SOPHOS_CLIENT_SECRET")
        self.token = None
        self.tenant = os.environ.get("SOPHOS_TENANT_ID")
        self.region = os.environ.get("SOPHOS_DATA_REGION")

    def _raw(self, method, url, body=None, headers=None, form=False, retries=5):
        headers = dict(headers or {})
        headers["User-Agent"] = UA
        data = None
        if body is not None:
            if form:
                data = urllib.parse.urlencode(body).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            else:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
        for attempt in range(retries):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    txt = r.read().decode() or "{}"
                    return json.loads(txt) if txt.strip() else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < retries - 1:
                    wait = int(e.headers.get("Retry-After", 0) or 0) or 2 ** (attempt + 1)
                    print(f"429 rate limited, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode(errors="replace")[:2000]
                die(f"HTTP {e.code} {method} {url}: {detail}")
            except urllib.error.URLError as e:
                die(f"network error {url}: {e.reason}")
        die("retries exhausted")

    def auth(self):
        if self.token:
            return
        if not self.cid or not self.secret:
            die("set SOPHOS_CLIENT_ID and SOPHOS_CLIENT_SECRET")
        tok = self._raw("POST", TOKEN_URL, {"grant_type": "client_credentials", "client_id": self.cid,
                                            "client_secret": self.secret, "scope": "token"}, form=True)
        self.token = tok.get("access_token") or die("no access_token in token response")
        if not (self.tenant and self.region):
            who = self._raw("GET", WHOAMI_URL, headers={"Authorization": f"Bearer {self.token}"})
            if who.get("idType") == "tenant":
                self.tenant = self.tenant or who.get("id")
                self.region = self.region or who.get("apiHosts", {}).get("dataRegion")
            else:
                die(f"credential is {who.get('idType')}-level: set SOPHOS_TENANT_ID and SOPHOS_DATA_REGION "
                    "(tenant apiHost from /partner/v1/tenants or /organization/v1/tenants)")

    def call(self, method, path, params=None, body=None):
        self.auth()
        url = self.region.rstrip("/") + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
        return self._raw(method, url, body, headers={"Authorization": f"Bearer {self.token}",
                                                      "X-Tenant-ID": self.tenant, "Accept": "application/json"})

    def paged_key(self, path, params, limit):
        """Key-based pagination (pageFromKey / pages.nextKey), used by common and endpoint APIs."""
        items, params = [], dict(params)
        params.setdefault("pageSize", min(limit, 500))
        while True:
            r = self.call("GET", path, params)
            items.extend(r.get("items", []))
            nxt = (r.get("pages") or {}).get("nextKey")
            if not nxt or len(items) >= limit:
                return items[:limit]
            params["pageFromKey"] = nxt

    def run_and_wait(self, base, body, poll=5, max_wait=900):
        """POST <base>/queries/runs (or detections), poll status, return run object."""
        run = self.call("POST", base, body=body)
        rid = run.get("id") or die(f"no run id: {run}")
        start = time.time()
        while run.get("status") != "finished":
            if time.time() - start > max_wait:
                die(f"run {rid} not finished after {max_wait}s (status {run.get('status')})")
            time.sleep(poll)
            run = self.call("GET", f"{base}/{rid}")
        if run.get("result") not in (None, "succeeded"):
            print(f"run {rid} result: {run.get('result')}", file=sys.stderr)
        return run


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def gate(args, target, plan):
    """Response actions: dry-run unless --execute and --confirm == target."""
    if not args.execute or args.confirm != target:
        out({"dry_run": True, "would_do": plan,
             "hint": f'add --execute --confirm "{target}" after human approval (tier C)'})
        sys.exit(0)


def main():
    p = argparse.ArgumentParser(description="Sophos Central read-mostly CLI for agents")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("whoami", help="show tenant id and data region")
    a = sub.add_parser("alerts", help="list Central alerts")
    a.add_argument("--since", default="24h")
    a.add_argument("--limit", type=int, default=100)
    a.add_argument("--severity", help="low|medium|high (TODO-verify filter name)")
    sub.add_parser("alert", help="get one alert").add_argument("id")
    e = sub.add_parser("endpoints", help="list endpoints")
    e.add_argument("--hostname", help="hostnameContains filter")
    e.add_argument("--isolated", action="store_true", help="only isolated endpoints")
    e.add_argument("--limit", type=int, default=200)
    sub.add_parser("endpoint", help="get one endpoint").add_argument("id")
    sub.add_parser("isolation-status", help="isolation state of one endpoint").add_argument("id")
    s = sub.add_parser("siem-events", help="SIEM events (last 24h max)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)
    s2 = sub.add_parser("siem-alerts", help="SIEM alerts (last 24h max)")
    s2.add_argument("--since", default="24h")
    s2.add_argument("--limit", type=int, default=1000)
    d = sub.add_parser("detections", help="XDR detections query (async)")
    d.add_argument("--since", default="24h")
    d.add_argument("--severity", default="", help="comma list of integers, e.g. 4,8,9")
    d.add_argument("--limit", type=int, default=200)
    x = sub.add_parser("xdr-query", help="Data Lake SQL query (async)")
    x.add_argument("sql")
    x.add_argument("--limit", type=int, default=1000)
    lq = sub.add_parser("live-discover", help="osquery on live endpoints (async; 10 runs/min quota)")
    lq.add_argument("sql")
    lq.add_argument("--hostname", required=True, help="hostnameContains filter (not exact match)")
    lq.add_argument("--limit", type=int, default=1000)
    c = sub.add_parser("cases", help="list cases")
    c.add_argument("--limit", type=int, default=100)
    sub.add_parser("case", help="get one case with detections").add_argument("id")

    for name, hlp in [("isolate", "isolate endpoint (tier C)"), ("release", "release endpoint (tier C)")]:
        r = sub.add_parser(name, help=hlp)
        r.add_argument("id")
        r.add_argument("--comment", default="Isolated by SOC via agent (approved)")
        r.add_argument("--execute", action="store_true")
        r.add_argument("--confirm")
    b = sub.add_parser("block-sha256", help="add SHA-256 to blocked items (tier C, tenant-wide)")
    b.add_argument("sha256")
    b.add_argument("--comment", required=True)
    b.add_argument("--execute", action="store_true")
    b.add_argument("--confirm")
    ack = sub.add_parser("ack-alert", help="act on alert, e.g. acknowledge (R*)")
    ack.add_argument("id")
    ack.add_argument("--action", default="acknowledge", help="must be in the alert's allowedActions")
    ack.add_argument("--message", default="")
    ack.add_argument("--execute", action="store_true")
    ack.add_argument("--confirm")

    args = p.parse_args()
    cl = Client()

    if args.cmd == "whoami":
        cl.auth()
        out({"tenant_id": cl.tenant, "data_region": cl.region})
    elif args.cmd == "alerts":
        params = {"from": iso(parse_since(args.since)), "severity": args.severity}
        out(cl.paged_key("/common/v1/alerts", params, args.limit))
    elif args.cmd == "alert":
        out(cl.call("GET", f"/common/v1/alerts/{urllib.parse.quote(args.id)}"))
    elif args.cmd == "endpoints":
        params = {"hostnameContains": args.hostname, "view": "full"}
        if args.isolated:
            params["isolationStatus"] = "isolated"
        out(cl.paged_key("/endpoint/v1/endpoints", params, args.limit))
    elif args.cmd == "endpoint":
        out(cl.call("GET", f"/endpoint/v1/endpoints/{urllib.parse.quote(args.id)}"))
    elif args.cmd == "isolation-status":
        out(cl.call("GET", f"/endpoint/v1/endpoints/{urllib.parse.quote(args.id)}/isolation"))
    elif args.cmd in ("siem-events", "siem-alerts"):
        since = max(parse_since(args.since), int(time.time()) - 86400 + 60)
        path = "/siem/v1/events" if args.cmd == "siem-events" else "/siem/v1/alerts"
        items, params = [], {"from_date": since, "limit": 1000}
        while True:
            r = cl.call("GET", path, params)
            items.extend(r.get("items", []))
            if not r.get("has_more") or len(items) >= args.limit:
                break
            params = {"cursor": r.get("next_cursor"), "limit": 1000}
        out(items[:args.limit])
    elif args.cmd == "detections":
        body = {"from": iso(parse_since(args.since)), "to": iso(time.time())}
        if args.severity:
            body["severity"] = [int(v) for v in args.severity.split(",")]
        run = cl.run_and_wait("/detections/v1/queries/detections", body)
        items, page = [], 1
        while len(items) < args.limit:
            r = cl.call("GET", f"/detections/v1/queries/detections/{run['id']}/results",
                        {"page": page, "pageSize": 100})
            batch = r.get("items", [])
            items.extend(batch)
            if not batch or page >= ((r.get("pages") or {}).get("total") or page):
                break
            page += 1
        out(items[:args.limit])
    elif args.cmd == "xdr-query":
        run = cl.run_and_wait("/xdr-query/v1/queries/runs", {"adHocQuery": {"template": args.sql}})
        items, params = [], {"maxSize": args.limit}
        while True:
            r = cl.call("GET", f"/xdr-query/v1/queries/runs/{run['id']}/results", params)
            items.extend(r.get("items", []))
            nxt = (r.get("pages") or {}).get("nextKey")
            if not nxt or len(items) >= args.limit:
                break
            params["pageFromKey"] = nxt
        out({"run": run, "items": items[:args.limit]})
    elif args.cmd == "live-discover":
        body = {"adHocQuery": {"template": args.sql, "name": "agent ad hoc query"},
                "matchEndpoints": {"filters": [{"hostnameContains": args.hostname}]}}
        run = cl.run_and_wait("/live-discover/v1/queries/runs", body, poll=10)
        items, params = [], {"pageSize": min(args.limit, 1000), "pageTotal": "true"}
        while True:
            r = cl.call("GET", f"/live-discover/v1/queries/runs/{run['id']}/results", params)
            items.extend(r.get("items", []))
            nxt = (r.get("pages") or {}).get("nextKey")
            if not nxt or len(items) >= args.limit:
                break
            params["pageFromKey"] = nxt
        out({"run": run, "items": items[:args.limit]})
    elif args.cmd == "cases":
        out(cl.paged_key("/cases/v1/cases", {}, args.limit))
    elif args.cmd == "case":
        cid = urllib.parse.quote(args.id)
        out({"case": cl.call("GET", f"/cases/v1/cases/{cid}"),
             "detections": cl.call("GET", f"/cases/v1/cases/{cid}/detections")})
    elif args.cmd == "isolate":
        body = {"enabled": True, "ids": [args.id], "comment": args.comment}
        gate(args, args.id, {"method": "POST", "path": "/endpoint/v1/endpoints/isolation", "body": body})
        out(cl.call("POST", "/endpoint/v1/endpoints/isolation", body=body))
    elif args.cmd == "release":
        body = {"enabled": False, "comment": args.comment}
        path = f"/endpoint/v1/endpoints/{urllib.parse.quote(args.id)}/isolation"
        gate(args, args.id, {"method": "PATCH", "path": path, "body": body})
        out(cl.call("PATCH", path, body=body))
    elif args.cmd == "block-sha256":
        h = args.sha256.lower()
        if len(h) != 64 or any(ch not in "0123456789abcdef" for ch in h):
            die("not a SHA-256")
        body = {"type": "sha256", "properties": {"sha256": h}, "comment": args.comment}  # TODO-verify body
        gate(args, h, {"method": "POST", "path": "/endpoint/v1/settings/blocked-items", "body": body})
        out(cl.call("POST", "/endpoint/v1/settings/blocked-items", body=body))
    elif args.cmd == "ack-alert":
        body = {"action": args.action, "message": args.message}  # TODO-verify body
        path = f"/common/v1/alerts/{urllib.parse.quote(args.id)}/actions"
        gate(args, args.id, {"method": "POST", "path": path, "body": body})
        out(cl.call("POST", path, body=body))


if __name__ == "__main__":
    main()
