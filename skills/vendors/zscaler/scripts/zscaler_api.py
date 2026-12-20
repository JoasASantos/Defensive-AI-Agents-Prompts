#!/usr/bin/env python3
"""zscaler_api.py - read-first Zscaler OneAPI helper (ZIA, ZDX, ZPA) for blue-team agents.

Status: NOT tested against a live tenant. Paths copied from the official SDK
(https://github.com/zscaler/zscaler-sdk-python) and https://automate.zscaler.com/ (OneAPI).

Environment (OneAPI / ZIdentity client credentials):
  ZSCALER_VANITY_DOMAIN   vanity domain (token URL https://<vanity>.zslogin.net/oauth2/v1/token)
  ZSCALER_CLIENT_ID / ZSCALER_CLIENT_SECRET   read-only API client
  ZSCALER_CLOUD           optional, non-production cloud name -> https://api.<cloud>.zsapi.net
  ZSCALER_API_BASE        optional full override of the API base URL
  ZSCALER_CUSTOMER_ID     ZPA customer ID (zpa-segments only)
  Response actions use a separate client: ZSCALER_RESPONSE_CLIENT_ID / ZSCALER_RESPONSE_CLIENT_SECRET.

Roles: read = view-only ZIA/ZDX/ZPA admin roles on the API client.
       response (tier C) = ZIA role that can edit Advanced Threat Protection policy and activate changes.

Tier C actions (block-url, unblock-url) run only with --execute AND --confirm <same url>; otherwise dry run.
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
from datetime import datetime, timedelta, timezone

UA = "defensive-ai-agents-zscaler/1.0"
ZIA = "/zia/api/v1"


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def env(name, required=True):
    val = os.environ.get(name)
    if required and not val:
        die(f"missing environment variable {name}")
    return val


def api_base():
    if os.environ.get("ZSCALER_API_BASE"):
        return os.environ["ZSCALER_API_BASE"].rstrip("/")
    cloud = os.environ.get("ZSCALER_CLOUD")
    return f"https://api.{cloud}.zsapi.net" if cloud and cloud != "production" else "https://api.zsapi.net"


def get_token(response=False):
    prefix = "ZSCALER_RESPONSE_" if response else "ZSCALER_"
    vanity = env("ZSCALER_VANITY_DOMAIN")
    data = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": env(prefix + "CLIENT_ID"),
        "client_secret": env(prefix + "CLIENT_SECRET"),
        "audience": "https://api.zscaler.com",
    }).encode()
    req = urllib.request.Request(f"https://{vanity}.zslogin.net/oauth2/v1/token", data=data, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)["access_token"]
    except urllib.error.HTTPError as e:
        die(f"token request failed: HTTP {e.code}")
    except (urllib.error.URLError, KeyError, ValueError) as e:
        die(f"token request failed: {e}")


class Client:
    def __init__(self, response=False):
        self.base = api_base()
        self.token = get_token(response)

    def call(self, method, path, params=None, body=None, retries=5):
        url = self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, method=method, headers={
                "Authorization": f"Bearer {self.token}", "Accept": "application/json",
                "Content-Type": "application/json", "User-Agent": UA})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    raw = r.read()
                    ctype = r.headers.get("Content-Type", "")
                    if not raw:
                        return None
                    return json.loads(raw) if "json" in ctype or raw[:1] in (b"{", b"[") else raw.decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < retries:
                    wait = e.headers.get("x-ratelimit-reset") or e.headers.get("Retry-After") or str(2 ** attempt)
                    try:
                        wait = min(float(wait), 60.0)
                    except ValueError:
                        wait = 2 ** attempt
                    print(f"rate limited, sleeping {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode("utf-8", "replace")[:500]
                die(f"{method} {path}: HTTP {e.code} {detail}")
            except urllib.error.URLError as e:
                die(f"{method} {path}: {e}")
        die(f"{method} {path}: retries exhausted")

    def zia_pages(self, path, params=None, limit=1000, page_size=500):
        out, page = [], 1
        params = dict(params or {})
        while len(out) < limit:
            params.update({"page": page, "pageSize": page_size})
            items = self.call("GET", path, params) or []
            if not isinstance(items, list):
                return items
            out.extend(items)
            if len(items) < page_size:
                break
            page += 1
        return out[:limit]

    def zdx_pages(self, path, params, limit=500):
        out, offset = [], None
        while len(out) < limit:
            p = dict(params)
            if offset:
                p["offset"] = offset
            resp = self.call("GET", path, p) or {}
            if isinstance(resp, list):
                return resp[:limit]
            items = next((v for k, v in resp.items() if isinstance(v, list)), [])
            out.extend(items)
            offset = resp.get("next_offset")
            if not offset or not items:
                break
        return out[:limit]


def epoch_ms(since):
    m = re.fullmatch(r"(\d+)([mhd])", since)
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, u = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[u]
    now = datetime.now(timezone.utc)
    return int((now - delta).timestamp() * 1000), int(now.timestamp() * 1000)


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def gated(args, action, target, fn):
    plan = {"action": action, "target": target, "tier": "C", "requires_approval": True}
    if not args.execute or args.confirm != target:
        plan["dry_run"] = True
        plan["note"] = "re-run with --execute --confirm <target> after human approval"
        out(plan)
        return
    plan["result"] = fn()
    plan["dry_run"] = False
    out(plan)


def main():
    p = argparse.ArgumentParser(description="Zscaler OneAPI read-first helper")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="ZIA activation status")
    s = sub.add_parser("users", help="ZIA users"); s.add_argument("--search"); s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("user", help="ZIA user by id"); s.add_argument("id")
    sub.add_parser("url-categories", help="ZIA URL categories")
    s = sub.add_parser("url-lookup", help="classify URLs/domains (max 100 per call)"); s.add_argument("urls", nargs="+")
    s = sub.add_parser("firewall-rules", help="ZIA cloud firewall rules"); s.add_argument("--id")
    sub.add_parser("denylist", help="ATP malicious URL denylist")
    s = sub.add_parser("sandbox-report", help="sandbox report by MD5"); s.add_argument("md5")
    s.add_argument("--details", choices=["summary", "full"], default="summary")
    s = sub.add_parser("audit", help="ZIA admin audit log report (async CSV)"); s.add_argument("--since", default="24h")
    s = sub.add_parser("zdx-alerts", help="ZDX alerts"); s.add_argument("--since-hours", type=int, default=24)
    s.add_argument("--historical", action="store_true"); s.add_argument("--id"); s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("zdx-devices", help="ZDX devices"); s.add_argument("--email"); s.add_argument("--ip")
    s.add_argument("--id"); s.add_argument("--since-hours", type=int, default=24); s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("zpa-segments", help="ZPA application segments"); s.add_argument("--search")
    for name in ("block-url", "unblock-url"):
        s = sub.add_parser(name, help=f"tier C: {name} on the ATP malicious URL denylist, then activate")
        s.add_argument("url"); s.add_argument("--execute", action="store_true"); s.add_argument("--confirm")
        s.add_argument("--no-activate", action="store_true", help="leave the change pending")
    a = p.parse_args()

    if a.cmd in ("block-url", "unblock-url"):
        op = "ADD_TO_LIST" if a.cmd == "block-url" else "REMOVE_FROM_LIST"

        def do():
            c = Client(response=True)
            pending = c.call("GET", ZIA + "/status")
            r = c.call("POST", ZIA + "/security/advanced/blacklistUrls", {"action": op}, {"blacklistUrls": [a.url]})
            act = None if a.no_activate else c.call("POST", ZIA + "/status/activate")
            return {"status_before": pending, "change": r, "activation": act}
        gated(a, f"zia.{op.lower()}", a.url, do)
        return

    c = Client()
    if a.cmd == "status":
        out(c.call("GET", ZIA + "/status"))
    elif a.cmd == "users":
        out(c.zia_pages(ZIA + "/users", {"search": a.search}, a.limit))
    elif a.cmd == "user":
        out(c.call("GET", f"{ZIA}/users/{urllib.parse.quote(a.id)}"))
    elif a.cmd == "url-categories":
        out(c.call("GET", ZIA + "/urlCategories"))
    elif a.cmd == "url-lookup":
        res = []
        for i in range(0, len(a.urls), 100):
            if i:
                time.sleep(1)
            res.extend(c.call("POST", ZIA + "/urlLookup", body=a.urls[i:i + 100]) or [])
        out(res)
    elif a.cmd == "firewall-rules":
        path = ZIA + "/firewallFilteringRules" + (f"/{urllib.parse.quote(a.id)}" if a.id else "")
        out(c.call("GET", path))
    elif a.cmd == "denylist":
        out(c.call("GET", ZIA + "/security/advanced"))
    elif a.cmd == "sandbox-report":
        if not re.fullmatch(r"[0-9a-fA-F]{32}", a.md5):
            die("sandbox-report needs an MD5 hash")
        out(c.call("GET", f"{ZIA}/sandbox/report/{a.md5}", {"details": a.details}))
    elif a.cmd == "audit":
        start, end = epoch_ms(a.since)
        c.call("POST", ZIA + "/auditlogEntryReport", body={"startTime": start, "endTime": end})
        for _ in range(30):
            st = c.call("GET", ZIA + "/auditlogEntryReport") or {}
            if str(st.get("status", "")).upper() in ("COMPLETE", "COMPLETED"):
                break
            time.sleep(2)
        out({"status": st, "csv": c.call("GET", ZIA + "/auditlogEntryReport/download")})
    elif a.cmd == "zdx-alerts":
        if a.id:
            out(c.call("GET", f"/zdx/v1/alerts/{urllib.parse.quote(a.id)}"))
        else:
            path = "/zdx/v1/alerts/historical" if a.historical else "/zdx/v1/alerts/ongoing"
            out(c.zdx_pages(path, {"since": a.since_hours}, a.limit))
    elif a.cmd == "zdx-devices":
        if a.id:
            out(c.call("GET", f"/zdx/v1/devices/{urllib.parse.quote(a.id)}", {"since": a.since_hours}))
        else:
            out(c.zdx_pages("/zdx/v1/devices", {"since": a.since_hours, "emails": a.email, "private_ipv4": a.ip}, a.limit))
    elif a.cmd == "zpa-segments":
        cid = env("ZSCALER_CUSTOMER_ID")
        res, page = [], 1
        while True:
            r = c.call("GET", f"/zpa/mgmtconfig/v1/admin/customers/{cid}/application",
                       {"page": page, "pagesize": 500, "search": a.search}) or {}
            res.extend(r.get("list", []))
            if page >= int(r.get("totalPages", 1) or 1):
                break
            page += 1
        out(res)


if __name__ == "__main__":
    main()
