#!/usr/bin/env python3
"""Cisco Duo Admin API read-mostly CLI for blue-team agents.

Status: NOT tested against a live tenant. Signing follows the v5 (HMAC-SHA512) example in the docs.
Docs:   https://duo.com/docs/adminapi

Environment:
  DUO_IKEY       Admin API integration key
  DUO_SKEY       Admin API secret key (never printed)
  DUO_API_HOST   api-XXXXXXXX.duosecurity.com (exactly as in the Admin Panel)

Permissions (read app): "Grant read log", "Grant resource - Read".
Permissions (tier C, separate app): "Grant resource - Write".

Read-only by default. set-status / remove-phone / delete-bypass-code only print what they would do unless
--execute AND --confirm <target-id> are both given. This tool never creates bypass codes.
Output: JSON on stdout, errors on stderr, non-zero exit code on failure. Standard library only.
"""
import argparse
import base64
import email.utils
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def since_ms(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    sec = int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
    now = int(time.time() * 1000)
    return now - sec * 1000, now - 1   # mintime < maxtime


def q(s):
    return urllib.parse.quote(str(s), safe="~")


class Duo:
    def __init__(self):
        self.ikey = os.environ.get("DUO_IKEY")
        self.skey = os.environ.get("DUO_SKEY")
        self.host = (os.environ.get("DUO_API_HOST") or "").lower().replace("https://", "").strip("/")
        if not (self.ikey and self.skey and self.host):
            die("set DUO_IKEY, DUO_SKEY and DUO_API_HOST")

    def _sign(self, method, path, qs, body_bytes):
        now = email.utils.formatdate()
        body_hash = hashlib.sha512(body_bytes if method in ("POST", "PUT", "PATCH") else b"").hexdigest()
        hdr_hash = hashlib.sha512(b"").hexdigest()
        canon = "\n".join([now, method, self.host, path, qs, body_hash, hdr_hash])
        sig = hmac.new(self.skey.encode(), canon.encode(), hashlib.sha512).hexdigest()
        auth = base64.b64encode(("%s:%s" % (self.ikey, sig)).encode()).decode()
        return {"Date": now, "Authorization": "Basic " + auth}

    def call(self, method, path, params=None, body=None, attempt=0):
        # params: list of (key, value); repeated keys allowed (Duo OR filters)
        pairs = sorted((str(k), str(v)) for k, v in (params or []) if v is not None)
        qs = "&".join("%s=%s" % (q(k), q(v)) for k, v in pairs)
        body_bytes = json.dumps(body or {}, separators=(",", ":"), sort_keys=True).encode()
        headers = self._sign(method, path, qs, body_bytes)
        url = "https://%s%s" % (self.host, path) + ("?" + qs if qs else "")
        data = None
        if method in ("POST", "PUT", "PATCH"):
            data = body_bytes
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                out = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 6:
                wait = min(60, 2 ** (attempt + 1))
                print("429 rate limited, sleeping %ss" % wait, file=sys.stderr)
                time.sleep(wait)
                return self.call(method, path, params, body, attempt + 1)
            die("HTTP %s %s: %s" % (e.code, path, e.read().decode("utf-8", "replace")[:2000]))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)
        if out.get("stat") != "OK":
            die("Duo error: %s" % json.dumps(out)[:2000])
        return out

    def v1_list(self, path, params, limit, page_max):
        items, offset = [], 0
        while len(items) < limit:
            p = list(params) + [("limit", min(page_max, limit - len(items))), ("offset", offset)]
            out = self.call("GET", path, p)
            resp = out.get("response") or []
            if isinstance(resp, dict):   # e.g. trust monitor: {"events": [...]}
                resp = resp.get("events") or []
            items.extend(resp)
            nxt = (out.get("metadata") or {}).get("next_offset")
            if nxt is None and isinstance(out.get("response"), dict):
                nxt = (out["response"].get("metadata") or {}).get("next_offset")
            if not resp or nxt is None:
                break
            offset = nxt
        return items[:limit]

    def v2_logs(self, path, key, params, limit):
        items, nxt = [], None
        while len(items) < limit:
            p = list(params) + [("limit", min(1000, limit - len(items)))]
            if nxt:
                p.append(("next_offset", ",".join(str(x) for x in nxt)))
            resp = self.call("GET", path, p).get("response") or {}
            batch = resp.get(key) or []
            items.extend(batch)
            nxt = (resp.get("metadata") or {}).get("next_offset")
            if not batch or not nxt:
                break
        return items[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def gated(args, action, target, method, path, body=None):
    plan = {"action": action, "tier": "C", "method": method, "path": path, "body": body or {}}
    if not args.execute or args.confirm != target:
        plan.update(executed=False,
                    note="dry-run: re-run with --execute --confirm %s after human approval" % target)
        return emit(plan)
    plan.update(executed=True, result=Duo().call(method, path, None, body))
    emit(plan)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("auth-logs", help="GET /admin/v2/logs/authentication")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)
    for f in ("users", "applications", "results", "reasons", "factors", "event-types", "groups",
              "phone-numbers", "tokens", "assessment", "detections"):
        s.add_argument("--" + f, action="append", default=[])

    s = sub.add_parser("activity-logs", help="GET /admin/v2/logs/activity")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("admin-logs", help="GET /admin/v1/logs/administrator")
    s.add_argument("--since", default="7d")

    s = sub.add_parser("trust-monitor", help="GET /admin/v1/trust_monitor/events")
    s.add_argument("--since", default="7d")
    s.add_argument("--type", choices=["auth", "bypass_status_enabled", "device_registration"])
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("user", help="user by username (or email with --email) + phones + bypass code metadata")
    s.add_argument("name")
    s.add_argument("--email", action="store_true")

    s = sub.add_parser("users", help="GET /admin/v1/users (all)")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("bypass-codes", help="bypass code metadata (account-wide or one user)")
    s.add_argument("--user-id")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("endpoints", help="GET /admin/v1/endpoints")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("raw", help="signed GET on any documented path (read only)")
    s.add_argument("path")
    s.add_argument("--param", action="append", default=[], help="key=value, repeatable")

    s = sub.add_parser("set-status", help="tier C: POST /admin/v1/users/{id} status")
    s.add_argument("user_id")
    s.add_argument("status", choices=["locked out", "disabled", "active"])
    s = sub.add_parser("remove-phone", help="tier C: DELETE /admin/v1/users/{id}/phones/{phone_id}")
    s.add_argument("user_id")
    s.add_argument("phone_id")
    s = sub.add_parser("delete-bypass-code", help="tier C: DELETE /admin/v1/bypass_codes/{id}")
    s.add_argument("bypass_code_id")
    for name in ("set-status", "remove-phone", "delete-bypass-code"):
        sp = sub.choices[name]
        sp.add_argument("--execute", action="store_true")
        sp.add_argument("--confirm", default="")

    a = ap.parse_args()

    if a.cmd == "set-status":
        action = "idp.enable_user" if a.status == "active" else "idp.disable_user"
        return gated(a, action, a.user_id, "POST", "/admin/v1/users/" + q(a.user_id), {"status": a.status})
    if a.cmd == "remove-phone":
        return gated(a, "idp.reset_credentials", a.phone_id, "DELETE",
                     "/admin/v1/users/%s/phones/%s" % (q(a.user_id), q(a.phone_id)))
    if a.cmd == "delete-bypass-code":
        return gated(a, "idp.reset_credentials", a.bypass_code_id, "DELETE",
                     "/admin/v1/bypass_codes/" + q(a.bypass_code_id))

    d = Duo()
    if a.cmd == "auth-logs":
        mn, mx = since_ms(a.since)
        p = [("mintime", mn), ("maxtime", mx)]
        for f in ("users", "applications", "results", "reasons", "factors", "event_types", "groups",
                  "phone_numbers", "tokens", "assessment", "detections"):
            p += [(f, v) for v in getattr(a, f)]
        emit(d.v2_logs("/admin/v2/logs/authentication", "authlogs", p, a.limit))
    elif a.cmd == "activity-logs":
        mn, mx = since_ms(a.since)
        emit(d.v2_logs("/admin/v2/logs/activity", "items", [("mintime", mn), ("maxtime", mx)], a.limit))
    elif a.cmd == "admin-logs":
        mn, _ = since_ms(a.since)
        emit(d.call("GET", "/admin/v1/logs/administrator", [("mintime", mn // 1000)]).get("response"))
    elif a.cmd == "trust-monitor":
        mn, mx = since_ms(a.since)
        emit(d.v1_list("/admin/v1/trust_monitor/events",
                       [("mintime", mn), ("maxtime", mx), ("type", a.type)], a.limit, 200))
    elif a.cmd == "user":
        key = "email" if a.email else "username"
        users = d.call("GET", "/admin/v1/users", [(key, a.name)]).get("response") or []
        for u in users:
            uid = u.get("user_id")
            u["_bypass_codes"] = d.v1_list("/admin/v1/users/%s/bypass_codes" % q(uid), [], 500, 500)
        emit(users)
    elif a.cmd == "users":
        emit(d.v1_list("/admin/v1/users", [], a.limit, 300))
    elif a.cmd == "bypass-codes":
        path = "/admin/v1/users/%s/bypass_codes" % q(a.user_id) if a.user_id else "/admin/v1/bypass_codes"
        emit(d.v1_list(path, [], a.limit, 500))
    elif a.cmd == "endpoints":
        emit(d.v1_list("/admin/v1/endpoints", [], a.limit, 500))
    elif a.cmd == "raw":
        if not a.path.startswith("/admin/") and not a.path.startswith("/accounts/"):
            die("path must start with /admin/ or /accounts/")
        params = [tuple(x.split("=", 1)) for x in a.param if "=" in x]
        emit(d.call("GET", a.path, params))


if __name__ == "__main__":
    main()
