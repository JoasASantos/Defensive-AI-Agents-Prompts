#!/usr/bin/env python3
"""ping_identity_api.py - small read-first CLI for the PingOne Platform API.

Status: NOT tested against a live tenant. Endpoints confirmed in the official PingOne API docs
(https://developer.pingidentity.com/pingone-api/), checked 2026-12.

Environment:
  PINGONE_ENV_ID          environment to query (users, activities ...)
  PINGONE_CLIENT_ID       worker application (client credentials). Use a read-only worker by default.
  PINGONE_CLIENT_SECRET
  PINGONE_AUTH_ENV_ID     optional: environment that holds the worker app (default PINGONE_ENV_ID)
  PINGONE_TLD             optional: com (default) | ca | eu | com.au | sg | asia

Permissions needed per subcommand (PingOne permission IDs):
  users, user            dir:read:user
  activities             audit_reporting:read:activity  (Audit API rate group: 10 req/s)
  sessions               authn:read:sessions
  devices                MFA device read (Identity Data Read Only role)
  groups                 dir:read:groupMembership
  roles                  permissions:read:userRoleAssignments
  Tier C (separate response worker app):
  disable-user, enable-user   user enabled update
  force-password-change       dir:forceChange:userPassword
  revoke-session              session delete

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Response actions print a dry run unless --execute and --confirm <userID> are both given.
Standard library only.
"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def parse_since(value):
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if not m:
        return value  # assume ISO 8601
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


class PingOne:
    def __init__(self):
        self.env = os.environ.get("PINGONE_ENV_ID")
        self.cid = os.environ.get("PINGONE_CLIENT_ID")
        self.secret = os.environ.get("PINGONE_CLIENT_SECRET")
        if not (self.env and self.cid and self.secret):
            die("PINGONE_ENV_ID, PINGONE_CLIENT_ID and PINGONE_CLIENT_SECRET must be set")
        self.auth_env = os.environ.get("PINGONE_AUTH_ENV_ID", self.env)
        tld = os.environ.get("PINGONE_TLD", "com")
        self.api = "https://api.pingone.%s/v1/environments/%s" % (tld, self.env)
        self.token_url = "https://auth.pingone.%s/%s/as/token" % (tld, self.auth_env)
        self.token = None
        self.token_exp = 0

    def _auth(self):
        if self.token and time.time() < self.token_exp - 60:
            return
        basic = base64.b64encode(("%s:%s" % (self.cid, self.secret)).encode()).decode()
        req = urllib.request.Request(
            self.token_url, data=b"grant_type=client_credentials", method="POST",
            headers={"Authorization": "Basic " + basic, "User-Agent": UA,
                     "Content-Type": "application/x-www-form-urlencoded"})
        body = self._send(req, auth=False)
        self.token = body.get("access_token")
        self.token_exp = time.time() + int(body.get("expires_in", 3600))
        if not self.token:
            die("token request returned no access_token")

    def _send(self, req, auth=True):
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else {"status": r.status}
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    wait = int(e.headers.get("Retry-After", 0) or 0) or 2 ** attempt
                    print(json.dumps({"warning": "HTTP %d, retrying in %ds" % (e.code, wait)}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode(errors="replace")[:500]
                die("HTTP %d on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
            except urllib.error.URLError as e:
                die("connection error: %s" % e.reason)
        die("giving up after %d retries" % MAX_RETRIES)

    def request(self, method, path_or_url, params=None, body=None, content_type="application/json"):
        self._auth()
        url = path_or_url if path_or_url.startswith("https://") else self.api + path_or_url
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = None
        headers = {"Authorization": "Bearer " + self.token, "User-Agent": UA, "Accept": "application/json"}
        if body is not None or method in ("POST", "PUT"):
            data = json.dumps(body).encode() if body is not None else b""
            headers["Content-Type"] = content_type
        return self._send(urllib.request.Request(url, data=data, method=method, headers=headers))

    def collect(self, path, params=None, limit=1000):
        """Follow _links.next.href (cursor pagination) and flatten the first _embedded list."""
        items, url, first = [], path, True
        while url and len(items) < limit:
            page = self.request("GET", url, params if first else None)
            first = False
            emb = page.get("_embedded", {})
            batch = next((v for v in emb.values() if isinstance(v, list)), [])
            items.extend(batch)
            url = page.get("_links", {}).get("next", {}).get("href")
            if not batch:
                break
        return items[:limit]


def resolve_user(p, ident):
    if re.fullmatch(r"[0-9a-fA-F-]{36}", ident):
        return p.request("GET", "/users/" + ident)
    users = p.collect("/users", {"filter": 'username eq "%s"' % ident.replace('"', ""), "limit": 2}, 2)
    if not users:
        users = p.collect("/users", {"filter": 'email eq "%s"' % ident.replace('"', ""), "limit": 2}, 2)
    if not users:
        die("user not found: %s" % ident)
    return users[0]


def out(obj):
    print(json.dumps(obj, indent=2, default=str))


def gated(args, action, target, method, path, body=None, ctype="application/json"):
    plan = {"action": action, "tier": "C", "method": method, "path": path, "body": body, "target": target}
    if not args.execute or args.confirm != target:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Re-run with --execute --confirm %s after recorded human approval." % target
        out(plan)
        return
    res = args.client.request(method, path, body=body, content_type=ctype)
    plan["dry_run"] = False
    plan["result"] = res
    out(plan)


def main():
    ap = argparse.ArgumentParser(description="PingOne Platform API helper (read-only by default)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("users", help="list users with an optional SCIM filter")
    s.add_argument("--filter", help='SCIM filter, e.g. username sw "adm"')
    s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("user", help="get one user by ID, username or email")
    s.add_argument("ident")
    s = sub.add_parser("activities", help="audit activities (sign-ons, admin changes)")
    s.add_argument("--since", default="24h", help="24h, 7d, or ISO 8601")
    s.add_argument("--until", help="ISO 8601, default now")
    s.add_argument("--user", help="filter actors.user.name (username) or actors.user.id (UUID)")
    s.add_argument("--action-type", action="append", help="action.type value; repeatable (OR)")
    s.add_argument("--resource-id", help="resources.id")
    s.add_argument("--limit", type=int, default=1000)
    for name in ("sessions", "devices", "groups", "roles"):
        s = sub.add_parser(name, help="%s of a user" % name)
        s.add_argument("ident", help="user ID, username or email")
    for name in ("disable-user", "enable-user", "force-password-change"):
        s = sub.add_parser(name, help="tier C: %s" % name)
        s.add_argument("ident")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", help="must equal the resolved user ID")
    s = sub.add_parser("revoke-session", help="tier C: delete one session of a user")
    s.add_argument("ident")
    s.add_argument("session_id")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the resolved user ID")
    args = ap.parse_args()
    p = PingOne()
    args.client = p

    if args.cmd == "users":
        params = {"limit": min(args.limit, 200)}
        if args.filter:
            params["filter"] = args.filter
        out(p.collect("/users", params, args.limit))
    elif args.cmd == "user":
        out(resolve_user(p, args.ident))
    elif args.cmd == "activities":
        since = parse_since(args.since)
        until = args.until or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        f = ['recordedAt gt "%s"' % since, 'recordedAt lt "%s"' % until]
        if args.user:
            attr = "actors.user.id" if re.fullmatch(r"[0-9a-fA-F-]{36}", args.user) else "actors.user.name"
            f.append('%s eq "%s"' % (attr, args.user.replace('"', "")))
        if args.action_type:
            f.append("(" + " or ".join('action.type eq "%s"' % a for a in args.action_type) + ")")
        if args.resource_id:
            f.append('resources.id eq "%s"' % args.resource_id)
        out(p.collect("/activities", {"filter": " and ".join(f)}, args.limit))
    elif args.cmd in ("sessions", "devices", "groups", "roles"):
        uid = resolve_user(p, args.ident)["id"]
        path = {"sessions": "/users/%s/sessions", "devices": "/users/%s/devices",
                "groups": "/users/%s/memberOfGroups", "roles": "/users/%s/roleAssignments"}[args.cmd] % uid
        params = {"expand": "group", "limit": 100} if args.cmd == "groups" else None
        out(p.collect(path, params))
    else:
        uid = resolve_user(p, args.ident)["id"]
        if args.cmd == "disable-user":
            gated(args, "idp.disable_user", uid, "PUT", "/users/%s/enabled" % uid, {"enabled": False})
        elif args.cmd == "enable-user":
            gated(args, "idp.enable_user", uid, "PUT", "/users/%s/enabled" % uid, {"enabled": True})
        elif args.cmd == "force-password-change":
            gated(args, "idp.reset_credentials", uid, "POST", "/users/%s/password" % uid, None,
                  "application/vnd.pingidentity.password.forceChange")
        elif args.cmd == "revoke-session":
            gated(args, "idp.revoke_sessions", uid, "DELETE",
                  "/users/%s/sessions/%s" % (uid, args.session_id))


if __name__ == "__main__":
    main()
