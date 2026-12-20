#!/usr/bin/env python3
"""cyberark_api.py - small read-first CLI for the CyberArk PasswordVault REST API (Privilege Cloud / PAM).

Status: NOT tested against a live tenant. Endpoints confirmed in the official docs (docs.cyberark.com:
Get accounts, Get account details, Get users, Get active sessions, Terminate an active session,
Change credentials immediately, Activate user) and api-docs.cyberark.com/create-api-token, checked 2026-12.

Environment (Privilege Cloud):
  CYBERARK_IDENTITY_URL    https://<identity-tenant-id>.id.cyberark.cloud
  CYBERARK_CLIENT_ID       Identity service user (login name)   -- read-only service user by default
  CYBERARK_CLIENT_SECRET   its password
  CYBERARK_PVWA_URL        https://<subdomain>.privilegecloud.cyberark.cloud  (or https://<pvwa> self-hosted)
Environment (self-hosted, alternative):
  CYBERARK_SESSION_TOKEN   token from your PVWA logon (logon flow not implemented here, TODO-verify)
  CYBERARK_AUTH_SCHEME     "raw" (default when CYBERARK_SESSION_TOKEN is used) or "bearer"

Permissions needed per subcommand:
  accounts, account        List accounts on the Safe
  users                    Audit users (vault authorization)
  live-sessions            PSM monitoring (Auditors)
  Tier C (separate response service user):
  terminate-session        member of Terminating Live Sessions Users and Groups (PSMLiveSessionTerminators)
  change-credentials       Initiate CPM account management operations on the Safe

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Response actions print a dry run unless --execute and --confirm <target-id> are both given.
Standard library only.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def send(req):
    for attempt in range(MAX_RETRIES):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                if not raw:
                    return {"status": r.status}
                try:
                    return json.loads(raw)
                except ValueError:
                    return {"status": r.status, "body": raw.decode(errors="replace")[:2000]}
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


class Vault:
    def __init__(self):
        pvwa = os.environ.get("CYBERARK_PVWA_URL")
        if not pvwa:
            die("CYBERARK_PVWA_URL must be set")
        self.base = pvwa.rstrip("/") + "/PasswordVault/API"
        self.static = os.environ.get("CYBERARK_SESSION_TOKEN")
        self.scheme = os.environ.get("CYBERARK_AUTH_SCHEME", "raw" if self.static else "bearer")
        self.token, self.token_exp = None, 0
        if not self.static:
            self.idurl = os.environ.get("CYBERARK_IDENTITY_URL")
            self.cid = os.environ.get("CYBERARK_CLIENT_ID")
            self.secret = os.environ.get("CYBERARK_CLIENT_SECRET")
            if not (self.idurl and self.cid and self.secret):
                die("set CYBERARK_IDENTITY_URL, CYBERARK_CLIENT_ID, CYBERARK_CLIENT_SECRET (or CYBERARK_SESSION_TOKEN)")

    def _auth_header(self):
        if self.static:
            tok = self.static
        else:
            if not self.token or time.time() > self.token_exp - 60:
                data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.cid,
                                               "client_secret": self.secret}).encode()
                req = urllib.request.Request(self.idurl.rstrip("/") + "/oauth2/platformtoken", data=data,
                                             method="POST", headers={"User-Agent": UA,
                                             "Content-Type": "application/x-www-form-urlencoded"})
                body = send(req)
                self.token = body.get("access_token")
                self.token_exp = time.time() + int(body.get("expires_in", 900))
                if not self.token:
                    die("token request returned no access_token")
            tok = self.token
        return tok if self.scheme == "raw" else "Bearer " + tok

    def request(self, method, path, params=None, body=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        headers = {"Authorization": self._auth_header(), "User-Agent": UA, "Accept": "application/json"}
        data = None
        if method == "POST":
            data = json.dumps(body or {}).encode()
            headers["Content-Type"] = "application/json"
        return send(urllib.request.Request(url, data=data, method=method, headers=headers))

    def collect(self, path, params, limit, page_size=100):
        """offset/limit paging; flattens the first list found in the response."""
        items, offset = [], 0
        while len(items) < limit:
            p = dict(params)
            p.update({"offset": offset, "limit": min(page_size, limit - len(items))})
            page = self.request("GET", path, p)
            batch = page if isinstance(page, list) else next((v for v in page.values() if isinstance(v, list)), [])
            items.extend(batch)
            total = page.get("count", page.get("Total")) if isinstance(page, dict) else None
            if len(batch) < p["limit"] or (total is not None and len(items) >= int(total)):
                break
            offset += len(batch)
        return items[:limit]


def out(obj):
    print(json.dumps(obj, indent=2, default=str))


def gated(args, action, target, path, body=None):
    plan = {"action": action, "tier": "C", "method": "POST", "path": path, "body": body, "target": target}
    if not args.execute or args.confirm != target:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm %s after recorded human approval." % target)
        return out(plan)
    plan.update(dry_run=False, result=args.client.request("POST", path, body=body))
    out(plan)


def main():
    ap = argparse.ArgumentParser(description="CyberArk PasswordVault API helper (read-only by default)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("accounts", help="list/search privileged accounts")
    s.add_argument("--search", help="keywords (username, address, safe ...)")
    s.add_argument("--filter", help="e.g. \"safeName eq MySafe\" or \"modificationTime gte <epoch>\"")
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("account", help="account details")
    s.add_argument("account_id")
    s = sub.add_parser("users", help="vault users")
    s.add_argument("--search")
    s.add_argument("--filter", help="e.g. \"userType eq EPVUser\" or \"componentUser eq false\"")
    s = sub.add_parser("live-sessions", help="active PSM sessions")
    s.add_argument("--search")
    s.add_argument("--safe")
    s.add_argument("--from-time", help="epoch seconds")
    s.add_argument("--to-time", help="epoch seconds")
    s.add_argument("--limit", type=int, default=100)
    s = sub.add_parser("terminate-session", help="tier C: terminate an active PSM session")
    s.add_argument("session_guid")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the session GUID")
    s = sub.add_parser("change-credentials", help="tier C: CPM change credentials immediately")
    s.add_argument("account_id")
    s.add_argument("--group", action="store_true", help="change the whole account group")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", help="must equal the account ID")
    args = ap.parse_args()
    v = Vault()
    args.client = v

    if args.cmd == "accounts":
        out(v.collect("/Accounts", {"search": args.search, "filter": args.filter}, args.limit))
    elif args.cmd == "account":
        out(v.request("GET", "/Accounts/%s" % urllib.parse.quote(args.account_id)))
    elif args.cmd == "users":
        out(v.request("GET", "/Users", {"search": args.search, "filter": args.filter}))
    elif args.cmd == "live-sessions":
        out(v.request("GET", "/LiveSessions", {"Search": args.search, "Safe": args.safe, "FromTime": args.from_time,
                                                "ToTime": args.to_time, "Limit": args.limit}))
    elif args.cmd == "terminate-session":
        gated(args, "idp.revoke_sessions", args.session_guid,
              "/LiveSessions/%s/Terminate" % urllib.parse.quote(args.session_guid))
    elif args.cmd == "change-credentials":
        gated(args, "idp.reset_credentials", args.account_id,
              "/Accounts/%s/Change" % urllib.parse.quote(args.account_id), {"ChangeEntireGroup": bool(args.group)})


if __name__ == "__main__":
    main()
