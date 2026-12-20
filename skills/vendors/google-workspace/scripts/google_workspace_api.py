#!/usr/bin/env python3
"""google_workspace_api.py - read-first Google Workspace Admin SDK / Alert Center helper.

Status: NOT tested against a live tenant.
Docs: https://developers.google.com/workspace/admin/reports/v1/reference/activities/list
      https://developers.google.com/workspace/admin/directory/reference/rest/v1/users
      https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list

Environment:
  GWS_ACCESS_TOKEN           OAuth bearer token for the DWD read service account (impersonating an audit admin)
  GWS_RESPONSE_ACCESS_TOKEN  separate token for tier C actions
  GWS_CUSTOMER               customer id (default my_customer)
The standard library cannot sign RS256 JWTs, so mint the token outside this script.

Scopes: read = admin.reports.audit.readonly, admin.directory.user.readonly, apps.alerts,
               admin.directory.user.security (only for 'tokens')
        response (tier C) = admin.directory.user.security (sign-out, revoke-token), admin.directory.user (suspend)

Response actions run only with --execute AND --confirm <same user>; otherwise a dry run is printed.
Standard library only. JSON to stdout, errors to stderr, non-zero exit on failure.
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

ADMIN = "https://admin.googleapis.com"
ALERTS = "https://alertcenter.googleapis.com/v1beta1"
UA = "defensive-ai-agents-gws/1.0"


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def iso(value):
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, u = int(m.group(1)), m.group(2)
        d = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[u]
        return (datetime.now(timezone.utc) - d).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return value


def token(response=False):
    name = "GWS_RESPONSE_ACCESS_TOKEN" if response else "GWS_ACCESS_TOKEN"
    tok = os.environ.get(name)
    if not tok:
        die(f"set {name}")
    return tok


def call(method, url, body=None, response=False, retries=6):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + token(response), "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                raw = r.read()
                return json.loads(raw) if raw else {"status": r.status}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")
            limited = e.code == 429 or (e.code == 403 and "ateLimitExceeded" in detail) or e.code >= 500
            if limited and attempt < retries:
                wait = int(e.headers.get("Retry-After", "0") or 0) or min(2 ** attempt, 64)
                print(f"rate limited/transient ({e.code}), sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {detail[:500]}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


def paged(base, params, item_key, limit):
    out, params = [], dict(params)
    while len(out) < limit:
        page = call("GET", base + "?" + urllib.parse.urlencode(params))
        out.extend(page.get(item_key, []))
        nxt = page.get("nextPageToken")
        if not nxt:
            break
        params["pageToken"] = nxt
    return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def enc(v):
    return urllib.parse.quote(v, safe="@")


def action(name, target, execute, confirm, method, url, body=None, capability=""):
    plan = {"action": name, "capability": capability, "tier": "C", "method": method, "url": url,
            "body": body, "target": target}
    if not execute or confirm != target:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm <same user> after human approval.")
        return emit(plan)
    plan.update(dry_run=False, executed_at=datetime.now(timezone.utc).isoformat(),
                result=call(method, url, body=body, response=True))
    emit(plan)


def main():
    p = argparse.ArgumentParser(description="Google Workspace read-first admin helper (JSON output).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("activity", help="Reports API audit activity for one application")
    s.add_argument("app", help="login, admin, drive, gmail, token, saml, user_accounts, rules, groups, ...")
    s.add_argument("--user", default="all", help="user email or 'all'")
    s.add_argument("--event", help="eventName, e.g. login_failure")
    s.add_argument("--ip", help="actorIpAddress")
    s.add_argument("--filters", help="param==value,param<>value")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("alerts", help="Alert Center alerts")
    s.add_argument("--since", default="7d")
    s.add_argument("--filter", help='extra filter, e.g. type="Suspicious login"')
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("alert", help="one Alert Center alert")
    s.add_argument("alert_id")

    for name, h in [("user", "Directory user"), ("tokens", "OAuth tokens granted by the user")]:
        s = sub.add_parser(name, help=h)
        s.add_argument("user")
    s = sub.add_parser("admins", help="users with isAdmin=true")
    s.add_argument("--limit", type=int, default=1000)

    for name, h in [("sign-out", "sign out of all sessions"), ("suspend", "suspend account"),
                    ("unsuspend", "unsuspend account"), ("force-password-change", "changePasswordAtNextLogin"),
                    ("revoke-token", "revoke one OAuth grant (needs --client-id)")]:
        s = sub.add_parser(name, help="tier C: " + h)
        s.add_argument("user")
        s.add_argument("--client-id")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm")

    a = p.parse_args()
    customer = os.environ.get("GWS_CUSTOMER", "my_customer")
    users = f"{ADMIN}/admin/directory/v1/users"

    if a.cmd == "activity":
        params = {"startTime": iso(a.since), "maxResults": min(a.limit, 1000)}
        for k, v in (("endTime", iso(a.until) if a.until else None), ("eventName", a.event),
                     ("actorIpAddress", a.ip), ("filters", a.filters)):
            if v:
                params[k] = v
        base = f"{ADMIN}/admin/reports/v1/activity/users/{enc(a.user)}/applications/{enc(a.app)}"
        emit(paged(base, params, "items", a.limit))
    elif a.cmd == "alerts":
        f = f'createTime >= "{iso(a.since)}"' + (f" AND {a.filter}" if a.filter else "")
        params = {"filter": f, "orderBy": "createTime desc", "pageSize": min(a.limit, 1000)}
        if customer != "my_customer":
            params["customerId"] = customer
        emit(paged(f"{ALERTS}/alerts", params, "alerts", a.limit))
    elif a.cmd == "alert":
        emit(call("GET", f"{ALERTS}/alerts/{enc(a.alert_id)}"))
    elif a.cmd == "user":
        emit(call("GET", f"{users}/{enc(a.user)}?projection=full"))
    elif a.cmd == "tokens":
        emit(call("GET", f"{users}/{enc(a.user)}/tokens"))
    elif a.cmd == "admins":
        emit(paged(users, {"customer": customer, "query": "isAdmin=true", "maxResults": 500}, "users", a.limit))
    elif a.cmd == "sign-out":
        action(a.cmd, a.user, a.execute, a.confirm, "POST", f"{users}/{enc(a.user)}/signOut",
               capability="idp.revoke_sessions")
    elif a.cmd in ("suspend", "unsuspend"):
        action(a.cmd, a.user, a.execute, a.confirm, "PATCH", f"{users}/{enc(a.user)}",
               {"suspended": a.cmd == "suspend"},
               capability="idp.disable_user" if a.cmd == "suspend" else "idp.enable_user")
    elif a.cmd == "force-password-change":
        action(a.cmd, a.user, a.execute, a.confirm, "PATCH", f"{users}/{enc(a.user)}",
               {"changePasswordAtNextLogin": True}, capability="idp.reset_credentials")
    elif a.cmd == "revoke-token":
        if not a.client_id:
            die("--client-id is required (see 'tokens <user>')")
        action(a.cmd, a.user, a.execute, a.confirm, "DELETE",
               f"{users}/{enc(a.user)}/tokens/{enc(a.client_id)}", capability="idp.revoke_sessions")


if __name__ == "__main__":
    main()
