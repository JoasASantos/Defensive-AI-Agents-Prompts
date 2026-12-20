#!/usr/bin/env python3
"""okta_api.py - read-first Okta Management API helper for blue-team agents.

Status: NOT tested against a live tenant. Paths and scopes confirmed in the Okta OpenAPI spec
(https://github.com/okta/okta-management-openapi-spec) and https://developer.okta.com/docs/reference/system-log-query/

Environment:
  OKTA_ORG_URL        https://example.okta.com (required)
  OKTA_ACCESS_TOKEN   OAuth 2.0 bearer token (preferred), or
  OKTA_API_TOKEN      SSWS API token (from a Read-only Administrator account)
  For response actions, use a separate credential: OKTA_RESPONSE_ACCESS_TOKEN or OKTA_RESPONSE_API_TOKEN.

Scopes: read = okta.logs.read okta.users.read okta.roles.read [okta.userRisk.read]
        response (tier C) = okta.users.manage [okta.roles.manage]

Response actions only run with --execute AND --confirm <same target>; otherwise they print a dry run.
Standard library only. Output: JSON on stdout, errors on stderr, non-zero exit on failure.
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

UA = "defensive-ai-agents-okta/1.0"


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def parse_since(value):
    """'24h', '7d', '30m' or an ISO 8601 timestamp -> ISO 8601 UTC string."""
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
        return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return value


def auth_header(response=False):
    prefix = "OKTA_RESPONSE_" if response else "OKTA_"
    token = os.environ.get(prefix + "ACCESS_TOKEN")
    if token:
        return "Bearer " + token
    token = os.environ.get(prefix + "API_TOKEN")
    if token:
        return "SSWS " + token
    die(f"set {prefix}ACCESS_TOKEN or {prefix}API_TOKEN")


def base_url():
    url = os.environ.get("OKTA_ORG_URL", "").rstrip("/")
    if not url.startswith("https://"):
        die("set OKTA_ORG_URL to https://<org>.okta.com")
    return url


def request(method, url, response=False, retries=5):
    """Return (parsed_json_or_None, headers). Handles 429 using X-Rate-Limit-Reset."""
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, method=method, headers={
            "Authorization": auth_header(response), "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                body = resp.read()
                return (json.loads(body) if body else None), resp.headers
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                reset = e.headers.get("X-Rate-Limit-Reset")
                wait = max(1, int(reset) - int(time.time())) if reset and reset.isdigit() else 2 ** attempt
                print(f"rate limited, sleeping {min(wait, 60)}s", file=sys.stderr)
                time.sleep(min(wait, 60))
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


def next_link(headers):
    for part in headers.get_all("Link") or []:
        for link in part.split(","):
            m = re.search(r'<([^>]+)>;\s*rel="next"', link)
            if m:
                return m.group(1)
    return None


def paged(path, params, limit):
    url = base_url() + path + ("?" + urllib.parse.urlencode(params) if params else "")
    out = []
    while url and len(out) < limit:
        data, headers = request("GET", url)
        if not data:
            break
        out.extend(data if isinstance(data, list) else [data])
        url = next_link(headers)
    return out[:limit]


def get(path):
    return request("GET", base_url() + path)[0]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def q(value):
    return urllib.parse.quote(value, safe="")


ACTIONS = {
    "revoke-sessions": ("DELETE", "/api/v1/users/{id}/sessions?oauthTokens=true", "idp.revoke_sessions"),
    "suspend": ("POST", "/api/v1/users/{id}/lifecycle/suspend", "idp.disable_user"),
    "unsuspend": ("POST", "/api/v1/users/{id}/lifecycle/unsuspend", "idp.enable_user"),
    "reset-factors": ("POST", "/api/v1/users/{id}/lifecycle/reset_factors", "idp.reset_credentials"),
    "expire-password": ("POST", "/api/v1/users/{id}/lifecycle/expire_password", "idp.reset_credentials"),
}


def run_action(name, user_id, execute, confirm):
    method, path, capability = ACTIONS[name]
    path = path.format(id=q(user_id))
    plan = {"action": name, "capability": capability, "tier": "C", "method": method,
            "url": base_url() + path, "target": user_id}
    if not execute or confirm != user_id:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Re-run with --execute --confirm <same user id> after human approval."
        emit(plan)
        return
    data, _ = request(method, base_url() + path, response=True)
    plan.update({"dry_run": False, "executed_at": datetime.now(timezone.utc).isoformat(), "result": data or "ok"})
    emit(plan)


def main():
    p = argparse.ArgumentParser(description="Okta read-first API helper (JSON output).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("logs", help="System Log events (GET /api/v1/logs)")
    s.add_argument("--since", default="24h", help="24h, 7d or ISO 8601 (max 90 days back)")
    s.add_argument("--until", help="ISO 8601; omit for 'now'")
    s.add_argument("--filter", help='e.g. eventType eq "user.session.start"')
    s.add_argument("--q", help="keyword search")
    s.add_argument("--limit", type=int, default=1000, help="max events to return")

    s = sub.add_parser("users", help="search users (GET /api/v1/users)")
    s.add_argument("--search", help='e.g. profile.department eq "Finance"')
    s.add_argument("--q", help="prefix match on name/email")
    s.add_argument("--limit", type=int, default=200)

    for name, helptext in [("user", "get user by id or login"), ("groups", "user's groups"),
                           ("factors", "user's enrolled factors"), ("roles", "user's admin role assignments"),
                           ("risk", "user risk (Identity Threat Protection)")]:
        s = sub.add_parser(name, help=helptext)
        s.add_argument("user", help="Okta user id (00u...) or login")

    s = sub.add_parser("admins", help="users with admin role assignments")
    s.add_argument("--limit", type=int, default=500)

    for name in ACTIONS:
        s = sub.add_parser(name, help=f"tier C: {ACTIONS[name][2]} (dry run unless --execute --confirm)")
        s.add_argument("user", help="Okta user id (00u...)")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", help="must equal the user id")

    a = p.parse_args()

    if a.cmd == "logs":
        params = {"since": parse_since(a.since), "sortOrder": "ASCENDING", "limit": min(a.limit, 1000)}
        params["until"] = parse_since(a.until) if a.until else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        if a.filter:
            params["filter"] = a.filter
        if a.q:
            params["q"] = a.q
        emit(paged("/api/v1/logs", params, a.limit))
    elif a.cmd == "users":
        params = {"limit": min(a.limit, 200)}
        if a.search:
            params["search"] = a.search
        if a.q:
            params["q"] = a.q
        emit(paged("/api/v1/users", params, a.limit))
    elif a.cmd == "user":
        emit(get(f"/api/v1/users/{q(a.user)}"))
    elif a.cmd == "groups":
        emit(paged(f"/api/v1/users/{q(a.user)}/groups", {}, 10000))
    elif a.cmd == "factors":
        emit(get(f"/api/v1/users/{q(a.user)}/factors"))
    elif a.cmd == "roles":
        emit(get(f"/api/v1/users/{q(a.user)}/roles"))
    elif a.cmd == "risk":
        emit(get(f"/api/v1/users/{q(a.user)}/risk"))
    elif a.cmd == "admins":
        emit(paged("/api/v1/iam/assignees/users", {"limit": 200}, a.limit))
    elif a.cmd in ACTIONS:
        run_action(a.cmd, a.user, a.execute, a.confirm)


if __name__ == "__main__":
    main()
