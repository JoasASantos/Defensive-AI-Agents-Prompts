#!/usr/bin/env python3
"""Prisma Cloud CSPM read-mostly CLI for blue-team agents (Python 3 standard library only).

Status: NOT tested against a live tenant. Endpoints confirmed on pan.dev (checked 2026-12):
  POST /login, GET /auth_token/extend, GET /v2/alert, GET /alert/{id}, POST /search/config,
  POST /search/event, POST /search (network), POST /alert/dismiss, POST /alert/reopen,
  PATCH /alert/remediation/{id}
Docs: https://pan.dev/prisma-cloud/api/cspm/

Credentials (environment only):
  PRISMA_API_URL        e.g. https://api2.prismacloud.io (your stack)
  PRISMA_ACCESS_KEY_ID  access key ID of a service account
  PRISMA_SECRET_KEY     secret key
Required role: "Account Group Read Only" for read commands; a separate key with "Account Group Admin"
(and remediation rights on the cloud account) for dismiss / reopen / remediate.

Read-only by default. State-changing commands (dismiss, reopen, remediate) only print the request unless
--execute and --confirm <alert-id> (the first alert ID) are both given.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/prisma-cloud-cli"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class Client:
    def __init__(self):
        self.base = os.environ.get("PRISMA_API_URL", "").rstrip("/")
        self.key_id = os.environ.get("PRISMA_ACCESS_KEY_ID")
        self.secret = os.environ.get("PRISMA_SECRET_KEY")
        if not (self.base and self.key_id and self.secret):
            die("Set PRISMA_API_URL, PRISMA_ACCESS_KEY_ID and PRISMA_SECRET_KEY")
        if not self.base.startswith("https://"):
            die("PRISMA_API_URL must start with https://")
        self.token = None

    def login(self):
        body = {"username": self.key_id, "password": self.secret}
        data = self._raw("POST", "/login", body, auth=False)
        self.token = data.get("token")
        if not self.token:
            die("Login succeeded but no token returned")

    def _raw(self, method, path, body=None, params=None, auth=True):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        payload = json.dumps(body).encode() if body is not None else None
        for attempt in range(MAX_RETRIES):
            req = urllib.request.Request(url, data=payload, method=method)
            req.add_header("Content-Type", "application/json; charset=UTF-8")
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", UA)
            if auth:
                req.add_header("x-redlock-auth", self.token or "")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    wait = int(e.headers.get("Retry-After", 0) or 0) or min(2 ** attempt, 30)
                    print(json.dumps({"warning": f"HTTP {e.code}, retrying in {wait}s"}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                if e.code == 401 and auth and attempt == 0:
                    self.login()
                    continue
                detail = e.read().decode(errors="replace")[:500]
                die(f"HTTP {e.code} on {method} {path}: {detail}")
            except urllib.error.URLError as e:
                die(f"Network error on {method} {path}: {e.reason}")
        die(f"Gave up after {MAX_RETRIES} retries on {method} {path}")

    def call(self, method, path, body=None, params=None):
        if not self.token:
            self.login()
        return self._raw(method, path, body, params)


def parse_since(s):
    """'24h' / '7d' / '30m' / '2w' -> (amount, unit) for Prisma relative time ranges."""
    units = {"m": "minute", "h": "hour", "d": "day", "w": "week"}
    if not s or s[-1] not in units or not s[:-1].isdigit():
        die("--since must look like 30m, 24h, 7d or 2w")
    return int(s[:-1]), units[s[-1]]


def time_range(since):
    amount, unit = parse_since(since)
    return {"type": "relative", "value": {"unit": unit, "amount": amount}}


def cmd_alerts(c, a):
    amount, unit = parse_since(a.since)
    params = {"timeType": "relative", "timeAmount": amount, "timeUnit": unit,
              "detailed": str(a.detailed).lower(), "limit": min(a.limit, 10000)}
    if a.status:
        params["alert.status"] = a.status
    if a.severity:
        params["policy.severity"] = a.severity
    if a.policy_type:
        params["policy.type"] = a.policy_type
    if a.cloud_type:
        params["cloud.type"] = a.cloud_type
    if a.account:
        params["cloud.account"] = a.account
    if a.resource_id:
        params["resource.id"] = a.resource_id
    if a.policy_name:
        params["policy.name"] = a.policy_name
    items = []
    while True:
        data = c.call("GET", "/v2/alert", params=params)
        items.extend(data.get("items", []))
        token = data.get("nextPageToken")
        if not token or len(items) >= a.limit:
            break
        params["pageToken"] = token
    return {"count": len(items[: a.limit]), "items": items[: a.limit]}


def cmd_alert(c, a):
    return c.call("GET", f"/alert/{urllib.parse.quote(a.alert_id)}", params={"detailed": "true"})


def rql_search(c, path, a, extra=None):
    body = {"query": a.rql, "timeRange": time_range(a.since), "limit": a.limit}
    if extra:
        body.update(extra)
    return c.call("POST", path, body=body)


def cmd_config(c, a):
    return rql_search(c, "/search/config", a, {"withResourceJson": a.with_json})


def cmd_event(c, a):
    return rql_search(c, "/search/event", a)


def cmd_network(c, a):
    body = {"query": a.rql, "timeRange": time_range(a.since)}
    return c.call("POST", "/search", body=body)


def gated(a, method, path, body):
    plan = {"would_call": f"{method} {path}", "body": body}
    first = (a.alert_ids or [None])[0]
    if not a.execute or a.confirm != first:
        plan["executed"] = False
        plan["hint"] = f"Re-run with --execute --confirm {first} after human approval"
        return None, plan
    return True, plan


# NOTE: the shape of "filter.timeRange" in dismiss/reopen bodies is TODO-verify against pan.dev in your tenant.
def cmd_dismiss(c, a):
    body = {"alerts": a.alert_ids, "dismissalNote": a.note,
            "filter": {"timeRange": {"type": "to_now", "value": "epoch"}}}
    if a.snooze:
        amount, unit = parse_since(a.snooze)
        body["dismissalTimeRange"] = {"type": "relative", "value": {"amount": amount, "unit": unit},
                                      "relativeTimeType": "FORWARD"}
    ok, plan = gated(a, "POST", "/alert/dismiss", body)
    if not ok:
        return plan
    plan["response"] = c.call("POST", "/alert/dismiss", body=body)
    plan["executed"] = True
    return plan


def cmd_reopen(c, a):
    body = {"alerts": a.alert_ids, "filter": {"timeRange": {"type": "to_now", "value": "epoch"}}}
    ok, plan = gated(a, "POST", "/alert/reopen", body)
    if not ok:
        return plan
    plan["response"] = c.call("POST", "/alert/reopen", body=body)
    plan["executed"] = True
    return plan


def cmd_remediate(c, a):
    a.alert_ids = [a.alert_id]
    path = f"/alert/remediation/{urllib.parse.quote(a.alert_id)}"
    ok, plan = gated(a, "PATCH", path, None)
    plan["tier"] = "C"
    if not ok:
        return plan
    plan["response"] = c.call("PATCH", path)
    plan["executed"] = True
    return plan


def main():
    p = argparse.ArgumentParser(description="Prisma Cloud CSPM CLI (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="List alerts (GET /v2/alert)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)
    s.add_argument("--status", nargs="*", choices=["open", "dismissed", "snoozed", "resolved", "pending_resolution"],
                   default=["open"])
    s.add_argument("--severity", nargs="*", choices=["critical", "high", "medium", "low", "informational"])
    s.add_argument("--policy-type", nargs="*", choices=["config", "network", "audit_event"])
    s.add_argument("--cloud-type", nargs="*")
    s.add_argument("--account", nargs="*", help="cloud.account (account name)")
    s.add_argument("--resource-id", nargs="*")
    s.add_argument("--policy-name", nargs="*")
    s.add_argument("--detailed", action="store_true")
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("alert", help="Alert details (GET /alert/{id}?detailed=true)")
    s.add_argument("alert_id")
    s.set_defaults(fn=cmd_alert)

    for name, fn, hlp in (("config", cmd_config, "RQL config search (POST /search/config)"),
                          ("event", cmd_event, "RQL event search (POST /search/event)"),
                          ("network", cmd_network, "RQL network search (POST /search)")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("rql", help="RQL string, e.g. \"config from cloud.resource where cloud.type = 'aws'\"")
        s.add_argument("--since", default="24h")
        s.add_argument("--limit", type=int, default=100)
        if name == "config":
            s.add_argument("--with-json", action="store_true", help="include raw resource JSON")
        s.set_defaults(fn=fn)

    s = sub.add_parser("dismiss", help="R*: dismiss (or snooze) alerts. Gated.")
    s.add_argument("alert_ids", nargs="+")
    s.add_argument("--note", required=True, help="dismissal note with the case reference")
    s.add_argument("--snooze", help="snooze for e.g. 7d instead of dismissing")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm")
    s.set_defaults(fn=cmd_dismiss)

    s = sub.add_parser("reopen", help="R*: reopen alerts. Gated.")
    s.add_argument("alert_ids", nargs="+")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm")
    s.set_defaults(fn=cmd_reopen)

    s = sub.add_parser("remediate", help="Tier C: run the policy's CLI remediation. Gated.")
    s.add_argument("alert_id")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm")
    s.set_defaults(fn=cmd_remediate)

    a = p.parse_args()
    if getattr(a, "limit", 1) < 1:
        die("--limit must be >= 1")
    c = Client()
    out = a.fn(c, a)
    json.dump(out, sys.stdout, indent=2, default=str)
    print()


if __name__ == "__main__":
    main()
