#!/usr/bin/env python3
"""Cisco Secure Endpoint (formerly AMP for Endpoints) API v1 CLI for blue-team agents (stdlib only).

Status: NOT tested against a live tenant (checked 2026-12).
Docs: https://developer.cisco.com/docs/secure-endpoint/ (v1 reference: Computer, Computer Activity, Event,
      File Lists, Isolation). Isolation calls also confirmed in Cisco TAC doc 222226
      (https://www.cisco.com/c/en/us/support/docs/security/secure-endpoint/222226-automate-start-stop-isolation-on-multipl.html).

Environment:
  SE_API_HOST   api.amp.cisco.com | api.eu.amp.cisco.com | api.apjc.amp.cisco.com
  SE_CLIENT_ID  3rd-party API client ID
  SE_API_KEY    API key (HTTP Basic auth client_id:api_key)

Scopes: create a READ-ONLY API credential for this script. Isolation and file-list changes need a
read/write credential: keep it in a separate environment and use only after approval.

Response actions (isolate, unisolate, scd-add) are dry-run unless BOTH --execute and --confirm <target> are given.
Output: JSON on stdout; errors on stderr; non-zero exit on failure.
"""
import argparse
import base64
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name, default=None):
    val = os.environ.get(name, default)
    if not val:
        die(f"missing environment variable {name}")
    return val


class Client:
    def __init__(self):
        host = env("SE_API_HOST", "api.amp.cisco.com").replace("https://", "").rstrip("/")
        self.base = f"https://{host}/v1"
        cred = f"{env('SE_CLIENT_ID')}:{env('SE_API_KEY')}".encode()
        self.auth = "Basic " + base64.b64encode(cred).decode()

    def call(self, method, url, body=None):
        if not url.startswith("https://"):
            url = self.base + url
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(MAX_RETRIES):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", self.auth)
            req.add_header("Accept", "application/json")
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {"status": resp.status}
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    wait = int(e.headers.get("Retry-After", 0) or 0)
                    reset = e.headers.get("X-RateLimit-Reset")  # header name TODO-verify
                    if not wait and reset and reset.isdigit():
                        wait = min(int(reset), 300)
                    wait = wait or 2 ** attempt
                    print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                die(f"HTTP {e.code} on {method} {url}: {e.read()[:500].decode(errors='replace')}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        die(f"giving up after {MAX_RETRIES} retries on {method} {url}")

    def paged(self, path, params, limit):
        """v1 list endpoints return data[] and metadata.links.next."""
        params = [(k, v) for k, v in params if v is not None]
        params.append(("limit", min(500, limit)))
        url = f"{path}?{urllib.parse.urlencode(params)}"
        out = []
        while url and len(out) < limit:
            res = self.call("GET", url)
            out.extend(res.get("data", []) or [])
            url = (res.get("metadata", {}).get("links", {}) or {}).get("next")
        return out[:limit]


def since_iso(since):
    n, unit = int(since[:-1]), since[-1]
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}.get(unit)
    if delta is None:
        die("--since must look like 30m, 24h or 7d")
    return (dt.datetime.now(dt.timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def cmd_computers(c, a):
    params = [("hostname[]", h) for h in (a.hostname or [])]
    params += [("internal_ip", a.internal_ip), ("external_ip", a.external_ip)]
    return c.paged("/computers", params, a.limit)


def cmd_computer(c, a):
    return c.call("GET", f"/computers/{a.guid}")


def cmd_trajectory(c, a):
    params = {"limit": a.limit}
    if a.q:
        params["q"] = a.q
    return c.call("GET", f"/computers/{a.guid}/trajectory?{urllib.parse.urlencode(params)}")


def cmd_activity(c, a):
    """Which computers have seen an IP, hostname, SHA-256, filename or URL (prevalence)."""
    return c.paged("/computers/activity", [("q", a.q)], a.limit)


def cmd_events(c, a):
    params = [("connector_guid[]", g) for g in (a.connector_guid or [])]
    params += [("event_type[]", t) for t in (a.event_type or [])]
    params += [("start_date", since_iso(a.since)), ("detection_sha256", a.sha256)]
    return c.paged("/events", params, a.limit)


def cmd_event_types(c, a):
    return c.call("GET", "/event_types")


def cmd_vulns(c, a):
    if a.guid:
        return c.call("GET", f"/computers/{a.guid}/vulnerabilities")
    return c.paged("/vulnerabilities", [], a.limit)


def cmd_isolation(c, a):
    return c.call("GET", f"/computers/{a.guid}/isolation")


def cmd_file_lists(c, a):
    kind = "simple_custom_detections" if a.kind == "scd" else "application_blocking"
    return c.paged(f"/file_lists/{kind}", [], a.limit)


def cmd_groups(c, a):
    return c.paged("/groups", [], a.limit)


def gated(c, a, target, description, method, path, body=None):
    plan = {"action": description, "target": target, "method": method, "path": "/v1" + path, "body": body}
    if not a.execute or a.confirm != target:
        plan["dry_run"] = True
        plan["note"] = f"re-run with --execute --confirm {target} after human approval (read/write credential)"
        return plan
    plan["dry_run"] = False
    plan["response"] = c.call(method, path, body)
    return plan


def cmd_isolate(c, a):
    # Optional body fields (comment, unlock_code) are TODO-verify; send none.
    plan = gated(c, a, a.guid, "tier C: start endpoint isolation", "PUT", f"/computers/{a.guid}/isolation")
    plan["pre_check"] = "run 'isolation <guid>' first; OPTIONS /v1/computers/{guid}/isolation tells if it is available"
    return plan


def cmd_unisolate(c, a):
    return gated(c, a, a.guid, "tier C: stop endpoint isolation", "DELETE", f"/computers/{a.guid}/isolation")


def cmd_scd_add(c, a):
    body = {"description": a.description}
    return gated(c, a, a.sha256, "tier C: add SHA-256 to simple custom detection list", "POST",
                 f"/file_lists/{a.list_guid}/files/{a.sha256}", body)


def main():
    p = argparse.ArgumentParser(description="Cisco Secure Endpoint API v1 helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("computers", help="list/search computers")
    s.add_argument("--hostname", action="append")
    s.add_argument("--internal-ip")
    s.add_argument("--external-ip")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_computers)

    s = sub.add_parser("computer", help="computer details by connector GUID")
    s.add_argument("guid")
    s.set_defaults(fn=cmd_computer)

    s = sub.add_parser("trajectory", help="device trajectory of a computer")
    s.add_argument("guid")
    s.add_argument("--q", help="filter: IP, SHA-256, filename or URL")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_trajectory)

    s = sub.add_parser("activity", help="computers that saw an IOC (q = IP, SHA-256, filename, URL)")
    s.add_argument("q")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_activity)

    s = sub.add_parser("events", help="events (detections, quarantines, isolation...)")
    s.add_argument("--connector-guid", action="append")
    s.add_argument("--event-type", action="append", help="numeric id from event-types")
    s.add_argument("--sha256", help="detection_sha256 filter")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_events)

    s = sub.add_parser("event-types", help="list event type ids")
    s.set_defaults(fn=cmd_event_types)

    s = sub.add_parser("vulns", help="vulnerable software (org-wide or one computer)")
    s.add_argument("--guid")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_vulns)

    s = sub.add_parser("isolation", help="isolation status of a computer")
    s.add_argument("guid")
    s.set_defaults(fn=cmd_isolation)

    s = sub.add_parser("file-lists", help="list file lists")
    s.add_argument("--kind", choices=["scd", "appblock"], default="scd")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_file_lists)

    s = sub.add_parser("groups", help="list groups")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_groups)

    for name, fn, h in (("isolate", cmd_isolate, "tier C: isolate a computer"),
                        ("unisolate", cmd_unisolate, "tier C: release isolation")):
        s = sub.add_parser(name, help=h)
        s.add_argument("guid")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm")
        s.set_defaults(fn=fn)

    s = sub.add_parser("scd-add", help="tier C: add a SHA-256 to a simple custom detection list")
    s.add_argument("list_guid")
    s.add_argument("sha256")
    s.add_argument("--description", default="Added by SOC after approved investigation")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm")
    s.set_defaults(fn=cmd_scd_add)

    a = p.parse_args()
    c = Client()
    print(json.dumps(a.fn(c, a), indent=2, default=str))


if __name__ == "__main__":
    main()
