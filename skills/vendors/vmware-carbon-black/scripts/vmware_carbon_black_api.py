#!/usr/bin/env python3
"""VMware Carbon Black Cloud read-mostly CLI for blue-team agents (Python 3 standard library only).

Status: NOT tested against a live tenant. Endpoints copied from the official docs (checked 2026-12):
  https://developer.carbonblack.com/reference/carbon-black-cloud/authentication/
  https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/alerts-api/
  https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/devices-api/
  https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/platform-search-api-processes/
  https://developer.carbonblack.com/reference/carbon-black-cloud/platform/latest/reputation-override-api/

Environment:
  CBC_URL         console hostname, e.g. https://defense.conferdeploy.net
  CBC_ORG_KEY     org key
  CBC_API_ID      API ID of a Custom access-level key
  CBC_API_SECRET  API secret key  (header is X-Auth-Token: SECRET/ID)

Required permissions (Custom access level):
  read : org.alerts READ, device READ, org.search.events CREATE+READ
  write: device.quarantine EXECUTE (quarantine), org.reputations CREATE (ban-hash)  <- use a separate key

Response actions (quarantine, ban-hash) are dry-run unless BOTH --execute and --confirm <target> are given.
Output: JSON on stdout; errors on stderr; non-zero exit on failure.
"""
import argparse
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request

MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name):
    val = os.environ.get(name)
    if not val:
        die(f"missing environment variable {name}")
    return val


class Client:
    def __init__(self):
        self.base = env("CBC_URL").rstrip("/")
        self.org = env("CBC_ORG_KEY")
        self.token = f"{env('CBC_API_SECRET')}/{env('CBC_API_ID')}"

    def call(self, method, path, body=None):
        url = self.base + path.replace("{org_key}", self.org)
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(MAX_RETRIES):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("X-Auth-Token", self.token)
            req.add_header("Content-Type", "application/json")
            req.add_header("Accept", "application/json")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {"status": resp.status}
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    wait = int(e.headers.get("Retry-After", 0) or 0) or 2 ** attempt
                    print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                die(f"HTTP {e.code} on {method} {path}: {e.read()[:500].decode(errors='replace')}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        die(f"giving up after {MAX_RETRIES} retries on {method} {path}")


def since_range(since):
    unit = since[-1]
    n = int(since[:-1])
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}.get(unit)
    if delta is None:
        die("--since must look like 30m, 24h or 7d")
    end = dt.datetime.now(dt.timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    return {"start": (end - delta).strftime(fmt), "end": end.strftime(fmt)}


def paged_search(c, path, body, limit, start_at=1, page=500):
    """Alert/device search pagination with start/rows."""
    out, start = [], start_at
    while len(out) < limit:
        b = dict(body, start=start, rows=min(page, limit - len(out)))
        res = c.call("POST", path, b)
        rows = res.get("results", [])
        out.extend(rows)
        if not rows or len(out) >= res.get("num_found", 0):
            break
        start += len(rows)
    return out[:limit]


def wait_job(c, path_results, timeout=180):
    """Poll an async investigate job until contacted == completed."""
    delay, waited = 0.5, 0.0
    while waited < timeout:
        res = c.call("GET", path_results + "?start=0&rows=0")
        if res.get("contacted", 0) == res.get("completed", -1):
            return
        time.sleep(delay)
        waited += delay
        delay = min(delay * 2, 10)
    die("search job timed out")


def cmd_alerts(c, a):
    body = {"time_range": since_range(a.since), "criteria": {},
            "sort": [{"field": "backend_timestamp", "order": "DESC"}]}
    if a.min_severity:
        body["criteria"]["minimum_severity"] = a.min_severity
    if a.device:
        body["criteria"]["device_name"] = [a.device]
    return paged_search(c, "/api/alerts/v7/orgs/{org_key}/alerts/_search", body, a.limit, start_at=1)


def cmd_alert(c, a):
    return c.call("GET", f"/api/alerts/v7/orgs/{{org_key}}/alerts/{a.id}")


def cmd_devices(c, a):
    body = {"criteria": {}}
    if a.query:
        body["query"] = a.query
    return paged_search(c, "/appservices/v6/orgs/{org_key}/devices/_search", body, a.limit, start_at=0)


def cmd_device(c, a):
    return c.call("GET", f"/appservices/v6/orgs/{{org_key}}/devices/{a.id}")


def process_search(c, query, since, limit, fields=None):
    body = {"query": query, "time_range": since_range(since), "rows": min(limit, 10000),
            "fields": fields or ["*"]}
    job = c.call("POST", "/api/investigate/v2/orgs/{org_key}/processes/search_jobs", body)
    job_id = job.get("job_id") or die(f"no job_id in response: {job}")
    rpath = f"/api/investigate/v2/orgs/{{org_key}}/processes/search_jobs/{job_id}/results"
    wait_job(c, rpath)
    out, start = [], 0
    while len(out) < limit:
        res = c.call("GET", f"{rpath}?start={start}&rows={min(100, limit - len(out))}")
        rows = res.get("results", [])
        out.extend(rows)
        if not rows or len(out) >= res.get("num_available", res.get("num_found", 0)):
            break
        start += len(rows)
    return out[:limit]


def cmd_processes(c, a):
    return process_search(c, a.query, a.since, a.limit)


def cmd_prevalence(c, a):
    rows = process_search(c, f"process_hash:{a.sha256}", a.since, a.limit,
                          ["device_id", "device_name", "process_name", "process_start_time"])
    devices = sorted({r.get("device_name") for r in rows if r.get("device_name")})
    return {"sha256": a.sha256, "window": a.since, "process_rows": len(rows),
            "distinct_devices": len(devices), "devices": devices, "truncated": len(rows) >= a.limit}


def cmd_tree(c, a):
    job = c.call("POST", "/api/investigate/v2/orgs/{org_key}/processes/summary_jobs",
                 {"process_guid": a.process_guid})
    job_id = job.get("job_id") or die(f"no job_id in response: {job}")
    rpath = f"/api/investigate/v2/orgs/{{org_key}}/processes/summary_jobs/{job_id}/results"
    wait_job(c, rpath)
    return c.call("GET", f"{rpath}?format=tree")


def cmd_events(c, a):
    body = {"query": a.query or "*", "rows": a.limit, "start": 0}
    for _ in range(30):
        res = c.call("POST", f"/api/investigate/v2/orgs/{{org_key}}/events/{a.process_guid}/_search", body)
        if res.get("processed_segments") == res.get("total_segments"):
            return res.get("results", res)
        time.sleep(2)
    die("event search did not complete (processed_segments != total_segments)")


def gated(a, target, description, method, path, body, c):
    plan = {"action": description, "target": target, "method": method, "path": path, "body": body}
    if not a.execute or a.confirm != target:
        plan["dry_run"] = True
        plan["note"] = f"re-run with --execute --confirm {target} after human approval"
        return plan
    plan["dry_run"] = False
    plan["response"] = c.call(method, path, body)
    return plan


def cmd_quarantine(c, a):
    toggle = "ON" if a.on else "OFF"
    body = {"action_type": "QUARANTINE", "device_id": [str(a.device_id)], "options": {"toggle": toggle}}
    return gated(a, str(a.device_id), f"tier C: network quarantine {toggle}", "POST",
                 "/appservices/v6/orgs/{org_key}/device_actions", body, c)


def cmd_ban_hash(c, a):
    body = {"description": a.description, "override_list": "BLACK_LIST", "override_type": "SHA256",
            "sha256_hash": a.sha256, "filename": a.filename or ""}
    return gated(a, a.sha256, "tier C: reputation override BLACK_LIST", "POST",
                 "/appservices/v6/orgs/{org_key}/reputations/overrides", body, c)


def main():
    p = argparse.ArgumentParser(description="Carbon Black Cloud API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="search alerts (v7)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--min-severity", type=int)
    s.add_argument("--device")
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("alert", help="get one alert by id")
    s.add_argument("id")
    s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("devices", help="search devices")
    s.add_argument("--query", help='e.g. "name:WS-0142" or free text')
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_devices)

    s = sub.add_parser("device", help="get one device by id")
    s.add_argument("id")
    s.set_defaults(fn=cmd_device)

    s = sub.add_parser("processes", help="Enterprise EDR process search (async job)")
    s.add_argument("query", help='e.g. "process_name:powershell.exe AND process_cmdline:enc"')
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_processes)

    s = sub.add_parser("prevalence", help="hosts that ran a SHA-256")
    s.add_argument("sha256")
    s.add_argument("--since", default="30d")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_prevalence)

    s = sub.add_parser("tree", help="process tree for a process_guid")
    s.add_argument("process_guid")
    s.set_defaults(fn=cmd_tree)

    s = sub.add_parser("events", help="events (netconn, filemod, regmod...) of a process_guid")
    s.add_argument("process_guid")
    s.add_argument("--query", help='e.g. "event_type:netconn"')
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_events)

    for name, fn, helptext in (("quarantine", cmd_quarantine, "tier C: network-isolate a device"),
                               ("ban-hash", cmd_ban_hash, "tier C: BLACK_LIST a SHA-256")):
        s = sub.add_parser(name, help=helptext)
        if name == "quarantine":
            s.add_argument("device_id")
            g = s.add_mutually_exclusive_group(required=True)
            g.add_argument("--on", action="store_true")
            g.add_argument("--off", action="store_true")
        else:
            s.add_argument("sha256")
            s.add_argument("--filename")
            s.add_argument("--description", default="Blocked by SOC after approved investigation")
        s.add_argument("--execute", action="store_true", help="actually perform the action")
        s.add_argument("--confirm", help="must equal the target (device id or sha256)")
        s.set_defaults(fn=fn)

    a = p.parse_args()
    c = Client()
    print(json.dumps(a.fn(c, a), indent=2, default=str))


if __name__ == "__main__":
    main()
