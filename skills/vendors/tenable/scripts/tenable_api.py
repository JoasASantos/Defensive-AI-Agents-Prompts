#!/usr/bin/env python3
"""Tenable Vulnerability Management read-only CLI for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant. Endpoints confirmed on https://developer.tenable.com/reference
(checked 2026-12); see references/api.md.
Required permissions: an API user with View permission on the assets in scope (no admin). Read-only:
this script never launches scans or changes tags.

Environment:
  TENABLE_ACCESS_KEY, TENABLE_SECRET_KEY   API key pair of a dedicated read-only user
  TENABLE_URL                              optional, default https://cloud.tenable.com

Examples:
  tenable_api.py vulns --since 7d --severity critical high --limit 500
  tenable_api.py vulns --state FIXED --since 30d --plugin-family "Windows : Microsoft Bulletins"
  tenable_api.py assets --limit 200
  tenable_api.py asset 5b0f0b5e-0000-0000-0000-000000000000
  tenable_api.py plugin 19506
  tenable_api.py scans --since 24h
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

TIMEOUT = 60
MAX_RETRIES = 6


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def parse_since(value):
    """'24h', '7d', '30m' or a Unix timestamp -> Unix seconds."""
    if value is None:
        return None
    if value.isdigit():
        return int(value)
    m = re.fullmatch(r"(\d+)([mhd])", value)
    if not m:
        die("--since must look like 30m, 24h, 7d or a Unix timestamp")
    mult = {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return int(time.time()) - int(m.group(1)) * mult


class Tenable:
    def __init__(self):
        ak = os.environ.get("TENABLE_ACCESS_KEY")
        sk = os.environ.get("TENABLE_SECRET_KEY")
        if not ak or not sk:
            die("set TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY")
        self.base = os.environ.get("TENABLE_URL", "https://cloud.tenable.com").rstrip("/")
        self.headers = {
            "X-ApiKeys": "accessKey=%s;secretKey=%s" % (ak, sk),
            "Accept": "application/json",
            "User-Agent": "defensive-ai-agents-tenable-cli/1.0",
        }

    def request(self, method, path, body=None, params=None):
        url = self.base + path
        if params:
            from urllib.parse import urlencode
            url += "?" + urlencode({k: v for k, v in params.items() if v is not None})
        data = None
        headers = dict(self.headers)
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        for attempt in range(MAX_RETRIES):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    raw = resp.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    wait = e.headers.get("retry-after")
                    delay = int(wait) if wait and wait.isdigit() else min(2 ** attempt * 2, 60)
                    print("HTTP %s, retrying in %ss" % (e.code, delay), file=sys.stderr)
                    time.sleep(delay)
                    continue
                detail = e.read().decode(errors="replace")[:500]
                die("HTTP %s on %s %s: %s" % (e.code, method, path, detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
        die("giving up after %d retries on %s" % (MAX_RETRIES, path))


def cmd_vulns(t, a):
    filters = {}
    if a.severity:
        filters["severity"] = a.severity
    if a.state:
        filters["state"] = a.state
    since = parse_since(a.since)
    if since:
        filters["since"] = since
    if a.plugin_family:
        filters["plugin_family"] = a.plugin_family
    body = {"num_assets": a.num_assets, "filters": filters}
    job = t.request("POST", "/vulns/export", body)
    uuid = job.get("export_uuid")
    if not uuid:
        die("no export_uuid in response: %s" % job)
    print("export %s requested" % uuid, file=sys.stderr)
    seen, results = set(), []
    deadline = time.time() + a.timeout
    while True:
        st = t.request("GET", "/vulns/export/%s/status" % uuid)
        for chunk in st.get("chunks_available", []):
            if chunk in seen:
                continue
            seen.add(chunk)
            rows = t.request("GET", "/vulns/export/%s/chunks/%s" % (uuid, chunk))
            results.extend(rows if isinstance(rows, list) else [rows])
            if a.limit and len(results) >= a.limit:
                return {"export_uuid": uuid, "truncated": True, "count": a.limit, "findings": results[: a.limit]}
        status = st.get("status")
        if status in ("FINISHED", "CANCELLED", "ERROR"):
            return {"export_uuid": uuid, "status": status, "count": len(results), "findings": results}
        if time.time() > deadline:
            return {"export_uuid": uuid, "status": status, "timed_out": True, "count": len(results), "findings": results}
        time.sleep(5)


def cmd_assets(t, a):
    data = t.request("GET", "/assets")
    assets = data.get("assets", data if isinstance(data, list) else [])
    if a.limit:
        assets = assets[: a.limit]
    return {"count": len(assets), "total": data.get("total") if isinstance(data, dict) else None, "assets": assets}


def main():
    p = argparse.ArgumentParser(description="Tenable VM read-only CLI (JSON to stdout)")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("vulns", help="export vulnerability findings")
    v.add_argument("--since", help="30m|24h|7d|unix ts (filters.since)")
    v.add_argument("--severity", nargs="+", choices=["info", "low", "medium", "high", "critical"])
    v.add_argument("--state", nargs="+", choices=["OPEN", "REOPENED", "FIXED"])
    v.add_argument("--plugin-family", nargs="+")
    v.add_argument("--num-assets", type=int, default=500, help="assets per chunk (50-5000)")
    v.add_argument("--limit", type=int, default=1000, help="stop after N findings (0 = all)")
    v.add_argument("--timeout", type=int, default=900, help="seconds to wait for the export")
    s = sub.add_parser("assets", help="list assets (max 5000 per call)")
    s.add_argument("--limit", type=int, default=500)
    g = sub.add_parser("asset", help="asset details")
    g.add_argument("uuid")
    pl = sub.add_parser("plugin", help="plugin details (VPR, CVSS, CVEs)")
    pl.add_argument("id", type=int)
    sc = sub.add_parser("scans", help="list scans")
    sc.add_argument("--since", help="scans started since (30m|24h|7d|unix ts)")
    a = p.parse_args()
    t = Tenable()
    if a.cmd == "vulns":
        out = cmd_vulns(t, a)
    elif a.cmd == "assets":
        out = cmd_assets(t, a)
    elif a.cmd == "asset":
        out = t.request("GET", "/assets/%s" % a.uuid)
    elif a.cmd == "plugin":
        out = t.request("GET", "/plugins/plugin/%d" % a.id)
    else:
        out = t.request("GET", "/scans", params={"started_from": parse_since(a.since)})
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
