#!/usr/bin/env python3
"""Rapid7 InsightVM read-only CLI for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant or console. Endpoints from Rapid7's published OpenAPI specs
(checked 2026-12): https://help.rapid7.com/insightvm/en-us/api/integrations.html (v4 cloud) and
https://help.rapid7.com/insightvm/en-us/api/index.html (v3 console). See references/api.md.
Required rights: read-only InsightVM user (v4: Insight Platform API key with access to the needed sites; v3: console
user with view-asset-data privileges only). Read-only: never starts scans, tags, exceptions or deletions.

Environment:
  v4 cloud : RAPID7_API_KEY, RAPID7_REGION (us, us2, us3, eu, ca, au, ap, aps2, me1)
  v3 console: INSIGHTVM_CONSOLE_URL (https://host:3780), INSIGHTVM_CONSOLE_USER, INSIGHTVM_CONSOLE_PASSWORD

Examples:
  rapid7_insightvm_api.py assets --asset-criteria "last_scan_end > 2026-12-13T00:00:00Z" \
      --vuln-criteria "severity IN ['Critical', 'Severe']" --limit 200
  rapid7_insightvm_api.py asset <asset-id>
  rapid7_insightvm_api.py vulns --criteria "cvss_score >= 9" --limit 100
  rapid7_insightvm_api.py scans
  rapid7_insightvm_api.py console-search --ip 10.0.0.5
  rapid7_insightvm_api.py console-search --cve CVE-2026-12345 --limit 500
  rapid7_insightvm_api.py console-asset-vulns 42
  rapid7_insightvm_api.py console-vuln msft-cve-2026-12345
"""
import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 120
MAX_RETRIES = 6
UA = "defensive-ai-agents-rapid7-insightvm-cli/1.0"
REGIONS = ["us", "us2", "us3", "eu", "ca", "au", "ap", "aps2", "me1"]


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name):
    v = os.environ.get(name)
    if not v:
        die("set %s" % name)
    return v


def http(method, url, headers, body=None, insecure=False):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = dict(headers, **{"Accept": "application/json", "User-Agent": UA})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    ctx = ssl._create_unverified_context() if insecure else None
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code >= 500:
                ra = e.headers.get("Retry-After")
                delay = int(ra) if ra and ra.isdigit() else min(2 ** attempt * 2, 60)
                print("HTTP %s, retrying in %ss" % (e.code, delay), file=sys.stderr)
                time.sleep(delay)
                continue
            die("HTTP %s on %s %s: %s" % (e.code, method, url.split("?")[0], e.read().decode(errors="replace")[:500]))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)
    die("giving up after %d retries" % MAX_RETRIES)


# ---------- v4 cloud ----------
def v4_base():
    region = os.environ.get("RAPID7_REGION", "us")
    if region not in REGIONS:
        die("RAPID7_REGION must be one of %s" % ", ".join(REGIONS))
    return "https://%s.api.insight.rapid7.com/vm" % region, {"X-Api-Key": env("RAPID7_API_KEY")}


def v4_search(path, body, size, limit):
    base, h = v4_base()
    out, cursor = [], None
    while True:
        q = {"size": size}
        if cursor:
            q["cursor"] = cursor
        page = http("POST", "%s%s?%s" % (base, path, urllib.parse.urlencode(q)), h, body)
        data = page.get("data", [])
        out.extend(data)
        if limit and len(out) >= limit:
            return {"count": limit, "truncated": True, "data": out[:limit]}
        meta = page.get("metadata", {})
        new_cursor = meta.get("cursor")
        if not data or not new_cursor or new_cursor == cursor:
            return {"count": len(out), "truncated": False, "total": meta.get("totalResources"), "data": out}
        cursor = new_cursor


# ---------- v3 console ----------
def v3():
    base = env("INSIGHTVM_CONSOLE_URL").rstrip("/")
    cred = base64.b64encode(("%s:%s" % (env("INSIGHTVM_CONSOLE_USER"), env("INSIGHTVM_CONSOLE_PASSWORD"))).encode()).decode()
    return base, {"Authorization": "Basic " + cred}


def v3_paged(method, path, body, limit, insecure):
    base, h = v3()
    out, page = [], 0
    while True:
        url = "%s%s?%s" % (base, path, urllib.parse.urlencode({"page": page, "size": 500}))
        resp = http(method, url, h, body, insecure)
        res = resp.get("resources", [])
        out.extend(res)
        if limit and len(out) >= limit:
            return {"count": limit, "truncated": True, "resources": out[:limit]}
        total_pages = resp.get("page", {}).get("totalPages", 0)
        page += 1
        if not res or page >= total_pages:
            return {"count": len(out), "truncated": False, "resources": out}


def main():
    p = argparse.ArgumentParser(description="Rapid7 InsightVM read-only CLI (JSON to stdout)")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification for a self-signed console (lab only)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("assets", help="v4: search assets and their findings")
    s.add_argument("--asset-criteria", help="e.g. \"last_scan_end > 2026-12-13T00:00:00Z\"")
    s.add_argument("--vuln-criteria", help="e.g. \"severity IN ['Critical', 'Severe']\"")
    s.add_argument("--size", type=int, default=100)
    s.add_argument("--limit", type=int, default=500)
    g = sub.add_parser("asset", help="v4: get asset by id")
    g.add_argument("id")
    v = sub.add_parser("vulns", help="v4: search vulnerability definitions")
    v.add_argument("--criteria", required=True, help="e.g. \"cvss_score >= 9\"")
    v.add_argument("--size", type=int, default=100)
    v.add_argument("--limit", type=int, default=500)
    sub.add_parser("scans", help="v4: list scans")
    cs = sub.add_parser("console-search", help="v3: search assets on the console")
    cs.add_argument("--ip"); cs.add_argument("--hostname"); cs.add_argument("--cve")
    cs.add_argument("--filters-json", help="raw v3 filters array as JSON")
    cs.add_argument("--match", default="all", choices=["all", "any"])
    cs.add_argument("--limit", type=int, default=500)
    ca = sub.add_parser("console-asset-vulns", help="v3: vulnerabilities on an asset")
    ca.add_argument("id")
    ca.add_argument("--limit", type=int, default=2000)
    cv = sub.add_parser("console-vuln", help="v3: vulnerability definition (id like msft-cve-2026-12345)")
    cv.add_argument("id")
    a = p.parse_args()

    if a.cmd == "assets":
        body = {}
        if a.asset_criteria:
            body["asset"] = a.asset_criteria
        if a.vuln_criteria:
            body["vulnerability"] = a.vuln_criteria
        out = v4_search("/v4/integration/assets", body, a.size, a.limit)
    elif a.cmd == "asset":
        base, h = v4_base()
        out = http("GET", "%s/v4/integration/assets/%s" % (base, urllib.parse.quote(a.id, safe="")), h)
    elif a.cmd == "vulns":
        out = v4_search("/v4/integration/vulnerabilities", {"vulnerability": a.criteria}, a.size, a.limit)
    elif a.cmd == "scans":
        base, h = v4_base()
        out = http("GET", "%s/v4/integration/scan" % base, h)
    elif a.cmd == "console-search":
        if a.filters_json:
            filters = json.loads(a.filters_json)
        else:
            filters = []
            if a.ip:
                filters.append({"field": "ip-address", "operator": "is", "value": a.ip})
            if a.hostname:
                filters.append({"field": "host-name", "operator": "contains", "value": a.hostname})
            if a.cve:
                filters.append({"field": "cve", "operator": "is", "value": a.cve})
        if not filters:
            die("give --ip, --hostname, --cve or --filters-json")
        out = v3_paged("POST", "/api/3/assets/search", {"filters": filters, "match": a.match}, a.limit, a.insecure)
    elif a.cmd == "console-asset-vulns":
        out = v3_paged("GET", "/api/3/assets/%s/vulnerabilities" % int(a.id), None, a.limit, a.insecure)
    else:
        base, h = v3()
        out = http("GET", "%s/api/3/vulnerabilities/%s" % (base, urllib.parse.quote(a.id, safe="")), h, None, a.insecure)
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
