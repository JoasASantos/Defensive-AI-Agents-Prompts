#!/usr/bin/env python3
"""GreyNoise API v3 read-only CLI for blue-team agents.

Status: not tested against a live tenant. Standard library only.
Auth: env GREYNOISE_API_KEY (header "key"). Optional GREYNOISE_API_BASE (default https://api.greynoise.io).
Required entitlement: Enterprise API key for /v3/ip and /v3/gnql; the `community` subcommand works with a free key.
Docs: https://docs.greynoise.io/docs/using-the-greynoise-api
      https://docs.greynoise.io/reference/gnqlv3query
Endpoints marked TODO-verify in references/api.md (gnql/stats, noise timeline) follow the v2->v3 migration matrix.
Read-only: this script never changes GreyNoise state.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("GREYNOISE_API_BASE", "https://api.greynoise.io").rstrip("/")


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def request(method, path, params=None, body=None, retries=5):
    key = os.environ.get("GREYNOISE_API_KEY")
    if not key:
        die("GREYNOISE_API_KEY is not set")
    url = BASE + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    data = json.dumps(body).encode() if body is not None else None
    headers = {"key": key, "Accept": "application/json", "User-Agent": "defensive-ai-agents/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    delay = 2
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8", "replace")
                out = json.loads(raw) if raw.strip() else {}
                if resp.status == 206 and isinstance(out, dict):
                    out.setdefault("_warning", "HTTP 206: partial results due to plan limits")
                return out
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"HTTP 429, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            if e.code == 404:
                return {"found": False, "status": 404, "path": path}
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} on {method} {path}: {detail}")
        except urllib.error.URLError as e:
            die(f"Network error: {e.reason}")
    die("Retries exhausted")


def cmd_ip(a):
    return request("GET", "/v3/ip/" + urllib.parse.quote(a.ip), {"quick": "true" if a.quick else None})


def cmd_multi(a):
    ips = list(a.ips or [])
    if a.file:
        with open(a.file) as fh:
            ips += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    ips = sorted(set(ips))
    if not ips:
        die("No IPs given")
    results = {"data": [], "ips_not_found": []}
    for i in range(0, len(ips), 10000):
        r = request("POST", "/v3/ip", {"quick": "true" if a.quick else None}, {"ips": ips[i:i + 10000]})
        results["data"] += r.get("data", [])
        results["ips_not_found"] += (r.get("request_metadata") or {}).get("ips_not_found", [])
    return results


def cmd_gnql(a):
    out, scroll = [], None
    while True:
        size = min(10000, max(1, a.limit - len(out)))
        r = request("GET", "/v3/gnql", {"query": a.query, "size": size, "scroll": scroll,
                                         "quick": "true" if a.quick else None})
        out += r.get("data", [])
        meta = r.get("request_metadata") or {}
        scroll = meta.get("scroll")
        if meta.get("complete", True) or not scroll or len(out) >= a.limit:
            return {"query": a.query, "count": len(out), "request_metadata": meta, "data": out[: a.limit]}


def cmd_stats(a):
    # TODO-verify: method/params for /v3/gnql/stats (GET with query + count per SDK usage)
    return request("GET", "/v3/gnql/stats", {"query": a.query, "count": a.count})


def cmd_timeline(a):
    # TODO-verify: /v3/noise/ips/{ip}/timeline params (days, field)
    return request("GET", "/v3/noise/ips/%s/timeline" % urllib.parse.quote(a.ip), {"days": a.days, "field": a.field})


def cmd_community(a):
    return request("GET", "/v3/community/" + urllib.parse.quote(a.ip))


def cmd_ping(a):
    return request("GET", "/ping")


def main():
    p = argparse.ArgumentParser(description="GreyNoise API v3 read-only client (JSON to stdout)")
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("ip", help="GET /v3/ip/{ip}"); x.add_argument("ip"); x.add_argument("--quick", action="store_true"); x.set_defaults(f=cmd_ip)
    x = s.add_parser("multi", help="POST /v3/ip (bulk)"); x.add_argument("ips", nargs="*"); x.add_argument("--file"); x.add_argument("--quick", action="store_true"); x.set_defaults(f=cmd_multi)
    x = s.add_parser("gnql", help="GET /v3/gnql with scroll pagination"); x.add_argument("query"); x.add_argument("--limit", type=int, default=1000); x.add_argument("--quick", action="store_true"); x.set_defaults(f=cmd_gnql)
    x = s.add_parser("stats", help="/v3/gnql/stats (TODO-verify params)"); x.add_argument("query"); x.add_argument("--count", type=int, default=20); x.set_defaults(f=cmd_stats)
    x = s.add_parser("timeline", help="/v3/noise/ips/{ip}/timeline (TODO-verify params)"); x.add_argument("ip"); x.add_argument("--days", type=int, default=30); x.add_argument("--field", default="classification"); x.set_defaults(f=cmd_timeline)
    x = s.add_parser("community", help="GET /v3/community/{ip} (free tier)"); x.add_argument("ip"); x.set_defaults(f=cmd_community)
    x = s.add_parser("ping", help="Check the API key"); x.set_defaults(f=cmd_ping)
    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
