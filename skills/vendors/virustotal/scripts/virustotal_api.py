#!/usr/bin/env python3
"""VirusTotal / Google Threat Intelligence API v3 read-only CLI for blue-team agents.

Status: not tested against a live tenant. Standard library only.
Auth: env VT_API_KEY (falls back to VT_APIKEY, the GTI MCP variable); header x-apikey.
Optional VT_API_BASE (default https://www.virustotal.com/api/v3).
Privileges: public key works for file/url/domain/ip/related (4 requests/min); behaviour, search and
ioc-stream need premium / VT Intelligence / Hunting privileges. Keys have no scopes: use a dedicated user.
Docs: https://virustotal.readme.io/reference/overview
Read-only: never uploads, scans, re-analyses, comments or votes. URL lookups compute the URL id locally
and only GET the existing report.
"""
import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ.get("VT_API_BASE", "https://www.virustotal.com/api/v3").rstrip("/")
TYPES = {"file": "files", "url": "urls", "domain": "domains", "ip": "ip_addresses", "collection": "collections"}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def request(path, params=None, retries=5):
    key = os.environ.get("VT_API_KEY") or os.environ.get("VT_APIKEY")
    if not key:
        die("VT_API_KEY (or VT_APIKEY) is not set")
    url = path if path.startswith("http") else BASE + path
    if params:
        clean = {k: v for k, v in params.items() if v is not None}
        if clean:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(clean)
    headers = {"x-apikey": key, "Accept": "application/json", "User-Agent": "defensive-ai-agents/1.0"}
    delay = 16  # public API allows 4 requests/minute
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, method="GET", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:500]
            if e.code == 429 and attempt < retries:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"HTTP 429 (quota), retrying in {wait}s: {body[:120]}", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 120)
                continue
            if e.code == 404:
                return {"found": False, "status": 404, "path": path}
            die(f"HTTP {e.code} on GET {path}: {body}")
        except urllib.error.URLError as e:
            die(f"Network error: {e.reason}")
    die("Retries exhausted (quota). Daily quotas reset at 00:00 UTC")


def paged(path, params, limit, page_size=40):
    out, cursor = [], None
    while len(out) < limit:
        p = dict(params or {})
        p.update({"limit": min(page_size, limit - len(out)), "cursor": cursor})
        r = request(path, p)
        if r.get("found") is False:
            return r
        out += r.get("data") or []
        cursor = (r.get("meta") or {}).get("cursor")
        if not cursor or not r.get("data"):
            break
    return {"count": len(out), "data": out[:limit]}


def url_id(u):
    return base64.urlsafe_b64encode(u.encode()).decode().rstrip("=")


def obj_path(kind, value):
    if kind == "url":
        value = url_id(value)
    return f"/{TYPES[kind]}/{urllib.parse.quote(value, safe='')}"


def cmd_get(kind):
    return lambda a: request(obj_path(kind, a.value))


def cmd_files(a):
    hashes = list(a.hashes or [])
    if a.file:
        with open(a.file) as fh:
            hashes += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    hashes = list(dict.fromkeys(hashes))
    if not hashes:
        die("No hashes given")
    results = []
    for h in hashes:
        r = request(obj_path("file", h))
        if r.get("found") is False:
            results.append({"id": h, "found": False})
            continue
        attrs = (r.get("data") or {}).get("attributes") or {}
        results.append({"id": h, "found": True,
                        "sha256": attrs.get("sha256"),
                        "last_analysis_stats": attrs.get("last_analysis_stats"),
                        "suggested_threat_label": (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label"),
                        "first_submission_date": attrs.get("first_submission_date"),
                        "times_submitted": attrs.get("times_submitted"),
                        "meaningful_name": attrs.get("meaningful_name")})
        if a.sleep:
            time.sleep(a.sleep)
    return {"count": len(results), "results": results}


def cmd_related(a):
    return paged(obj_path(a.kind, a.value) + "/" + urllib.parse.quote(a.relationship), {}, a.limit)


def cmd_behaviour(a):
    out = {"summary": request(obj_path("file", a.value) + "/behaviour_summary")}
    if a.mitre:
        out["mitre"] = request(obj_path("file", a.value) + "/behaviour_mitre_trees")
    return out


def cmd_analysis(a):
    return request("/analyses/" + urllib.parse.quote(a.id, safe=""))


def cmd_search(a):
    return paged("/intelligence/search", {"query": a.query, "order": a.order,
                                          "descriptors_only": "true" if a.descriptors_only else None},
                 a.limit, page_size=min(a.limit, 300))


def cmd_ioc_stream(a):
    return paged("/ioc_stream", {"filter": a.filter, "descriptors_only": "true" if a.descriptors_only else None},
                 a.limit)


def main():
    p = argparse.ArgumentParser(description="VirusTotal API v3 read-only client (JSON to stdout)")
    s = p.add_subparsers(dest="cmd", required=True)
    for kind, hlp in (("file", "GET /files/{hash}"), ("url", "GET /urls/{base64url(url)} (never submits)"),
                      ("domain", "GET /domains/{domain}"), ("ip", "GET /ip_addresses/{ip}"),
                      ("collection", "GET /collections/{id} (GTI)")):
        x = s.add_parser(kind, help=hlp); x.add_argument("value"); x.set_defaults(f=cmd_get(kind))
    x = s.add_parser("files", help="Bulk hash summary (one GET per hash, quota backoff)")
    x.add_argument("hashes", nargs="*"); x.add_argument("--file")
    x.add_argument("--sleep", type=float, default=0, help="seconds between calls (15 for public keys)")
    x.set_defaults(f=cmd_files)
    x = s.add_parser("related", help="GET /{type}/{id}/{relationship} with cursor pagination")
    x.add_argument("kind", choices=["file", "url", "domain", "ip", "collection"]); x.add_argument("value")
    x.add_argument("relationship", help="e.g. contacted_domains, communicating_files, resolutions")
    x.add_argument("--limit", type=int, default=40); x.set_defaults(f=cmd_related)
    x = s.add_parser("behaviour", help="GET /files/{id}/behaviour_summary (premium)")
    x.add_argument("value"); x.add_argument("--mitre", action="store_true", help="also behaviour_mitre_trees")
    x.set_defaults(f=cmd_behaviour)
    x = s.add_parser("analysis", help="GET /analyses/{id}"); x.add_argument("id"); x.set_defaults(f=cmd_analysis)
    x = s.add_parser("search", help="GET /intelligence/search (premium; consumes quota)")
    x.add_argument("query"); x.add_argument("--limit", type=int, default=20); x.add_argument("--order")
    x.add_argument("--descriptors-only", action="store_true"); x.set_defaults(f=cmd_search)
    x = s.add_parser("ioc-stream", help="GET /ioc_stream (Livehunt and other notifications)")
    x.add_argument("--filter"); x.add_argument("--limit", type=int, default=100)
    x.add_argument("--descriptors-only", action="store_true"); x.set_defaults(f=cmd_ioc_stream)
    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
