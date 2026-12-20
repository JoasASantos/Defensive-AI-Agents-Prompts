#!/usr/bin/env python3
"""Read-only CLI for Shodan and the Censys Platform API (external exposure intelligence).

Tested status: NOT tested against a live account. Endpoints taken from the official docs (checked 2026-12):
  Shodan: https://developer.shodan.io/api
  Censys: https://docs.censys.com/reference/get-started (Platform API v3)

Credentials (environment variables only):
  SHODAN_API_KEY            Shodan API key (query-parameter auth)
  CENSYS_PAT                Censys Personal Access Token (user needs the "API Access" role)
  CENSYS_ORG_ID             Censys organization UUID (optional; without it the free wallet is used)

Required scopes: read-only lookups. Shodan keys are account-wide (no scopes): use a dedicated key.
This script has NO state-changing commands (no on-demand scan, rescan, alerts or collections).

Output: JSON on stdout, errors on stderr, non-zero exit code on failure. Python 3 standard library only.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SHODAN_BASE = "https://api.shodan.io"
CENSYS_BASE = "https://api.platform.censys.io"
UA = "defensive-ai-agents-prompts/1.0 (shodan-censys)"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def redact(text):
    key = os.environ.get("SHODAN_API_KEY")
    if key:
        text = text.replace(key, "[REDACTED]")
    pat = os.environ.get("CENSYS_PAT")
    if pat:
        text = text.replace(pat, "[REDACTED]")
    return text


def http(method, url, headers=None, body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    hdrs.update(headers or {})
    delay = 2.0
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            # 429 = rate/concurrency limit; 503 = Censys per-IP RPS limit
            if e.code in (429, 503) and attempt < MAX_RETRIES:
                retry_after = e.headers.get("Retry-After")
                wait = float(retry_after) if retry_after and retry_after.isdigit() else delay
                print(json.dumps({"warning": f"HTTP {e.code}, retrying in {wait:.0f}s"}), file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die(redact(f"HTTP {e.code} {method} {url}: {detail}"))
        except urllib.error.URLError as e:
            die(redact(f"Network error {method} {url}: {e.reason}"))
        except json.JSONDecodeError:
            die(redact(f"Non-JSON response from {url}"))
    die("Retries exhausted")


# ---------------- Shodan ----------------
def shodan_get(path, params=None):
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        die("SHODAN_API_KEY is not set")
    q = dict(params or {})
    q["key"] = key
    url = f"{SHODAN_BASE}{path}?{urllib.parse.urlencode(q)}"
    result = http("GET", url)
    time.sleep(1.0)  # defensive pacing; Shodan rate limit not stated in the API docs
    return result


def cmd_shodan_host(a):
    params = {}
    if a.history:
        params["history"] = "true"
    if a.minify:
        params["minify"] = "true"
    return shodan_get(f"/shodan/host/{urllib.parse.quote(a.ip)}", params)


def cmd_shodan_count(a):
    params = {"query": a.query}
    if a.facets:
        params["facets"] = a.facets
    return shodan_get("/shodan/host/count", params)


def cmd_shodan_search(a):
    matches, total, page = [], None, 1
    while page <= a.max_pages:
        params = {"query": a.query, "page": page}
        if a.facets:
            params["facets"] = a.facets
        if a.fields:
            params["fields"] = a.fields
        res = shodan_get("/shodan/host/search", params)
        batch = res.get("matches", [])
        total = res.get("total", total)
        matches.extend(batch)
        if len(batch) < 100 or (total is not None and len(matches) >= total):
            break
        page += 1
    return {"total": total, "pages_fetched": page, "returned": len(matches), "matches": matches,
            "note": "Each page with a filter spends 1 Shodan query credit"}


def cmd_dns_domain(a):
    params = {}
    if a.type:
        params["type"] = a.type
    if a.history:
        params["history"] = "true"
    return shodan_get(f"/dns/domain/{urllib.parse.quote(a.domain)}", params)


def cmd_dns_resolve(a):
    return shodan_get("/dns/resolve", {"hostnames": a.hostnames})


def cmd_dns_reverse(a):
    return shodan_get("/dns/reverse", {"ips": a.ips})


def cmd_shodan_info(a):
    return shodan_get("/api-info")


# ---------------- Censys ----------------
def censys_headers():
    pat = os.environ.get("CENSYS_PAT")
    if not pat:
        die("CENSYS_PAT is not set")
    h = {"Authorization": f"Bearer {pat}"}
    org = os.environ.get("CENSYS_ORG_ID")
    if org:
        h["X-Organization-ID"] = org
    return h


def censys(method, path, body=None, params=None):
    url = f"{CENSYS_BASE}{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    return http(method, url, headers=censys_headers(), body=body)


def cmd_censys_host(a):
    return censys("GET", f"/v3/global/asset/host/{urllib.parse.quote(a.ip)}")


def cmd_censys_enrich(a):
    return censys("GET", f"/v3/global/asset/enrichment/host/{urllib.parse.quote(a.ip)}")


def cmd_censys_timeline(a):
    return censys("GET", f"/v3/global/asset/host/{urllib.parse.quote(a.ip)}/timeline")


def cmd_censys_cert(a):
    return censys("GET", f"/v3/global/asset/certificate/{urllib.parse.quote(a.sha256)}")


def cmd_censys_webprop(a):
    return censys("GET", f"/v3/global/asset/webproperty/{urllib.parse.quote(a.webprop, safe='')}")


def cmd_censys_search(a):
    hits, token, pages, total = [], None, 0, None
    while len(hits) < a.limit:
        body = {"query": a.query, "page_size": min(100, a.limit - len(hits))}
        if a.fields:
            body["fields"] = [f.strip() for f in a.fields.split(",") if f.strip()]
        if token:
            body["page_token"] = token
        res = censys("POST", "/v3/global/search/query", body=body).get("result", {})
        pages += 1
        hits.extend(res.get("hits") or [])
        total = res.get("total_hits", total)
        token = res.get("next_page_token")
        if not token or not res.get("hits"):
            break
    return {"total_hits": total, "pages_fetched": pages, "returned": len(hits), "hits": hits,
            "next_page_token": token or None}


def cmd_censys_aggregate(a):
    body = {"query": a.query, "field": a.field, "number_of_buckets": a.buckets}
    return censys("POST", "/v3/global/search/aggregate", body=body)


def cmd_censys_dns_ip(a):
    return censys("GET", f"/v3/global/dns/resolutions/ip/{urllib.parse.quote(a.ip)}/bounds")


def cmd_censys_dns_name(a):
    return censys("GET", f"/v3/global/dns/resolutions/{urllib.parse.quote(a.name)}/bounds")


def build_parser():
    p = argparse.ArgumentParser(description="Read-only Shodan + Censys client for blue-team enrichment.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("shodan-host", help="Shodan host details for a public IP")
    s.add_argument("ip"); s.add_argument("--history", action="store_true"); s.add_argument("--minify", action="store_true")
    s.set_defaults(func=cmd_shodan_host)

    s = sub.add_parser("shodan-count", help="Shodan result count + facets (no query credits)")
    s.add_argument("query"); s.add_argument("--facets", help="e.g. port,product,org")
    s.set_defaults(func=cmd_shodan_count)

    s = sub.add_parser("shodan-search", help="Shodan search (spends query credits)")
    s.add_argument("query"); s.add_argument("--facets"); s.add_argument("--fields")
    s.add_argument("--max-pages", type=int, default=1, help="pages of 100 (default 1)")
    s.set_defaults(func=cmd_shodan_search)

    s = sub.add_parser("dns-domain", help="Shodan passive DNS for a domain (1 credit)")
    s.add_argument("domain"); s.add_argument("--type"); s.add_argument("--history", action="store_true")
    s.set_defaults(func=cmd_dns_domain)

    s = sub.add_parser("dns-resolve", help="Resolve hostnames (comma-separated)")
    s.add_argument("hostnames"); s.set_defaults(func=cmd_dns_resolve)

    s = sub.add_parser("dns-reverse", help="Reverse DNS for IPs (comma-separated)")
    s.add_argument("ips"); s.set_defaults(func=cmd_dns_reverse)

    s = sub.add_parser("shodan-info", help="Shodan plan and remaining credits")
    s.set_defaults(func=cmd_shodan_info)

    s = sub.add_parser("censys-host", help="Censys host details"); s.add_argument("ip")
    s.set_defaults(func=cmd_censys_host)
    s = sub.add_parser("censys-enrich", help="Censys host enrichment (location, ASN, labels, reputation)")
    s.add_argument("ip"); s.set_defaults(func=cmd_censys_enrich)
    s = sub.add_parser("censys-timeline", help="Censys host event history"); s.add_argument("ip")
    s.set_defaults(func=cmd_censys_timeline)
    s = sub.add_parser("censys-cert", help="Censys certificate by SHA-256"); s.add_argument("sha256")
    s.set_defaults(func=cmd_censys_cert)
    s = sub.add_parser("censys-webprop", help="Censys web property, id hostname:port"); s.add_argument("webprop")
    s.set_defaults(func=cmd_censys_webprop)

    s = sub.add_parser("censys-search", help="Censys CenQL search with pagination")
    s.add_argument("query"); s.add_argument("--limit", type=int, default=100); s.add_argument("--fields")
    s.set_defaults(func=cmd_censys_search)

    s = sub.add_parser("censys-aggregate", help="Censys aggregation (report builder)")
    s.add_argument("query"); s.add_argument("--field", required=True); s.add_argument("--buckets", type=int, default=25)
    s.set_defaults(func=cmd_censys_aggregate)

    s = sub.add_parser("censys-dns-ip", help="DNS names that resolved to an IP"); s.add_argument("ip")
    s.set_defaults(func=cmd_censys_dns_ip)
    s = sub.add_parser("censys-dns-name", help="DNS records observed for a name"); s.add_argument("name")
    s.set_defaults(func=cmd_censys_dns_name)
    return p


def main():
    args = build_parser().parse_args()
    out = args.func(args)
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
