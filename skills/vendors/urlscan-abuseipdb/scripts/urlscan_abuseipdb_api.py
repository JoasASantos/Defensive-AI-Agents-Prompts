#!/usr/bin/env python3
"""CLI for free OSINT intel APIs: urlscan.io, AbuseIPDB, abuse.ch (URLhaus, MalwareBazaar, ThreatFox).

Tested status: NOT tested against live accounts. Endpoints from the official docs (checked 2026-12):
  urlscan.io   https://docs.urlscan.io/apis/urlscan-openapi
  AbuseIPDB    https://docs.abuseipdb.com/
  URLhaus      https://urlhaus-api.abuse.ch/
  MalwareBazaar https://bazaar.abuse.ch/api/
  ThreatFox    https://threatfox.abuse.ch/api/

Credentials (environment variables only):
  URLSCAN_API_KEY     urlscan.io API key (header API-Key)
  ABUSEIPDB_API_KEY   AbuseIPDB APIv2 key (header Key)
  ABUSECH_AUTH_KEY    abuse.ch Auth-Key (header Auth-Key), shared by URLhaus, MalwareBazaar and ThreatFox

Scopes: these services have no API scopes; use dedicated free-tier keys for the agent.
Read-only by default. The only state-changing command is `urlscan-submit` (creates a scan; tier E), which prints a
dry run unless BOTH --execute and --confirm "<exact url>" are given. Visibility defaults to private.
No reporting, IOC submission, deletion or sample download commands exist by design.

Output: JSON on stdout, errors on stderr, non-zero exit code on failure. Python 3 standard library only.
"""
import argparse
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/1.0 (urlscan-abuseipdb)"
URLSCAN = "https://urlscan.io"
ABUSEIPDB = "https://api.abuseipdb.com/api/v2"
URLHAUS = "https://urlhaus-api.abuse.ch/v1"
MB = "https://mb-api.abuse.ch/api/v1/"
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
MAX_RETRIES = 4


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def need(var):
    val = os.environ.get(var)
    if not val:
        die(f"{var} is not set")
    return val


class NotReady(Exception):
    pass


def http(method, url, headers=None, json_body=None, form=None, timeout=60, not_found_ok=False):
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode()
        hdrs["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    hdrs.update(headers or {})
    delay = 5.0
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            if e.code == 404 and not_found_ok:
                raise NotReady()
            if e.code == 429 and attempt < MAX_RETRIES:
                ra = e.headers.get("Retry-After") or e.headers.get("X-Rate-Limit-Reset-After")
                wait = float(ra) if ra and ra.replace(".", "", 1).isdigit() else delay
                if wait > 300:
                    die(f"HTTP 429 from {urllib.parse.urlsplit(url).netloc}: quota exhausted, resets in {int(wait)}s")
                print(json.dumps({"warning": f"HTTP 429, retrying in {wait:.0f}s"}), file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 120)
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} {method} {urllib.parse.urlsplit(url).netloc}{urllib.parse.urlsplit(url).path}: {detail}")
        except urllib.error.URLError as e:
            die(f"Network error {method} {urllib.parse.urlsplit(url).netloc}: {e.reason}")
        except json.JSONDecodeError:
            die(f"Non-JSON response from {urllib.parse.urlsplit(url).netloc}")
    die("Retries exhausted")


def public_ip_or_die(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        die(f"Not an IP address: {ip}")
    if not addr.is_global:
        die(f"Refusing to send non-public IP {ip} to a third-party service")
    return str(addr)


# ---------------- urlscan.io ----------------
def us_headers():
    return {"API-Key": need("URLSCAN_API_KEY")}


def cmd_urlscan_search(a):
    hits, after = [], None
    page_size = min(a.limit, 1000)
    while len(hits) < a.limit:
        params = {"q": a.query, "size": min(page_size, a.limit - len(hits))}
        if after:
            params["search_after"] = after
        res = http("GET", f"{URLSCAN}/api/v1/search?{urllib.parse.urlencode(params)}", headers=us_headers())
        batch = res.get("results") or []
        hits.extend(batch)
        if len(batch) < params["size"] or not batch:
            break
        sort = batch[-1].get("sort")
        if not sort:
            break
        after = ",".join(str(x) for x in sort)
    return {"query": a.query, "returned": len(hits), "results": hits}


def cmd_urlscan_result(a):
    try:
        return http("GET", f"{URLSCAN}/api/v1/result/{urllib.parse.quote(a.uuid)}/", headers=us_headers(),
                    not_found_ok=True)
    except NotReady:
        die("Result not available (scan still running or unknown UUID)", code=3)


def cmd_urlscan_submit(a):
    body = {"url": a.url, "visibility": a.visibility}
    if a.tags:
        body["tags"] = [t.strip() for t in a.tags.split(",") if t.strip()][:10]
    if a.country:
        body["country"] = a.country
    plan = {"action": "urlscan.submit", "tier": "E", "request": {"method": "POST", "path": "/api/v1/scan", "body": body}}
    if not a.execute or a.confirm != a.url:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Re-run with --execute --confirm '<exact url>' after approval."
        return plan
    if a.visibility == "public":
        print(json.dumps({"warning": "public visibility: the scan will be visible to everyone"}), file=sys.stderr)
    res = http("POST", f"{URLSCAN}/api/v1/scan", headers=us_headers(), json_body=body)
    out = {"submitted": res}
    if a.wait and res.get("uuid"):
        time.sleep(10)
        deadline = time.time() + a.timeout
        while time.time() < deadline:
            try:
                out["result"] = http("GET", f"{URLSCAN}/api/v1/result/{res['uuid']}/", headers=us_headers(),
                                     not_found_ok=True)
                break
            except NotReady:
                time.sleep(2)
        else:
            out["result"] = None
            out["note"] = f"Scan not finished after {a.timeout}s; poll with urlscan-result {res['uuid']}"
    return out


def cmd_quotas(a):
    return http("GET", f"{URLSCAN}/api/v1/quotas", headers=us_headers())


# ---------------- AbuseIPDB ----------------
def ab_headers():
    return {"Key": need("ABUSEIPDB_API_KEY")}


def cmd_abuseipdb_check(a):
    ip = public_ip_or_die(a.ip)
    params = {"ipAddress": ip, "maxAgeInDays": a.days}
    if a.verbose:
        params["verbose"] = ""
    return http("GET", f"{ABUSEIPDB}/check?{urllib.parse.urlencode(params)}", headers=ab_headers())


def cmd_abuseipdb_reports(a):
    ip = public_ip_or_die(a.ip)
    reports, page = [], 1
    while len(reports) < a.limit:
        per = min(100, a.limit - len(reports))
        params = {"ipAddress": ip, "maxAgeInDays": a.days, "page": page, "perPage": per}
        res = http("GET", f"{ABUSEIPDB}/reports?{urllib.parse.urlencode(params)}", headers=ab_headers())
        data = res.get("data") or {}
        batch = data.get("results") or []
        reports.extend(batch)
        if len(batch) < per or not data.get("nextPageUrl"):
            break
        page += 1
    return {"ip": ip, "returned": len(reports), "reports": reports}


def cmd_abuseipdb_check_block(a):
    try:
        net = ipaddress.ip_network(a.network, strict=False)
    except ValueError:
        die(f"Not a CIDR: {a.network}")
    if not net.is_global:
        die("Refusing to send a non-public network to a third-party service")
    params = {"network": str(net), "maxAgeInDays": a.days}
    return http("GET", f"{ABUSEIPDB}/check-block?{urllib.parse.urlencode(params)}", headers=ab_headers())


# ---------------- abuse.ch ----------------
def ac_headers():
    return {"Auth-Key": need("ABUSECH_AUTH_KEY")}


def cmd_urlhaus_url(a):
    return http("POST", f"{URLHAUS}/url/", headers=ac_headers(), form={"url": a.url})


def cmd_urlhaus_host(a):
    return http("POST", f"{URLHAUS}/host/", headers=ac_headers(), form={"host": a.host})


def cmd_urlhaus_payload(a):
    key = "md5_hash" if len(a.hash) == 32 else "sha256_hash"
    return http("POST", f"{URLHAUS}/payload/", headers=ac_headers(), form={key: a.hash})


def cmd_mb_hash(a):
    return http("POST", MB, headers=ac_headers(), form={"query": "get_info", "hash": a.hash})


def cmd_mb_tag(a):
    return http("POST", MB, headers=ac_headers(), form={"query": "get_taginfo", "tag": a.tag, "limit": a.limit})


def cmd_mb_signature(a):
    return http("POST", MB, headers=ac_headers(), form={"query": "get_siginfo", "signature": a.signature, "limit": a.limit})


def cmd_threatfox_search(a):
    body = {"query": "search_ioc", "search_term": a.term, "exact_match": bool(a.exact)}
    return http("POST", THREATFOX, headers=ac_headers(), json_body=body)


def cmd_threatfox_hash(a):
    return http("POST", THREATFOX, headers=ac_headers(), json_body={"query": "search_hash", "hash": a.hash})


def cmd_threatfox_malware(a):
    return http("POST", THREATFOX, headers=ac_headers(),
                json_body={"query": "malwareinfo", "malware": a.malware, "limit": min(a.limit, 1000)})


def cmd_threatfox_recent(a):
    return http("POST", THREATFOX, headers=ac_headers(), json_body={"query": "get_iocs", "days": max(1, min(a.days, 7))})


def build_parser():
    p = argparse.ArgumentParser(description="Free OSINT intel client (urlscan.io, AbuseIPDB, abuse.ch). Read-only by default.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("urlscan-search", help="Search historical urlscan.io scans (ES query string)")
    s.add_argument("query"); s.add_argument("--limit", type=int, default=100); s.set_defaults(func=cmd_urlscan_search)
    s = sub.add_parser("urlscan-result", help="Get a scan result by UUID"); s.add_argument("uuid")
    s.set_defaults(func=cmd_urlscan_result)
    s = sub.add_parser("urlscan-submit", help="Submit a URL scan (dry run unless --execute --confirm <url>)")
    s.add_argument("url"); s.add_argument("--visibility", choices=["private", "unlisted", "public"], default="private")
    s.add_argument("--tags"); s.add_argument("--country")
    s.add_argument("--execute", action="store_true"); s.add_argument("--confirm", default="")
    s.add_argument("--wait", action="store_true", help="poll for the result after submitting")
    s.add_argument("--timeout", type=int, default=120)
    s.set_defaults(func=cmd_urlscan_submit)
    s = sub.add_parser("quotas", help="urlscan.io quotas"); s.set_defaults(func=cmd_quotas)

    s = sub.add_parser("abuseipdb-check", help="AbuseIPDB reputation for a public IP")
    s.add_argument("ip"); s.add_argument("--days", type=int, default=90)
    s.add_argument("--no-verbose", dest="verbose", action="store_false"); s.set_defaults(func=cmd_abuseipdb_check, verbose=True)
    s = sub.add_parser("abuseipdb-reports", help="AbuseIPDB reports for an IP (paginated)")
    s.add_argument("ip"); s.add_argument("--days", type=int, default=90); s.add_argument("--limit", type=int, default=100)
    s.set_defaults(func=cmd_abuseipdb_reports)
    s = sub.add_parser("abuseipdb-check-block", help="AbuseIPDB reported IPs in a public CIDR")
    s.add_argument("network"); s.add_argument("--days", type=int, default=30); s.set_defaults(func=cmd_abuseipdb_check_block)

    s = sub.add_parser("urlhaus-url", help="URLhaus URL lookup"); s.add_argument("url"); s.set_defaults(func=cmd_urlhaus_url)
    s = sub.add_parser("urlhaus-host", help="URLhaus host (domain/IP) lookup"); s.add_argument("host")
    s.set_defaults(func=cmd_urlhaus_host)
    s = sub.add_parser("urlhaus-payload", help="URLhaus payload lookup (md5 or sha256)"); s.add_argument("hash")
    s.set_defaults(func=cmd_urlhaus_payload)
    s = sub.add_parser("mb-hash", help="MalwareBazaar sample info by hash"); s.add_argument("hash"); s.set_defaults(func=cmd_mb_hash)
    s = sub.add_parser("mb-tag", help="MalwareBazaar samples by tag"); s.add_argument("tag")
    s.add_argument("--limit", type=int, default=50); s.set_defaults(func=cmd_mb_tag)
    s = sub.add_parser("mb-signature", help="MalwareBazaar samples by signature (family)"); s.add_argument("signature")
    s.add_argument("--limit", type=int, default=50); s.set_defaults(func=cmd_mb_signature)
    s = sub.add_parser("threatfox-search", help="ThreatFox IOC search"); s.add_argument("term")
    s.add_argument("--exact", action="store_true"); s.set_defaults(func=cmd_threatfox_search)
    s = sub.add_parser("threatfox-hash", help="ThreatFox IOCs by file hash"); s.add_argument("hash")
    s.set_defaults(func=cmd_threatfox_hash)
    s = sub.add_parser("threatfox-malware", help="ThreatFox IOCs for a malware family (malpedia name)")
    s.add_argument("malware"); s.add_argument("--limit", type=int, default=100); s.set_defaults(func=cmd_threatfox_malware)
    s = sub.add_parser("threatfox-recent", help="ThreatFox IOCs from the last N days (max 7)")
    s.add_argument("--days", type=int, default=1); s.set_defaults(func=cmd_threatfox_recent)
    return p


def main():
    args = build_parser().parse_args()
    out = args.func(args)
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
