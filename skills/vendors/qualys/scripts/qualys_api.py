#!/usr/bin/env python3
"""Qualys VMDR / CSAM read-only CLI for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live subscription. Endpoints from https://docs.qualys.com (checked 2026-12);
see references/api.md. API versions differ per subscription: use --api-version if v2.0 is end-of-support for you.
Required permissions: Qualys Reader role with API access, scoped to the needed asset groups (CSAM: view only).
Read-only: no scans, tag changes, ignores or purges are sent.

Environment:
  QUALYS_USERNAME, QUALYS_PASSWORD   dedicated read-only API user
  QUALYS_API_URL                     e.g. https://qualysapi.qg2.apps.qualys.com
  QUALYS_GATEWAY_URL                 e.g. https://gateway.qg2.apps.qualys.com (csam subcommand only)

Examples:
  qualys_api.py detections --since 7d --severities 4-5 --limit 500
  qualys_api.py detections --ips 10.0.0.5 --status New Active Re-Opened Fixed
  qualys_api.py detections --qids 90082 --limit 2000
  qualys_api.py hosts --ips 10.0.0.5 --details All
  qualys_api.py kb --qids 90082,91234
  qualys_api.py csam --limit 200
  qualys_api.py csam --filter-file filter.json
"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

TIMEOUT = 120
MAX_RETRIES = 6
UA = "defensive-ai-agents-qualys-cli"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name):
    v = os.environ.get(name)
    if not v:
        die("set %s" % name)
    return v


def since_to_date(value):
    if not value:
        return None
    m = re.fullmatch(r"(\d+)([hd])", value)
    if m:
        delta = timedelta(hours=int(m.group(1))) if m.group(2) == "h" else timedelta(days=int(m.group(1)))
        return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")
    return value  # assume YYYY-MM-DD[THH:MM:SSZ]


def xml_to_obj(elem):
    """Generic XML -> dict/list conversion (repeated tags become lists)."""
    children = list(elem)
    if not children:
        return (elem.text or "").strip()
    out = {}
    for c in children:
        val = xml_to_obj(c)
        if c.tag in out:
            if not isinstance(out[c.tag], list):
                out[c.tag] = [out[c.tag]]
            out[c.tag].append(val)
        else:
            out[c.tag] = val
    return out


def http(method, url, headers, data=None):
    for attempt in range(MAX_RETRIES):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code in (409, 429) or e.code >= 500:
                wait = e.headers.get("X-RateLimit-ToWait-Sec") or e.headers.get("Retry-After")
                delay = int(wait) if wait and wait.isdigit() else min(2 ** attempt * 5, 120)
                print("HTTP %s (rate/concurrency limit or server error), retrying in %ss" % (e.code, delay), file=sys.stderr)
                time.sleep(max(delay, 1))
                continue
            die("HTTP %s on %s: %s" % (e.code, url.split("?")[0], e.read().decode(errors="replace")[:500]))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)
    die("giving up after %d retries" % MAX_RETRIES)


class VM:
    def __init__(self):
        self.base = env("QUALYS_API_URL").rstrip("/")
        cred = base64.b64encode(("%s:%s" % (env("QUALYS_USERNAME"), env("QUALYS_PASSWORD"))).encode()).decode()
        self.headers = {"Authorization": "Basic " + cred, "X-Requested-With": UA, "User-Agent": UA}

    def paged(self, path, params, record_path, limit):
        """Follow <WARNING><CODE>1980</CODE><URL> truncation links. record_path: list of tags to the records."""
        url = self.base + path + "?" + urllib.parse.urlencode(params)
        records = []
        while url:
            root = ET.fromstring(http("GET", url, self.headers))
            node = root.find("RESPONSE")
            if node is None:
                # error responses are SIMPLE_RETURN documents
                die("unexpected response: %s" % json.dumps(xml_to_obj(root))[:500])
            parent = node
            for tag in record_path[:-1]:
                parent = parent.find(tag) if parent is not None else None
            if parent is not None:
                for rec in parent.findall(record_path[-1]):
                    records.append(xml_to_obj(rec))
                    if limit and len(records) >= limit:
                        return records, True
            warn = node.find("WARNING")
            url = None
            if warn is not None and (warn.findtext("CODE") or "") == "1980":
                url = (warn.findtext("URL") or "").strip() or None
        return records, False


def cmd_detections(a):
    vm = VM()
    p = {"action": "list", "truncation_limit": min(a.page_size, a.limit or a.page_size), "show_results": 1 if a.show_results else 0}
    if a.ips:
        p["ips"] = a.ips
    if a.ids:
        p["ids"] = a.ids
    if a.qids:
        p["qids"] = a.qids
    if a.severities:
        p["severities"] = a.severities
    if a.status:
        p["status"] = ",".join(a.status)
    if a.since:
        p["detection_updated_since"] = since_to_date(a.since)
    if a.show_qds:
        p["show_qds"] = 1
    hosts, trunc = vm.paged("/api/%s/fo/asset/host/vm/detection/" % a.api_version, p,
                            ["HOST_LIST", "HOST"], a.limit)
    return {"count_hosts": len(hosts), "truncated": trunc, "hosts": hosts}


def cmd_hosts(a):
    vm = VM()
    p = {"action": "list", "details": a.details, "truncation_limit": min(a.page_size, a.limit or a.page_size)}
    if a.ips:
        p["ips"] = a.ips
    if a.ids:
        p["ids"] = a.ids
    if a.scanned_since:
        p["vm_scan_since"] = since_to_date(a.scanned_since)
    hosts, trunc = vm.paged("/api/%s/fo/asset/host/" % a.api_version, p, ["HOST_LIST", "HOST"], a.limit)
    return {"count": len(hosts), "truncated": trunc, "hosts": hosts}


def cmd_kb(a):
    vm = VM()
    p = {"action": "list", "ids": a.qids, "details": a.details}
    vulns, trunc = vm.paged("/api/%s/fo/knowledge_base/vuln/" % a.api_version, p, ["VULN_LIST", "VULN"], a.limit)
    return {"count": len(vulns), "truncated": trunc, "vulns": vulns}


def cmd_csam(a):
    gw = env("QUALYS_GATEWAY_URL").rstrip("/")
    form = urllib.parse.urlencode({"username": env("QUALYS_USERNAME"), "password": env("QUALYS_PASSWORD"),
                                   "token": "true"}).encode()
    token = http("POST", gw + "/auth", {"Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA},
                 form).decode().strip()
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json", "Accept": "application/json",
               "User-Agent": UA}
    body = b""
    if a.filter_file:
        with open(a.filter_file, "rb") as fh:
            body = fh.read()
    assets, last_id = [], None
    while True:
        q = {"pageSize": min(a.page_size, 300)}
        if last_id:
            q["lastSeenAssetId"] = last_id
        raw = http("POST", gw + "/rest/2.0/search/am/asset?" + urllib.parse.urlencode(q), headers, body or None)
        data = json.loads(raw or b"{}")
        page = data.get("assetListData", {}).get("asset", []) if isinstance(data.get("assetListData"), dict) else []
        assets.extend(page)
        if a.limit and len(assets) >= a.limit:
            return {"count": a.limit, "truncated": True, "assets": assets[: a.limit]}
        # field names hasMore / lastSeenAssetId: TODO-verify against a live response
        if str(data.get("hasMore")) in ("1", "true", "True") and data.get("lastSeenAssetId"):
            last_id = data["lastSeenAssetId"]
            continue
        return {"count": len(assets), "truncated": False, "assets": assets,
                "raw_keys": sorted(data.keys()) if not page else None}


def main():
    p = argparse.ArgumentParser(description="Qualys VMDR/CSAM read-only CLI (JSON to stdout)")
    p.add_argument("--api-version", default="2.0", help="VM/PA API version in the path (2.0, 3.0, 5.0...)")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("detections", help="host detections (findings)")
    d.add_argument("--ips"); d.add_argument("--ids"); d.add_argument("--qids")
    d.add_argument("--severities", help="e.g. 4-5 or 3,4,5")
    d.add_argument("--status", nargs="+", choices=["New", "Active", "Re-Opened", "Fixed"])
    d.add_argument("--since", help="detection_updated_since: 24h, 7d or YYYY-MM-DD[THH:MM:SSZ]")
    d.add_argument("--show-results", action="store_true", help="include scanner result text (untrusted, verbose)")
    d.add_argument("--show-qds", action="store_true")
    d.add_argument("--page-size", type=int, default=500)
    d.add_argument("--limit", type=int, default=1000, help="max hosts (0 = all)")
    h = sub.add_parser("hosts", help="host list (asset inventory)")
    h.add_argument("--ips"); h.add_argument("--ids")
    h.add_argument("--details", default="All", choices=["Basic", "Basic/AGs", "All", "All/AGs", "None"])
    h.add_argument("--scanned-since", help="vm_scan_since: 24h, 7d or date")
    h.add_argument("--page-size", type=int, default=1000)
    h.add_argument("--limit", type=int, default=1000)
    k = sub.add_parser("kb", help="KnowledgeBase QID details")
    k.add_argument("--qids", required=True, help="QIDs or ranges, comma separated")
    k.add_argument("--details", default="All", choices=["Basic", "All", "None"])
    k.add_argument("--limit", type=int, default=500)
    c = sub.add_parser("csam", help="CSAM asset search via gateway")
    c.add_argument("--filter-file", help="JSON body with CSAM filters (see Qualys CSAM docs)")
    c.add_argument("--page-size", type=int, default=100)
    c.add_argument("--limit", type=int, default=500)
    a = p.parse_args()
    out = {"detections": cmd_detections, "hosts": cmd_hosts, "kb": cmd_kb, "csam": cmd_csam}[a.cmd](a)
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
