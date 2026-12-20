#!/usr/bin/env python3
"""Cybereason Defense Platform (EDR / MalOps) CLI for blue-team agents (Python 3 standard library only).

Status: NOT tested against a live tenant (checked 2026-12).
Docs: official Cybereason API guide https://api-doc.cybereason.com/en/latest/ (offline at check time; read via
      the Internet Archive copy of endpoints.html, 2024-09); paths and bodies cross-checked against the open-source Cortex XSOAR Cybereason integration
      https://github.com/demisto/content/tree/master/Packs/Cybereason (TODO-verify against your server version).

Environment:
  CYBEREASON_URL       https://<tenant>.cybereason.net  (add :8443 if your server uses it)
  CYBEREASON_USER      API user (local user; SSO/MFA users cannot log in through the API)
  CYBEREASON_PASSWORD  its password

Roles: give the read user the Analyst L1 role (or the most restricted analyst role your server offers);
use a separate user with Analyst L2/L3 or Responder rights for isolate / prevent (TODO-verify role names).

Response actions (isolate, unisolate, prevent-hash) are dry-run unless BOTH --execute and --confirm <target>.
Output: JSON on stdout; errors on stderr; non-zero exit on failure.
"""
import argparse
import http.cookiejar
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


def env(name):
    val = os.environ.get(name)
    if not val:
        die(f"missing environment variable {name}")
    return val


class Client:
    def __init__(self):
        self.base = env("CYBEREASON_URL").rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.login()

    def login(self):
        form = urllib.parse.urlencode({"username": env("CYBEREASON_USER"),
                                       "password": env("CYBEREASON_PASSWORD")}).encode()
        req = urllib.request.Request(self.base + "/login.html", data=form, method="POST")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with self.opener.open(req, timeout=60) as resp:
                final_url = resp.geturl()
        except urllib.error.HTTPError as e:
            die(f"login failed: HTTP {e.code}")
        except urllib.error.URLError as e:
            die(f"connection error: {e.reason}")
        if not any(c.name == "JSESSIONID" for c in self.jar) or "error" in final_url.lower():
            die("login failed: no JSESSIONID (check credentials; SSO/MFA users cannot use the API)")

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(MAX_RETRIES):
            req = urllib.request.Request(self.base + path, data=data, method=method)
            req.add_header("Content-Type", "application/json")
            req.add_header("Accept", "application/json")
            try:
                with self.opener.open(req, timeout=180) as resp:
                    raw = resp.read()
                    if "login" in resp.geturl():           # session expired -> re-login once
                        self.login()
                        continue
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
            except json.JSONDecodeError:
                die(f"non-JSON response on {method} {path} (session or permission problem?)")
        die(f"giving up after {MAX_RETRIES} retries on {method} {path}")


def since_ms(since):
    n, unit = int(since[:-1]), since[-1]
    secs = {"m": 60, "h": 3600, "d": 86400}.get(unit)
    if secs is None:
        die("--since must look like 30m, 24h or 7d")
    now = int(time.time() * 1000)
    return now - n * secs * 1000, now


def visual_search(c, query_path, custom_fields, limit, context="SPECIFIC"):
    body = {"queryPath": query_path, "totalResultLimit": limit, "perGroupLimit": min(limit, 1000),
            "perFeatureLimit": 100, "templateContext": context, "queryTimeout": 120000,
            "customFields": custom_fields}
    return c.call("POST", "/rest/visualsearch/query/simple", body)


def cmd_malops_inbox(c, a):
    start, end = since_ms(a.since)
    return c.call("POST", "/rest/detection/inbox", {"startTime": start, "endTime": end})


def cmd_malops(c, a):
    start, end = since_ms(a.since)
    out, offset = [], 0
    while len(out) < a.limit:
        body = {"search": {}, "range": {"from": start, "to": end},
                "pagination": {"pageSize": 50, "offset": offset},
                "federation": {"groups": []}, "sort": [{"field": "LastUpdateTime", "order": "desc"}]}
        res = c.call("POST", "/rest/mmng/v2/malops", body)
        page = (res.get("data") or {}).get("data") or res.get("malops") or []
        out.extend(page)
        if len(page) < 50:
            break
        offset += 1  # TODO-verify: offset is a page index in the XSOAR integration
    return out[:a.limit]


def cmd_malop(c, a):
    return c.call("POST", "/rest/mmng/v2/malops",
                  {"search": {"malop": {"guid": a.guid}}, "pagination": {"offset": 0},
                   "range": {"from": 0, "to": 9999999999999}})


def cmd_malop_processes(c, a):
    body = {"totalResultLimit": a.limit, "perGroupLimit": a.limit, "perFeatureLimit": 100,
            "templateContext": "MALOP", "queryTimeout": 120000,
            "queryPath": [{"requestedType": "MalopProcess", "guidList": [a.guid], "result": True}]}
    return c.call("POST", "/rest/crimes/unified", body)


def cmd_sensors(c, a):
    out, offset = [], 0
    filters = [{"fieldName": "machineName", "operator": "Equals", "values": [a.machine]}] if a.machine else []
    while len(out) < a.limit:
        body = {"limit": min(1000, a.limit - len(out)), "offset": offset, "filters": filters}
        res = c.call("POST", "/rest/sensors/query", body)
        page = res.get("sensors", [])
        out.extend(page)
        if not page or len(out) >= res.get("totalResults", 0):
            break
        offset += len(page)
    return out[:a.limit]


def cmd_query(c, a):
    filters = []
    for f in a.filter or []:
        facet, _, value = f.partition("=")
        filters.append({"facetName": facet, "values": [value], "filterType": "Equals"})
    qp = [{"requestedType": a.type, "filters": filters, "isResult": True}]
    fields = a.fields.split(",") if a.fields else ["elementDisplayName"]
    return visual_search(c, qp, fields, a.limit)


def cmd_machine_processes(c, a):
    qp = [{"requestedType": "Machine",
           "filters": [{"facetName": "elementDisplayName", "values": [a.machine], "filterType": "Equals"}],
           "connectionFeature": {"elementInstanceType": "Machine", "featureName": "processes"}},
          {"requestedType": "Process", "filters": [], "isResult": True}]
    fields = ["elementDisplayName", "commandLine", "creationTime", "parentProcess", "calculatedUser",
              "imageFile", "isImageFileSignedAndVerified"]
    return visual_search(c, qp, fields, a.limit)


def cmd_hash(c, a):
    facet = {32: "md5String", 40: "sha1String", 64: "sha256String"}.get(len(a.hash))
    if not facet:
        die("hash must be MD5, SHA-1 or SHA-256 (sha256String is documented; coverage depends on version)")
    qp = [{"requestedType": "File", "filters": [{"facetName": facet, "values": [a.hash.lower()], "filterType": "Equals"}],
           "isResult": True}]
    return visual_search(c, qp, ["elementDisplayName", "correctedPath", "ownerMachine", "md5String",
                                 "sha1String", "sha256String", "createdTime"], a.limit)


def gated(c, a, target, description, method, path, body):
    plan = {"action": description, "target": target, "method": method, "path": path, "body": body}
    if not a.execute or a.confirm != target:
        plan["dry_run"] = True
        plan["note"] = f"re-run with --execute --confirm {target} after human approval (response user)"
        return plan
    plan["dry_run"] = False
    plan["response"] = c.call(method, path, body)
    return plan


def cmd_isolate(c, a):
    return gated(c, a, a.pylum_id, "tier C: isolate machine", "POST",
                 "/rest/monitor/global/commands/isolate", {"pylumIds": [a.pylum_id]})


def cmd_unisolate(c, a):
    return gated(c, a, a.pylum_id, "tier C: un-isolate machine", "POST",
                 "/rest/monitor/global/commands/un-isolate", {"pylumIds": [a.pylum_id]})


def cmd_prevent_hash(c, a):
    body = [{"keys": [a.hash], "maliciousType": "blacklist", "remove": False, "prevent": True}]
    return gated(c, a, a.hash, "tier C: blacklist + prevent execution of hash", "POST",
                 "/rest/classification/update", body)


def main():
    p = argparse.ArgumentParser(description="Cybereason API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("malops-inbox", help="MalOps (EDR + detection) updated in a time window")
    s.add_argument("--since", default="24h")
    s.set_defaults(fn=cmd_malops_inbox)

    s = sub.add_parser("malops", help="MalOp management list (v2)")
    s.add_argument("--since", default="7d")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_malops)

    s = sub.add_parser("malop", help="one MalOp by GUID (management view)")
    s.add_argument("guid")
    s.set_defaults(fn=cmd_malop)

    s = sub.add_parser("malop-processes", help="processes involved in an EDR MalOp")
    s.add_argument("guid")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_malop_processes)

    s = sub.add_parser("sensors", help="sensors (pylumId, status, isolation)")
    s.add_argument("--machine")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_sensors)

    s = sub.add_parser("query", help="investigation (visual search) query on one element type")
    s.add_argument("--type", required=True, help="Process, Machine, Connection, File, User, DomainName, LogonSession ...")
    s.add_argument("--filter", action="append", help="facet=value (Equals), e.g. elementDisplayName=powershell.exe")
    s.add_argument("--fields", help="comma-separated customFields")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_query)

    s = sub.add_parser("machine-processes", help="processes on one machine")
    s.add_argument("machine")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_machine_processes)

    s = sub.add_parser("hash", help="files with an MD5/SHA-1/SHA-256 and the machines that hold them")
    s.add_argument("hash")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_hash)

    for name, fn, target, h in (("isolate", cmd_isolate, "pylum_id", "tier C: isolate machine by pylumId"),
                                ("unisolate", cmd_unisolate, "pylum_id", "tier C: release isolation"),
                                ("prevent-hash", cmd_prevent_hash, "hash", "tier C: blacklist and prevent a hash")):
        s = sub.add_parser(name, help=h)
        s.add_argument(target)
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm")
        s.set_defaults(fn=fn)

    a = p.parse_args()
    c = Client()
    print(json.dumps(a.fn(c, a), indent=2, default=str))


if __name__ == "__main__":
    main()
