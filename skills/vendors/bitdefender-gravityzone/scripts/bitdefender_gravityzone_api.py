#!/usr/bin/env python3
"""bitdefender_gravityzone_api.py - small read-first CLI for the Bitdefender GravityZone Public API (JSON-RPC 2.0).

Status: NOT tested against a live tenant. Methods confirmed in the official Public API docs, checked 2026-12:
  https://www.bitdefender.com/business/support/en/77209-125277-public-api.html (overview, auth, areas)
  https://www.bitdefender.com/business/support/en/77209-135326-incidents.html (incidents methods/versions)
  https://www.bitdefender.com/business/support/en/77211-1463999-getincidentslist.html
  https://bitdefender.com/business/support/en/77209-128483-getendpointslist.html
  https://www.bitdefender.com/business/support/en/77209-135330-createisolateendpointtask.html
  https://bitdefender.com/business/support/en/77209-135327-addtoblocklist.html

Environment:
  GZ_ACCESS_URL   Control Center APIs access URL, e.g. https://cloud.gravityzone.bitdefender.com/api
  GZ_API_KEY      API key (use a key limited to the API areas you need; a separate key for response actions)
  GZ_KEY_TYPE     "personal" (default: HTTP Basic, key as user, empty password) or "service" (X-API-Key header)

API areas a key needs per subcommand:
  incidents, incident, blocklist, rules     Incidents
  endpoints, endpoint                       Network
  quarantine                                Quarantine
  policies                                  Policies
  isolate, restore, block-hash (tier C)     Incidents -- use a separate response key

GravityZone keys are scoped by API area only, not read/write: keep the response key out of the default environment.
Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Response actions print a dry run unless --execute and a matching --confirm are given.
Standard library only.
"""
import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5
HEX24 = re.compile(r"[0-9a-fA-F]{24}")


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class GravityZone:
    def __init__(self):
        self.base = (os.environ.get("GZ_ACCESS_URL") or "").rstrip("/")
        self.key = os.environ.get("GZ_API_KEY")
        if not self.base or not self.key:
            die("GZ_ACCESS_URL and GZ_API_KEY must be set")
        if os.environ.get("GZ_KEY_TYPE", "personal").lower() == "service":
            self.auth = {"X-API-Key": self.key}
        else:
            self.auth = {"Authorization": "Basic " + base64.b64encode((self.key + ":").encode()).decode()}

    def rpc(self, area, version, method, params=None):
        url = "%s/%s/jsonrpc/%s" % (self.base, version, area)
        body = json.dumps({"id": str(uuid.uuid4()), "jsonrpc": "2.0", "method": method,
                           "params": params or {}}).encode()
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": UA}
        headers.update(self.auth)
        for attempt in range(MAX_RETRIES):
            req = urllib.request.Request(url, data=body, method="POST", headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    data = json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < MAX_RETRIES - 1:
                    ra = e.headers.get("Retry-After")
                    wait = int(ra) if ra and ra.isdigit() else 2 ** attempt
                    wait = max(1, min(60, wait))
                    print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode("utf-8", "replace")[:2000]
                hint = {401: " (bad key)", 403: " (API area not enabled on this key)"}.get(e.code, "")
                die("HTTP %s%s on %s %s: %s" % (e.code, hint, area, method, detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
            if data.get("error"):
                die("JSON-RPC error on %s %s: %s" % (area, method, json.dumps(data["error"])[:2000]))
            return data.get("result")
        die("gave up after %d retries" % MAX_RETRIES)

    def paged(self, area, version, method, params, limit, per_page=100):
        """page/perPage pagination; result carries page, pagesCount, items."""
        items, page = [], 1
        while len(items) < limit:
            p = dict(params, page=page, perPage=per_page)
            r = self.rpc(area, version, method, p) or {}
            batch = r.get("items") or []
            items.extend(batch)
            pages = r.get("pagesCount") or 0
            if not batch or page >= pages:
                break
            page += 1
        return items[:limit]


def since_to_iso(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def csv(v):
    return [x.strip() for x in v.split(",") if x.strip()] if v else []


def need_hex24(value, what):
    if not HEX24.fullmatch(value or ""):
        die("%s must be a 24-hex GravityZone ID" % what, 2)


# --- read subcommands -------------------------------------------------------

def cmd_incidents(gz, a):
    filters = {"startDate": since_to_iso(a.since),
               "endDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")}
    for key, val in (("status", a.status), ("priority", a.priority), ("incidentType", a.type),
                     ("mainAction", a.main_action)):
        if val:
            filters[key] = csv(val)
    if a.endpoint:
        filters["endpointId"] = a.endpoint
    params = {"filters": filters, "options": {"includeChildCompanies": a.include_children}}
    items = gz.paged("incidents", "v1.2", "getIncidentsList", params, a.limit,
                     per_page=max(10, min(1000, a.limit)))
    return {"filters": filters, "count": len(items), "incidents": items}


def cmd_incident(gz, a):
    need_hex24(a.id, "incident id")
    return gz.rpc("incidents", "v1.2", "getIncident", {"id": a.id})   # param name TODO-verify (as WYRE-AI sends it)


def cmd_endpoints(gz, a):
    params = {"isManaged": True}
    if a.name:
        if len(a.name) < 3:
            die("--name needs at least 3 characters", 2)
        params["filters"] = {"details": {"name": a.name}}
    if a.parent:
        params["parentId"] = a.parent
    items = gz.paged("network", "v1.1", "getEndpointsList", params, a.limit, per_page=min(1000, max(1, a.limit)))
    return {"count": len(items), "endpoints": items}


def cmd_endpoint(gz, a):
    need_hex24(a.id, "endpoint id")
    return gz.rpc("network", "v1.0", "getManagedEndpointDetails", {"endpointId": a.id})


def cmd_quarantine(gz, a):
    params = {}
    if a.endpoint:
        params["endpointId"] = a.endpoint
    items = gz.paged("quarantine/computers", "v1.0", "getQuarantineItemsList", params, a.limit)
    return {"endpoint": a.endpoint, "count": len(items), "items": items}


def cmd_blocklist(gz, a):
    items = gz.paged("incidents", "v1.2", "getBlocklistItems", {}, a.limit)
    if a.hash:
        h = a.hash.lower()
        items = [i for i in items if h in json.dumps(i).lower()]
    return {"count": len(items), "items": items}


def cmd_policies(gz, a):
    if a.id:
        return gz.rpc("policies", "v1.0", "getPolicyDetails", {"policyId": a.id})
    items = gz.paged("policies", "v1.0", "getPoliciesList", {}, a.limit)
    return {"count": len(items), "policies": items}


def cmd_rules(gz, a):
    return gz.rpc("incidents", "v1.0", "getCustomRulesList", {})


def cmd_rpc(gz, a):
    if not re.match(r"^(get|list)", a.method):
        die("rpc only allows get*/list* methods (read-only); use the gated subcommands for actions", 2)
    try:
        params = json.loads(a.params) if a.params else {}
    except ValueError as exc:
        die("--params is not valid JSON: %s" % exc, 2)
    return gz.rpc(a.area, a.version, a.method, params)


# --- tier C subcommands (dry run by default) --------------------------------

def gated(a, target, plan, run, verify):
    plan.update({"tier": "C", "target": target})
    if not a.execute or a.confirm != target:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires human approval, then --execute --confirm %s" % target
        return plan
    return {"executed": True, "request": plan, "response": run(), "verify": verify}


def cmd_isolate(gz, a, restore=False):
    need_hex24(a.endpoint_id, "endpoint id")
    method = "createRestoreEndpointFromIsolationTask" if restore else "createIsolateEndpointTask"
    params = {"endpointId": a.endpoint_id}
    plan = {"action": method, "area": "incidents", "version": "v1.1", "params": params}
    return gated(a, a.endpoint_id, plan, lambda: gz.rpc("incidents", "v1.1", method, params),
                 "run `endpoint %s` and check isIsolated" % a.endpoint_id)


def cmd_block_hash(gz, a):
    h = a.hash.lower()
    if re.fullmatch(r"[0-9a-f]{64}", h):
        hash_type = 1
    elif re.fullmatch(r"[0-9a-f]{32}", h):
        hash_type = 2
    else:
        die("hash must be SHA256 (64 hex) or MD5 (32 hex)", 2)
    params = {"hashType": hash_type, "hashList": [h], "sourceInfo": a.source_info}
    plan = {"action": "addToBlocklist", "area": "incidents", "version": "v1.2", "params": params,
            "rollback": "removeFromBlocklist (item id from `blocklist --hash %s`)" % h}
    return gated(a, a.hash, plan, lambda: gz.rpc("incidents", "v1.2", "addToBlocklist", params),
                 "run `blocklist --hash %s`" % h)


def main():
    p = argparse.ArgumentParser(description="Bitdefender GravityZone Public API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("incidents", help="list incidents (getIncidentsList, incidents v1.2; filters on lastUpdated)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=100)
    s.add_argument("--status", help="open,in_progress,closed,false_positive,closed_mdr_reviewed")
    s.add_argument("--priority", help="unknown,low,medium,high,critical")
    s.add_argument("--type", help="incident (endpoint) or extendedIncident (organization/XDR)")
    s.add_argument("--main-action", help="reported,blocked,partially_blocked")
    s.add_argument("--endpoint", help="endpoint ID")
    s.add_argument("--include-children", action="store_true", help="include managed child companies")

    s = sub.add_parser("incident", help="get one incident (getIncident)")
    s.add_argument("id")

    s = sub.add_parser("endpoints", help="list managed endpoints (getEndpointsList, network v1.1)")
    s.add_argument("--name", help="name filter, >= 3 characters")
    s.add_argument("--parent", help="group/company ID")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("endpoint", help="endpoint details (getManagedEndpointDetails)")
    s.add_argument("id")

    s = sub.add_parser("quarantine", help="quarantine items (quarantine/computers)")
    s.add_argument("--endpoint", help="endpoint ID; omit for all endpoints")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("blocklist", help="Blocklist items (getBlocklistItems)")
    s.add_argument("--hash", help="client-side filter for one hash")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("policies", help="list policies, or one policy with --id")
    s.add_argument("--id")
    s.add_argument("--limit", type=int, default=200)

    sub.add_parser("rules", help="custom detection rules (getCustomRulesList)")

    s = sub.add_parser("rpc", help="raw read-only call: rpc <area> <method> [--version v1.0] [--params JSON]")
    s.add_argument("area", help="e.g. network, incidents, policies, reports, quarantine/computers")
    s.add_argument("method", help="must start with get or list")
    s.add_argument("--version", default="v1.0")
    s.add_argument("--params", default=None)

    for name, helptext in (("isolate", "TIER C: isolate an endpoint"), ("restore", "TIER C: restore from isolation")):
        s = sub.add_parser(name, help=helptext + " (dry run unless --execute --confirm <endpointId>)")
        s.add_argument("endpoint_id")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", default=None, help="must equal the endpoint ID")

    s = sub.add_parser("block-hash", help="TIER C: add a SHA256/MD5 to the Blocklist (dry run unless --execute --confirm <hash>)")
    s.add_argument("hash")
    s.add_argument("--source-info", default="added by blue-team agent", help="reason / case ID")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the hash")

    a = p.parse_args()
    gz = GravityZone()
    handlers = {
        "incidents": cmd_incidents, "incident": cmd_incident, "endpoints": cmd_endpoints, "endpoint": cmd_endpoint,
        "quarantine": cmd_quarantine, "blocklist": cmd_blocklist, "policies": cmd_policies, "rules": cmd_rules,
        "rpc": cmd_rpc, "isolate": cmd_isolate, "restore": lambda g, x: cmd_isolate(g, x, restore=True),
        "block-hash": cmd_block_hash,
    }
    print(json.dumps(handlers[a.cmd](gz, a), indent=2, default=str))


if __name__ == "__main__":
    main()
