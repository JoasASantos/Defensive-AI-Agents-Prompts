#!/usr/bin/env python3
"""MISP REST API CLI for blue-team agents (read-only by default).

Status: not tested against a live tenant. Standard library only.
Auth: env MISP_URL, MISP_API_KEY (header "Authorization: <key>"), optional MISP_VERIFYCERT=false (lab only).
Role needed: Read Only for read subcommands; perm_sighting for `sighting`; perm_add for `add-attribute`.
Docs: https://www.misp-project.org/openapi/ (OpenAPI YAML in MISP/MISP app/webroot/doc/openapi.yaml)
Writes (`sighting`, `add-attribute`) print a dry run unless --execute and --confirm "<value>" match.
"""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def ctx():
    if os.environ.get("MISP_VERIFYCERT", "true").lower() in ("0", "false", "no"):
        print("WARNING: TLS verification disabled (MISP_VERIFYCERT=false)", file=sys.stderr)
        c = ssl.create_default_context()
        c.check_hostname = False
        c.verify_mode = ssl.CERT_NONE
        return c
    return ssl.create_default_context()


def request(method, path, body=None, retries=5):
    base, key = os.environ.get("MISP_URL"), os.environ.get("MISP_API_KEY")
    if not base or not key:
        die("MISP_URL and MISP_API_KEY must be set")
    url = base.rstrip("/") + path
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": key, "Accept": "application/json", "Content-Type": "application/json",
               "User-Agent": "defensive-ai-agents/1.0"}
    delay = 2
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120, context=ctx()) as resp:
                raw = resp.read().decode("utf-8", "replace")
                try:
                    return json.loads(raw) if raw.strip() else {}
                except json.JSONDecodeError:
                    return {"raw": raw}
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < retries:
                wait = int(e.headers.get("Retry-After") or delay)
                print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            die(f"HTTP {e.code} on {method} {path}: {e.read().decode('utf-8', 'replace')[:500]}")
        except urllib.error.URLError as e:
            die(f"Network error: {e.reason}")
    die("Retries exhausted")


def rest_search(path, flt, limit, key):
    out, page, size = [], 1, min(limit, 1000)
    while len(out) < limit:
        body = dict(flt, page=page, limit=size, returnFormat="json")
        r = request("POST", path, body)
        resp = r.get("response", r) if isinstance(r, dict) else r
        items = resp.get(key, []) if isinstance(resp, dict) else resp
        if not isinstance(items, list):
            items = []
        out += items
        if len(items) < size:
            break
        page += 1
    return out[:limit]


def common_filter(a):
    f = {}
    for k in ("value", "type", "category", "last", "org"):
        v = getattr(a, k, None)
        if v:
            f[k] = v.split(",") if k == "type" and "," in v else v
    if getattr(a, "tags", None):
        f["tags"] = a.tags.split(",")
    if getattr(a, "to_ids", False):
        f["to_ids"] = 1
    f["enforceWarninglist"] = not getattr(a, "no_warninglist", False)
    return f


def cmd_ioc(a):
    f = {"value": a.value, "includeEventTags": True, "includeSightings": True, "enforceWarninglist": False}
    return {"value": a.value, "attributes": rest_search("/attributes/restSearch", f, a.limit, "Attribute")}


def cmd_attributes(a):
    return {"filter": common_filter(a), "attributes": rest_search("/attributes/restSearch", common_filter(a), a.limit, "Attribute")}


def cmd_events(a):
    f = common_filter(a)
    f.pop("enforceWarninglist", None)
    f["metadata"] = not a.full
    r = rest_search("/events/restSearch", f, a.limit, "Event")
    return {"filter": f, "events": r}


def cmd_event(a):
    return request("GET", "/events/view/" + urllib.parse.quote(a.event_id))


def cmd_warninglist(a):
    return request("POST", "/warninglists/checkValue", list(a.values))


def cmd_export(a):
    f = {"to_ids": 1 if a.to_ids else None, "last": a.last, "enforceWarninglist": True}
    if a.types:
        f["type"] = a.types.split(",")
    f = {k: v for k, v in f.items() if v is not None}
    attrs = rest_search("/attributes/restSearch", f, a.limit, "Attribute")
    return {"filter": f, "count": len(attrs),
            "indicators": [{"type": x.get("type"), "value": x.get("value"), "event_id": x.get("event_id"),
                            "to_ids": x.get("to_ids"), "timestamp": x.get("timestamp")} for x in attrs]}


def cmd_version(a):
    return request("GET", "/servers/getVersion")


def gate(a, target, plan):
    if not a.execute or a.confirm != target:
        return {"dry_run": True, "would_do": plan,
                "how_to_execute": f'--execute --confirm "{target}" (after human approval)'}
    return None


def cmd_sighting(a):
    body = {"values": [a.value], "type": str(a.type), "source": a.source}
    plan = {"method": "POST", "path": "/sightings/add", "body": body, "tier": "R*"}
    dry = gate(a, a.value, plan)
    return dry or request("POST", "/sightings/add", body)


def cmd_add_attribute(a):
    body = {"type": a.type, "category": a.category, "value": a.value, "to_ids": a.to_ids,
            "comment": a.comment, "distribution": str(a.distribution)}
    path = "/attributes/add/" + urllib.parse.quote(a.event_id)
    plan = {"method": "POST", "path": path, "body": body, "tier": "C"}
    dry = gate(a, a.value, plan)
    return dry or request("POST", path, body)


def main():
    p = argparse.ArgumentParser(description="MISP REST client (JSON to stdout; read-only unless --execute)")
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("ioc", help="Look up one value (attributes/restSearch)"); x.add_argument("value"); x.add_argument("--limit", type=int, default=100); x.set_defaults(f=cmd_ioc)
    for name, fn in (("attributes", cmd_attributes), ("events", cmd_events)):
        x = s.add_parser(name, help=f"{name}/restSearch with filters")
        x.add_argument("--value"); x.add_argument("--type"); x.add_argument("--category"); x.add_argument("--tags")
        x.add_argument("--last", help="e.g. 7d, 12h"); x.add_argument("--org"); x.add_argument("--to-ids", action="store_true")
        x.add_argument("--no-warninglist", action="store_true"); x.add_argument("--limit", type=int, default=200)
        if name == "events":
            x.add_argument("--full", action="store_true", help="full events, not metadata only")
        x.set_defaults(f=fn)
    x = s.add_parser("event", help="GET /events/view/{id}"); x.add_argument("event_id"); x.set_defaults(f=cmd_event)
    x = s.add_parser("warninglist", help="POST /warninglists/checkValue"); x.add_argument("values", nargs="+"); x.set_defaults(f=cmd_warninglist)
    x = s.add_parser("export", help="Export IOCs for hunting"); x.add_argument("--last", default="7d"); x.add_argument("--to-ids", action="store_true"); x.add_argument("--types"); x.add_argument("--limit", type=int, default=5000); x.set_defaults(f=cmd_export)
    x = s.add_parser("version", help="GET /servers/getVersion"); x.set_defaults(f=cmd_version)
    x = s.add_parser("sighting", help="[R*] POST /sightings/add (dry run by default)"); x.add_argument("value"); x.add_argument("--type", type=int, choices=[0, 1, 2], default=0); x.add_argument("--source", default="soc-agent")
    x.add_argument("--execute", action="store_true"); x.add_argument("--confirm"); x.set_defaults(f=cmd_sighting)
    x = s.add_parser("add-attribute", help="[tier C] POST /attributes/add/{eventId} (dry run by default)")
    x.add_argument("event_id"); x.add_argument("--type", required=True); x.add_argument("--category", default="Network activity"); x.add_argument("--value", required=True)
    x.add_argument("--to-ids", action="store_true"); x.add_argument("--comment", default=""); x.add_argument("--distribution", type=int, default=0, help="0 = your organisation only")
    x.add_argument("--execute", action="store_true"); x.add_argument("--confirm"); x.set_defaults(f=cmd_add_attribute)
    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
