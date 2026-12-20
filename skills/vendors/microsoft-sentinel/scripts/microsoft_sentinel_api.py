#!/usr/bin/env python3
"""microsoft_sentinel_api.py - read-first CLI for Microsoft Sentinel (ARM Microsoft.SecurityInsights + Logs query API).

Status: NOT tested against a live tenant. Endpoints follow the official docs:
  - Sentinel REST (api-version 2025-09-01): https://learn.microsoft.com/rest/api/securityinsights/
  - Logs query API: https://learn.microsoft.com/azure/azure-monitor/logs/api/request-format
Standard library only (Python 3.8+). Prints JSON to stdout, errors to stderr, non-zero exit on failure.

Auth (environment variables only):
  Either pre-obtained tokens:
    SENTINEL_ARM_TOKEN  (audience https://management.azure.com)   e.g. az account get-access-token --resource https://management.azure.com
    SENTINEL_LA_TOKEN   (audience https://api.loganalytics.io)    e.g. az account get-access-token --resource https://api.loganalytics.io
  or an app registration (OAuth2 client credentials):
    AZURE_TENANT_ID, SENTINEL_CLIENT_ID, SENTINEL_CLIENT_SECRET
Workspace:
  SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP, SENTINEL_WORKSPACE_NAME  (ARM calls)
  SENTINEL_WORKSPACE_ID   (workspace GUID, for `query`)
Optional: SENTINEL_API_VERSION (default 2025-09-01), AZURE_AUTHORITY_HOST, SENTINEL_ARM_HOST, SENTINEL_LA_HOST
  (sovereign clouds).

Required roles: read = Microsoft Sentinel Reader + Log Analytics Reader.
  update-incident / comment = Microsoft Sentinel Responder (R*).
  run-playbook = Microsoft Sentinel Playbook Operator (tier C: the playbook performs the action).
Write subcommands only print the planned request unless given --execute AND --confirm "<target id>".
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

API_VERSION = os.environ.get("SENTINEL_API_VERSION", "2025-09-01")
AUTHORITY = os.environ.get("AZURE_AUTHORITY_HOST", "https://login.microsoftonline.com").rstrip("/")
ARM = os.environ.get("SENTINEL_ARM_HOST", "https://management.azure.com").rstrip("/")
LA = os.environ.get("SENTINEL_LA_HOST", "https://api.loganalytics.io").rstrip("/")
MAX_RETRIES = 5
_TOKENS = {}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name, required=True):
    val = os.environ.get(name)
    if required and not val:
        die(f"missing environment variable {name}")
    return val


def http(method, url, headers=None, body=None, form=None):
    """HTTP with 429/503 backoff honoring Retry-After. Returns parsed JSON (or {} on empty body)."""
    data = None
    headers = dict(headers or {})
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES:
                wait = e.headers.get("Retry-After")
                delay = int(wait) if wait and wait.isdigit() else 2 ** (attempt + 1)
                print(f"HTTP {e.code}, retrying in {delay}s", file=sys.stderr)
                time.sleep(min(delay, 120))
                continue
            detail = e.read().decode(errors="replace")[:2000]
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("retries exhausted")


def token(audience):
    """Bearer token for an audience: pre-set env token, else client credentials."""
    preset = {"arm": "SENTINEL_ARM_TOKEN", "la": "SENTINEL_LA_TOKEN"}[audience]
    if os.environ.get(preset):
        return os.environ[preset]
    if audience in _TOKENS:
        return _TOKENS[audience]
    tenant = env("AZURE_TENANT_ID")
    scope = (ARM if audience == "arm" else LA) + "/.default"
    resp = http("POST", f"{AUTHORITY}/{tenant}/oauth2/v2.0/token", form={
        "grant_type": "client_credentials",
        "client_id": env("SENTINEL_CLIENT_ID"),
        "client_secret": env("SENTINEL_CLIENT_SECRET"),
        "scope": scope,
    })
    _TOKENS[audience] = resp["access_token"]
    return _TOKENS[audience]


def ws_base():
    return (f"{ARM}/subscriptions/{env('SENTINEL_SUBSCRIPTION_ID')}/resourceGroups/{env('SENTINEL_RESOURCE_GROUP')}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{env('SENTINEL_WORKSPACE_NAME')}"
            f"/providers/Microsoft.SecurityInsights")


def arm(method, path, params=None, body=None):
    q = {"api-version": API_VERSION}
    q.update(params or {})
    url = f"{ws_base()}/{path}?{urllib.parse.urlencode(q)}"
    return http(method, url, headers={"Authorization": f"Bearer {token('arm')}"}, body=body)


def arm_list(path, params=None, limit=None):
    """GET a list, following nextLink until limit."""
    out = []
    page = arm("GET", path, params)
    while True:
        out.extend(page.get("value", []))
        nxt = page.get("nextLink")
        if not nxt or (limit and len(out) >= limit):
            break
        page = http("GET", nxt, headers={"Authorization": f"Bearer {token('arm')}"})
    return out[:limit] if limit else out


def parse_since(s):
    m = re.fullmatch(r"(\d+)([mhd])", s or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_duration(s):
    m = re.fullmatch(r"(\d+)([mhd])", s or "")
    if not m:
        die("--timespan must look like 30m, 24h or 7d")
    n, unit = m.group(1), m.group(2)
    return f"PT{n}M" if unit == "m" else (f"PT{n}H" if unit == "h" else f"P{n}D")


def out(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def gated(args, target, plan):
    """Write guard: print plan unless --execute and --confirm == target."""
    if not args.execute or args.confirm != target:
        out({"dry_run": True, "would_execute": plan,
             "hint": f'rerun with --execute --confirm "{target}" after human approval'})
        return False
    return True


# ---------------- read commands ----------------
def cmd_query(a):
    body = {"query": a.kql, "timespan": iso_duration(a.timespan)}
    url = f"{LA}/v1/workspaces/{env('SENTINEL_WORKSPACE_ID')}/query"
    res = http("POST", url, headers={"Authorization": f"Bearer {token('la')}"}, body=body)
    tables = []
    for t in res.get("tables", []):
        cols = [c["name"] for c in t.get("columns", [])]
        rows = [dict(zip(cols, r)) for r in t.get("rows", [])][: a.limit]
        tables.append({"name": t.get("name"), "row_count": len(t.get("rows", [])), "rows": rows})
    out({"query": a.kql, "timespan": body["timespan"], "tables": tables})


def cmd_incidents(a):
    filters = [f"properties/createdTimeUtc ge {parse_since(a.since)}"]
    if a.severity:
        filters.append(f"properties/severity eq '{a.severity}'")
    if a.status:
        filters.append(f"properties/status eq '{a.status}'")
    params = {"$filter": " and ".join(filters), "$orderby": "properties/createdTimeUtc desc",
              "$top": str(min(a.limit, 1000))}
    out(arm_list("incidents", params, a.limit))


def cmd_incident(a):
    out(arm("GET", f"incidents/{a.id}"))


def cmd_incident_alerts(a):
    out(arm("POST", f"incidents/{a.id}/alerts"))


def cmd_incident_entities(a):
    out(arm("POST", f"incidents/{a.id}/entities"))


def cmd_incident_comments(a):
    out(arm_list(f"incidents/{a.id}/comments"))


def cmd_rules(a):
    rules = arm_list("alertRules")
    if a.brief:
        rules = [{"name": r.get("name"), "kind": r.get("kind"),
                  "displayName": r.get("properties", {}).get("displayName"),
                  "enabled": r.get("properties", {}).get("enabled"),
                  "severity": r.get("properties", {}).get("severity"),
                  "tactics": r.get("properties", {}).get("tactics")} for r in rules]
    out(rules)


def cmd_watchlists(a):
    out(arm_list("watchlists"))


def cmd_watchlist_items(a):
    items = arm_list(f"watchlists/{a.alias}/watchlistItems", limit=a.limit)
    out([i.get("properties", {}).get("itemsKeyValue", i) for i in items])


# ---------------- write commands (gated) ----------------
def cmd_update_incident(a):
    cur = arm("GET", f"incidents/{a.id}")
    props = cur.get("properties", {})
    new = {k: props.get(k) for k in ("title", "severity", "status", "description", "owner", "labels",
                                    "classification", "classificationReason", "classificationComment")
           if props.get(k) is not None}
    if a.status:
        new["status"] = a.status
    if a.severity:
        new["severity"] = a.severity
    if a.classification:
        new["classification"] = a.classification
    if a.classification_reason:
        new["classificationReason"] = a.classification_reason
    if a.classification_comment:
        new["classificationComment"] = a.classification_comment
    if a.owner_upn:
        new["owner"] = {"userPrincipalName": a.owner_upn}
    body = {"etag": cur.get("etag"), "properties": new}
    plan = {"method": "PUT", "path": f"incidents/{a.id}", "tier": "R*", "changes": {
        k: new[k] for k in new if props.get(k) != new[k]}}
    if gated(a, a.id, plan):
        out(arm("PUT", f"incidents/{a.id}", body=body))


def cmd_comment(a):
    cid = str(uuid.uuid4())
    plan = {"method": "PUT", "path": f"incidents/{a.id}/comments/{cid}", "tier": "R*", "message": a.message}
    if gated(a, a.id, plan):
        out(arm("PUT", f"incidents/{a.id}/comments/{cid}", body={"properties": {"message": a.message}}))


def cmd_run_playbook(a):
    body = {"logicAppsResourceId": a.logic_app_id}
    if os.environ.get("AZURE_TENANT_ID"):
        body["tenantId"] = os.environ["AZURE_TENANT_ID"]
    plan = {"method": "POST", "path": f"incidents/{a.id}/runPlaybook", "tier": "C (depends on playbook)",
            "body": body}
    if gated(a, a.id, plan):
        arm("POST", f"incidents/{a.id}/runPlaybook", body=body)
        out({"status": "triggered", "incident": a.id, "playbook": a.logic_app_id,
             "verify": "check the Logic App run history and the incident activity log"})


def main():
    p = argparse.ArgumentParser(description="Microsoft Sentinel read-first CLI (see module docstring).")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("query", help="Run KQL via the Logs query API")
    s.add_argument("kql")
    s.add_argument("--timespan", default="24h")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(fn=cmd_query)

    s = sub.add_parser("incidents", help="List incidents")
    s.add_argument("--since", default="24h")
    s.add_argument("--severity", choices=["High", "Medium", "Low", "Informational"])
    s.add_argument("--status", choices=["New", "Active", "Closed"])
    s.add_argument("--limit", type=int, default=100)
    s.set_defaults(fn=cmd_incidents)

    for name, fn, hlp in (("incident", cmd_incident, "Get one incident"),
                          ("incident-alerts", cmd_incident_alerts, "Alerts of an incident"),
                          ("incident-entities", cmd_incident_entities, "Entities of an incident"),
                          ("incident-comments", cmd_incident_comments, "Comments of an incident")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("id", help="incident name (GUID)")
        s.set_defaults(fn=fn)

    s = sub.add_parser("rules", help="List analytics rules")
    s.add_argument("--brief", action="store_true")
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("watchlists", help="List watchlists")
    s.set_defaults(fn=cmd_watchlists)

    s = sub.add_parser("watchlist-items", help="Items of a watchlist")
    s.add_argument("alias")
    s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_watchlist_items)

    def add_gate(sp):
        sp.add_argument("--execute", action="store_true", help="actually send the request")
        sp.add_argument("--confirm", help="must equal the incident id")

    s = sub.add_parser("update-incident", help="[R*] status/severity/classification/owner")
    s.add_argument("id")
    s.add_argument("--status", choices=["New", "Active", "Closed"])
    s.add_argument("--severity", choices=["High", "Medium", "Low", "Informational"])
    s.add_argument("--classification", choices=["Undetermined", "TruePositive", "BenignPositive", "FalsePositive"])
    s.add_argument("--classification-reason", choices=["SuspiciousActivity", "SuspiciousButExpected",
                                                       "IncorrectAlertLogic", "InaccurateData"])
    s.add_argument("--classification-comment")
    s.add_argument("--owner-upn")
    add_gate(s)
    s.set_defaults(fn=cmd_update_incident)

    s = sub.add_parser("comment", help="[R*] add an incident comment")
    s.add_argument("id")
    s.add_argument("--message", required=True)
    add_gate(s)
    s.set_defaults(fn=cmd_comment)

    s = sub.add_parser("run-playbook", help="[C] trigger a playbook on an incident")
    s.add_argument("id")
    s.add_argument("--logic-app-id", required=True, help="Logic App ARM resource id")
    add_gate(s)
    s.set_defaults(fn=cmd_run_playbook)

    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
