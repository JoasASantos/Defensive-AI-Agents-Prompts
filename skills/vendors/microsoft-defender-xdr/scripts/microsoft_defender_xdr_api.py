#!/usr/bin/env python3
"""Microsoft Defender XDR / Defender for Endpoint API helper for AI agents (stdlib only).

Status: NOT tested against a live tenant. Endpoints come from Microsoft Learn (checked 2026-12):
  Graph Security API: https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview
  Defender for Endpoint API: https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-list

Auth: OAuth2 client credentials (Entra ID app registration).
  Read app   (env AZURE_TENANT_ID, MDE_READ_CLIENT_ID, MDE_READ_CLIENT_SECRET)
    Graph application permissions: SecurityIncident.Read.All, SecurityAlert.Read.All, ThreatHunting.Read.All
    WindowsDefenderATP application permissions: Machine.Read.All, File.Read.All, User.Read.All
  Response app (env MDE_RESPONSE_CLIENT_ID, MDE_RESPONSE_CLIENT_SECRET), only for tier C actions:
    WindowsDefenderATP: Machine.Isolate, Machine.StopAndQuarantine, Machine.CollectForensics, Ti.ReadWrite.All
Optional env: MDE_API_BASE (default https://api.security.microsoft.com; regional e.g. https://eu.api.security.microsoft.com),
  GRAPH_BASE (default https://graph.microsoft.com/v1.0), AZURE_AUTHORITY (default https://login.microsoftonline.com).

Read-only by default. Response subcommands print a dry-run plan unless given --execute AND --confirm "<target>"
where <target> equals the device id (or indicator value).

Output: JSON on stdout; errors on stderr; non-zero exit code on failure.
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
from datetime import datetime, timedelta, timezone

MDE_SCOPE = "https://api.securitycenter.microsoft.com/.default"  # legacy audience still required by MDE APIs
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
USER_AGENT = "defensive-ai-agents-prompts/1.0"
_TOKENS = {}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name, required=True, default=None):
    val = os.environ.get(name, default)
    if required and not val:
        die(f"missing environment variable {name}")
    return val


def since_to_iso(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_token(scope, role="read"):
    key = (scope, role)
    if key in _TOKENS and _TOKENS[key][1] > time.time() + 60:
        return _TOKENS[key][0]
    tenant = env("AZURE_TENANT_ID")
    prefix = "MDE_READ" if role == "read" else "MDE_RESPONSE"
    client_id = env(f"{prefix}_CLIENT_ID")
    secret = env(f"{prefix}_CLIENT_SECRET")
    authority = env("AZURE_AUTHORITY", required=False, default="https://login.microsoftonline.com")
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials", "client_id": client_id,
        "client_secret": secret, "scope": scope}).encode()
    req = urllib.request.Request(f"{authority}/{tenant}/oauth2/v2.0/token", data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        die(f"token request failed: HTTP {e.code} {e.read().decode(errors='replace')[:500]}")
    except urllib.error.URLError as e:
        die(f"token request failed: {e.reason}")
    _TOKENS[key] = (data["access_token"], time.time() + int(data.get("expires_in", 3599)))
    return data["access_token"]


def request(method, url, scope, role="read", body=None, max_retries=5):
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    for attempt in range(max_retries + 1):
        headers = {"Authorization": f"Bearer {get_token(scope, role)}", "Accept": "application/json",
                   "User-Agent": USER_AGENT}
        if payload is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(url, data=payload, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=240) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < max_retries:
                retry_after = e.headers.get("Retry-After")
                wait = int(retry_after) if retry_after and retry_after.isdigit() else min(60, 2 ** (attempt + 1))
                print(json.dumps({"warning": f"HTTP {e.code}, retrying in {wait}s"}), file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"{method} {url} failed: HTTP {e.code} {e.read().decode(errors='replace')[:1000]}")
        except urllib.error.URLError as e:
            die(f"{method} {url} failed: {e.reason}")
    die("retries exhausted")


def paged_get(url, scope, limit):
    items = []
    while url and len(items) < limit:
        data = request("GET", url, scope)
        items.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
    return items[:limit]


def graph(path):
    return env("GRAPH_BASE", required=False, default="https://graph.microsoft.com/v1.0").rstrip("/") + path


def mde(path):
    return env("MDE_API_BASE", required=False, default="https://api.security.microsoft.com").rstrip("/") + path


def odata_filter(parts):
    return " and ".join(p for p in parts if p)


def cmd_incidents(a):
    flt = odata_filter([f"createdDateTime ge {since_to_iso(a.since)}",
                        f"status eq '{a.status}'" if a.status else "",
                        f"severity eq '{a.severity}'" if a.severity else ""])
    q = {"$filter": flt, "$top": str(min(a.limit, 50))}
    if a.expand_alerts:
        q["$expand"] = "alerts"
    return paged_get(graph("/security/incidents?" + urllib.parse.urlencode(q)), GRAPH_SCOPE, a.limit)


def cmd_incident(a):
    return request("GET", graph(f"/security/incidents/{urllib.parse.quote(a.id)}?$expand=alerts"), GRAPH_SCOPE)


def cmd_alerts(a):
    flt = odata_filter([f"createdDateTime ge {since_to_iso(a.since)}",
                        f"severity eq '{a.severity}'" if a.severity else "",
                        f"serviceSource eq '{a.service_source}'" if a.service_source else "",
                        f"status eq '{a.status}'" if a.status else ""])
    q = {"$filter": flt, "$top": str(min(a.limit, 2000))}
    return paged_get(graph("/security/alerts_v2?" + urllib.parse.urlencode(q)), GRAPH_SCOPE, a.limit)


def cmd_alert(a):
    return request("GET", graph(f"/security/alerts_v2/{urllib.parse.quote(a.id)}"), GRAPH_SCOPE)


def cmd_hunt(a):
    body = {"Query": a.query}
    if a.timespan:
        body["Timespan"] = a.timespan
    data = request("POST", graph("/security/runHuntingQuery"), GRAPH_SCOPE, body=body)
    results = data.get("results", [])
    return {"schema": data.get("schema", []), "row_count": len(results), "results": results[: a.limit],
            "truncated": len(results) > a.limit}


def cmd_machines(a):
    q = {"$top": str(min(a.limit, 10000))}
    if a.filter:
        q["$filter"] = a.filter
    return paged_get(mde("/api/machines?" + urllib.parse.urlencode(q)), MDE_SCOPE, a.limit)


def cmd_machine(a):
    return request("GET", mde(f"/api/machines/{urllib.parse.quote(a.id)}"), MDE_SCOPE)


def cmd_logon_users(a):
    return request("GET", mde(f"/api/machines/{urllib.parse.quote(a.id)}/logonusers"), MDE_SCOPE).get("value", [])


def cmd_file_stats(a):
    q = urllib.parse.urlencode({"lookBackHours": str(a.lookback_hours)})
    return request("GET", mde(f"/api/files/{urllib.parse.quote(a.sha1)}/stats?{q}"), MDE_SCOPE)


def gated(a, target, method, url, body, tier="C"):
    plan = {"dry_run": True, "tier": tier, "method": method, "url": url, "body": body, "target": target,
            "to_execute": f'add --execute --confirm "{target}" after human approval'}
    if not a.execute:
        return plan
    if a.confirm != target:
        die(f'refusing to act: --confirm must equal the target "{target}"', code=2)
    result = request(method, url, MDE_SCOPE, role="response", body=body)
    return {"executed": True, "tier": tier, "target": target, "result": result}


def cmd_isolate(a):
    body = {"Comment": a.comment, "IsolationType": a.type}
    return gated(a, a.id, "POST", mde(f"/api/machines/{urllib.parse.quote(a.id)}/isolate"), body)


def cmd_release(a):
    return gated(a, a.id, "POST", mde(f"/api/machines/{urllib.parse.quote(a.id)}/unisolate"), {"Comment": a.comment})


def cmd_stop_quarantine(a):
    body = {"Comment": a.comment, "Sha1": a.sha1}
    return gated(a, a.id, "POST", mde(f"/api/machines/{urllib.parse.quote(a.id)}/StopAndQuarantineFile"), body)


def cmd_collect_package(a):
    return gated(a, a.id, "POST", mde(f"/api/machines/{urllib.parse.quote(a.id)}/collectInvestigationPackage"),
                 {"Comment": a.comment}, tier="R (device-side collection)")


def cmd_add_indicator(a):
    body = {"indicatorValue": a.value, "indicatorType": a.type, "action": a.action, "title": a.title,
            "description": a.description, "severity": a.severity, "generateAlert": True}
    if a.expiration:
        body["expirationTime"] = a.expiration
    return gated(a, a.value, "POST", mde("/api/indicators"), body)


def build_parser():
    p = argparse.ArgumentParser(description="Microsoft Defender XDR API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("incidents", help="List incidents (Graph)")
    s.add_argument("--since", default="24h"); s.add_argument("--limit", type=int, default=50)
    s.add_argument("--status", choices=["active", "resolved", "redirected", "inProgress"])
    s.add_argument("--severity", choices=["informational", "low", "medium", "high"])
    s.add_argument("--expand-alerts", action="store_true"); s.set_defaults(fn=cmd_incidents)

    s = sub.add_parser("incident", help="Get one incident with alerts"); s.add_argument("id"); s.set_defaults(fn=cmd_incident)

    s = sub.add_parser("alerts", help="List alerts_v2 (Graph)")
    s.add_argument("--since", default="24h"); s.add_argument("--limit", type=int, default=100)
    s.add_argument("--severity", choices=["informational", "low", "medium", "high"])
    s.add_argument("--status", choices=["new", "inProgress", "resolved"])
    s.add_argument("--service-source", help="e.g. microsoftDefenderForEndpoint, microsoftDefenderForOffice365")
    s.set_defaults(fn=cmd_alerts)

    s = sub.add_parser("alert", help="Get one alert with evidence"); s.add_argument("id"); s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("hunt", help="Run an Advanced Hunting KQL query (Graph runHuntingQuery)")
    s.add_argument("query"); s.add_argument("--timespan", help="ISO 8601, e.g. P7D"); s.add_argument("--limit", type=int, default=1000)
    s.set_defaults(fn=cmd_hunt)

    s = sub.add_parser("machines", help="List MDE devices"); s.add_argument("--filter", help="OData, e.g. computerDnsName eq 'ws-01'")
    s.add_argument("--limit", type=int, default=100); s.set_defaults(fn=cmd_machines)
    s = sub.add_parser("machine", help="Get one MDE device"); s.add_argument("id"); s.set_defaults(fn=cmd_machine)
    s = sub.add_parser("logon-users", help="Users logged on to a device"); s.add_argument("id"); s.set_defaults(fn=cmd_logon_users)
    s = sub.add_parser("file-stats", help="Org and global prevalence of a file (SHA-1)"); s.add_argument("sha1")
    s.add_argument("--lookback-hours", type=int, default=720); s.set_defaults(fn=cmd_file_stats)

    def gate(sp):
        sp.add_argument("--execute", action="store_true", help="actually perform the action (tier C, needs approval)")
        sp.add_argument("--confirm", default="", help="must equal the target to execute")
        sp.add_argument("--comment", default="Action requested by SOC (AI-assisted, human-approved)")

    s = sub.add_parser("isolate", help="[tier C] Isolate a device"); s.add_argument("id")
    s.add_argument("--type", default="Full", choices=["Full", "Selective", "UnManagedDevice"]); gate(s); s.set_defaults(fn=cmd_isolate)
    s = sub.add_parser("release", help="[tier C] Release a device from isolation"); s.add_argument("id"); gate(s); s.set_defaults(fn=cmd_release)
    s = sub.add_parser("stop-quarantine", help="[tier C] Stop and quarantine a file on a device"); s.add_argument("id")
    s.add_argument("--sha1", required=True); gate(s); s.set_defaults(fn=cmd_stop_quarantine)
    s = sub.add_parser("collect-package", help="Collect an investigation package (device-side action)"); s.add_argument("id")
    gate(s); s.set_defaults(fn=cmd_collect_package)
    s = sub.add_parser("add-indicator", help="[tier C] Create a custom indicator (block/alert)")
    s.add_argument("--type", required=True, choices=["FileSha1", "FileMd5", "FileSha256", "CertificateThumbprint", "IpAddress", "DomainName", "Url"])
    s.add_argument("--value", required=True)
    s.add_argument("--action", default="AlertAndBlock", choices=["Alert", "Warn", "Block", "Audit", "BlockAndRemediate", "AlertAndBlock", "Allowed"])
    s.add_argument("--title", required=True); s.add_argument("--description", required=True)
    s.add_argument("--severity", default="High", choices=["Informational", "Low", "Medium", "High"])
    s.add_argument("--expiration", help="ISO 8601 expiration time"); gate(s); s.set_defaults(fn=cmd_add_indicator)
    return p


def main():
    args = build_parser().parse_args()
    if getattr(args, "limit", 1) < 1:
        die("--limit must be >= 1")
    out = args.fn(args)
    json.dump(out, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
