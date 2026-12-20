#!/usr/bin/env python3
"""Trend Vision One (XDR) API v3.0 helper for AI agents (stdlib only).

Status: NOT tested against a live tenant. Endpoint paths and headers were confirmed (2026-12) in Trend Micro's own
official MCP server source (https://github.com/trendmicro/vision-one-mcp-server, internal/v1client) and the
Automation Center guides (https://automation.trendmicro.com/xdr/Guides/Authentication/).
API reference: https://automation.trendmicro.com/xdr/api-v3

Auth: API key as bearer token (Administration > API Keys; each key is bound to a user role).
  Read key  (env TREND_VISION_ONE_API_KEY): role with view/search on Workbench, Search, Observed Attack Techniques,
            Endpoint Inventory, Suspicious Object Management (view), Response Management (view task list).
  Response key (env TREND_VISION_ONE_RESPONSE_API_KEY), only for tier C actions: role with Response Management
            (isolate, collect file, terminate process) and Suspicious Object Management (manage).
Region: env TREND_VISION_ONE_REGION = us | eu | jp | sg | au | in | mea | uk | ca | za | id (default us),
        or env TREND_VISION_ONE_BASE_URL to override (for example https://api.eu.xdr.trendmicro.com).

Read-only by default. Response subcommands print a dry-run plan unless given --execute AND --confirm "<target>".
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

USER_AGENT = "defensive-ai-agents-prompts/1.0"
SEARCH_SOURCES = {
    "endpoint": "endpointActivities", "network": "networkActivities", "email": "emailActivities",
    "detections": "detections", "cloud": "cloudActivities", "identity": "identityActivities",
    "mobile": "mobileActivities", "container": "containerActivities",
}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def base_url():
    override = os.environ.get("TREND_VISION_ONE_BASE_URL")
    if override:
        return override.rstrip("/")
    region = os.environ.get("TREND_VISION_ONE_REGION", "us").lower()
    if region == "us":
        return "https://api.xdr.trendmicro.com"
    if region == "jp":
        return "https://api.xdr.trendmicro.co.jp"
    if not re.fullmatch(r"[a-z]{2,4}", region):
        die("invalid TREND_VISION_ONE_REGION")
    return f"https://api.{region}.xdr.trendmicro.com"


def api_key(role):
    name = "TREND_VISION_ONE_API_KEY" if role == "read" else "TREND_VISION_ONE_RESPONSE_API_KEY"
    key = os.environ.get(name)
    if not key:
        die(f"missing environment variable {name}")
    return key


def since_to_iso(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def request(method, url, role="read", body=None, headers=None, max_retries=5):
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Authorization": f"Bearer {api_key(role)}", "Accept": "application/json", "User-Agent": USER_AGENT}
    if payload is not None:
        hdrs["Content-Type"] = "application/json;charset=utf-8"
    hdrs.update(headers or {})
    for attempt in range(max_retries + 1):
        req = urllib.request.Request(url, data=payload, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                raw = resp.read().decode("utf-8")
                data = json.loads(raw) if raw else {}
                if resp.status == 207 or "Operation-Location" in resp.headers:
                    return {"http_status": resp.status, "operation_location": resp.headers.get("Operation-Location"),
                            "body": data}
                return data
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < max_retries:
                ra = e.headers.get("Retry-After")
                wait = int(ra) if ra and ra.isdigit() else min(60, 2 ** (attempt + 1))
                print(json.dumps({"warning": f"HTTP 429, retrying in {wait}s"}), file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"{method} {url} failed: HTTP {e.code} {e.read().decode(errors='replace')[:1000]}")
        except urllib.error.URLError as e:
            die(f"{method} {url} failed: {e.reason}")
    die("retries exhausted")


def paged(path, params, headers, limit):
    url = base_url() + path + ("?" + urllib.parse.urlencode(params) if params else "")
    items = []
    while url and len(items) < limit:
        data = request("GET", url, headers=headers)
        items.extend(data.get("items", []))
        url = data.get("nextLink")
    return items[:limit]


def cmd_alerts(a):
    params = {"startDateTime": since_to_iso(a.since), "dateTimeTarget": "createdDateTime", "orderBy": "createdDateTime desc"}
    headers = {"TMV1-Filter": a.filter} if a.filter else {}
    return paged("/v3.0/workbench/alerts", params, headers, a.limit)


def cmd_alert(a):
    return request("GET", base_url() + f"/v3.0/workbench/alerts/{urllib.parse.quote(a.id)}")


def cmd_search(a):
    params = {"startDateTime": since_to_iso(a.since), "top": str(a.top), "mode": a.mode}
    if a.select:
        params["select"] = a.select
    return paged(f"/v3.0/search/{SEARCH_SOURCES[a.source]}", params, {"TMV1-Query": a.query}, a.limit)


def cmd_endpoints(a):
    return paged("/v3.0/eiqs/endpoints", {"top": "200"}, {"TMV1-Query": a.query}, a.limit)


def cmd_oat(a):
    params = {"detectedStartDateTime": since_to_iso(a.since)}  # confirmed in vendor MCP source; OAT may also return nextBatchToken
    headers = {"TMV1-Filter": a.filter} if a.filter else {}
    return paged("/v3.0/oat/detections", params, headers, a.limit)


def cmd_suspicious_objects(a):
    headers = {"TMV1-Filter": a.filter} if a.filter else {}
    return paged("/v3.0/threatintel/suspiciousObjects", {}, headers, a.limit)


def cmd_task(a):
    return request("GET", base_url() + f"/v3.0/response/tasks/{urllib.parse.quote(a.id)}")


def gated(a, target, path, items):
    url = base_url() + path
    plan = {"dry_run": True, "tier": "C", "method": "POST", "url": url, "body": items, "target": target,
            "to_execute": f'add --execute --confirm "{target}" after human approval'}
    if not a.execute:
        return plan
    if a.confirm != target:
        die(f'refusing to act: --confirm must equal the target "{target}"', code=2)
    return {"executed": True, "tier": "C", "target": target, "result": request("POST", url, role="response", body=items),
            "verify": "poll: trend_vision_one_api.py task <taskId> until status is succeeded"}


def endpoint_item(a):
    if bool(a.agent_guid) == bool(a.endpoint_name):
        die("give exactly one of --agent-guid or --endpoint-name")
    item = {"description": a.description}
    if a.agent_guid:
        item["agentGuid"] = a.agent_guid
    else:
        item["endpointName"] = a.endpoint_name
    return item, (a.agent_guid or a.endpoint_name)


def cmd_isolate(a):
    item, target = endpoint_item(a)
    return gated(a, target, "/v3.0/response/endpoints/isolate", [item])


def cmd_restore(a):
    item, target = endpoint_item(a)
    return gated(a, target, "/v3.0/response/endpoints/restore", [item])


def cmd_terminate(a):
    item, target = endpoint_item(a)
    item["fileSha1"] = a.file_sha1
    return gated(a, target, "/v3.0/response/endpoints/terminateProcess", [item])


def cmd_collect_file(a):
    item, target = endpoint_item(a)
    item["filePath"] = a.file_path
    return gated(a, target, "/v3.0/response/endpoints/collectFile", [item])


def cmd_block(a):
    item = {a.type: a.value, "description": a.description}
    return gated(a, a.value, "/v3.0/response/suspiciousObjects", [item])


def cmd_disable_account(a):
    return gated(a, a.account, "/v3.0/response/domainAccounts/disable", [{"accountName": a.account, "description": a.description}])


def cmd_signout_account(a):
    return gated(a, a.account, "/v3.0/response/domainAccounts/signOut", [{"accountName": a.account, "description": a.description}])


def build_parser():
    p = argparse.ArgumentParser(description="Trend Vision One API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("alerts", help="List Workbench alerts")
    s.add_argument("--since", default="24h"); s.add_argument("--limit", type=int, default=100)
    s.add_argument("--filter", help="TMV1-Filter expression, e.g. \"severity eq 'critical'\"")
    s.set_defaults(fn=cmd_alerts)
    s = sub.add_parser("alert", help="Get one Workbench alert (impact scope, indicators, matched rules)")
    s.add_argument("id"); s.set_defaults(fn=cmd_alert)

    s = sub.add_parser("search", help="Search activity data (TMV1-Query)")
    s.add_argument("source", choices=sorted(SEARCH_SOURCES)); s.add_argument("query")
    s.add_argument("--since", default="24h"); s.add_argument("--limit", type=int, default=500)
    s.add_argument("--top", type=int, default=500, choices=[50, 100, 500, 1000, 5000])
    s.add_argument("--mode", default="default", choices=["default", "countOnly", "performance"])
    s.add_argument("--select", help="comma-separated fields"); s.set_defaults(fn=cmd_search)

    s = sub.add_parser("endpoints", help="Endpoint inventory (EIQS, TMV1-Query)")
    s.add_argument("query", help="e.g. \"endpointName:'WS-0142'\""); s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_endpoints)
    s = sub.add_parser("oat", help="Observed attack techniques detections")
    s.add_argument("--since", default="24h"); s.add_argument("--limit", type=int, default=200)
    s.add_argument("--filter", help="TMV1-Filter expression"); s.set_defaults(fn=cmd_oat)
    s = sub.add_parser("suspicious-objects", help="List the Suspicious Object list")
    s.add_argument("--filter"); s.add_argument("--limit", type=int, default=500); s.set_defaults(fn=cmd_suspicious_objects)
    s = sub.add_parser("task", help="Get a response task status"); s.add_argument("id"); s.set_defaults(fn=cmd_task)

    def gate(sp, endpoint=True):
        if endpoint:
            sp.add_argument("--agent-guid"); sp.add_argument("--endpoint-name")
        sp.add_argument("--description", default="SOC action (AI-assisted, human-approved)")
        sp.add_argument("--execute", action="store_true", help="actually perform the action (tier C)")
        sp.add_argument("--confirm", default="", help="must equal the target to execute")

    s = sub.add_parser("isolate", help="[tier C] Isolate an endpoint"); gate(s); s.set_defaults(fn=cmd_isolate)
    s = sub.add_parser("restore", help="[tier C] Restore an isolated endpoint"); gate(s); s.set_defaults(fn=cmd_restore)
    s = sub.add_parser("terminate-process", help="[tier C] Terminate a process by file SHA-1"); gate(s)
    s.add_argument("--file-sha1", required=True); s.set_defaults(fn=cmd_terminate)
    s = sub.add_parser("collect-file", help="[tier C] Collect a file from an endpoint"); gate(s)
    s.add_argument("--file-path", required=True); s.set_defaults(fn=cmd_collect_file)
    s = sub.add_parser("block", help="[tier C] Add to the Suspicious Object list (block)")
    s.add_argument("--type", required=True, choices=["url", "domain", "ip", "senderMailAddress", "fileSha1", "fileSha256"])
    s.add_argument("--value", required=True); gate(s, endpoint=False); s.set_defaults(fn=cmd_block)
    s = sub.add_parser("disable-account", help="[tier C] Disable an AD domain account"); s.add_argument("account")
    gate(s, endpoint=False); s.set_defaults(fn=cmd_disable_account)
    s = sub.add_parser("signout-account", help="[tier C] Force sign-out of a domain account"); s.add_argument("account")
    gate(s, endpoint=False); s.set_defaults(fn=cmd_signout_account)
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
