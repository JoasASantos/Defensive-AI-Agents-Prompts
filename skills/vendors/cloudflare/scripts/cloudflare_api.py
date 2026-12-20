#!/usr/bin/env python3
"""cloudflare_api.py: read-first Cloudflare API helper for blue-team agents.

Status: NOT tested against a live account. Python 3 standard library only.
Docs: https://developers.cloudflare.com/api/  and  https://developers.cloudflare.com/analytics/graphql-api/

Environment:
  CLOUDFLARE_API_TOKEN_READ      read token (Zone Read, Firewall Services Read, Analytics Read,
                                 Account Filter Lists Read, Zero Trust Read / Access: Audit Logs Read, Account Settings Read)
  CLOUDFLARE_API_TOKEN_RESPONSE  response token, only for --execute actions
                                 (Account Filter Lists Edit, Account Firewall Access Rules Write,
                                  Access: Organizations, Identity Providers, and Groups Write)
  CLOUDFLARE_ACCOUNT_ID          default account ID (optional; or --account-id)

Examples:
  cloudflare_api.py zones
  cloudflare_api.py waf-events --zone-id Z --since 2h --limit 200 --ip 203.0.113.7
  cloudflare_api.py audit-logs --since 24h
  cloudflare_api.py access-logs --since 24h --email jdoe@example.com
  cloudflare_api.py block-ip 203.0.113.7 --list-id L --comment "IR-123"            # dry run
  cloudflare_api.py block-ip 203.0.113.7 --list-id L --execute --confirm 203.0.113.7
Response actions are tier C: they print the planned request unless --execute and a matching --confirm are given.
"""
from __future__ import annotations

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

BASE = "https://api.cloudflare.com/client/v4"
UA = "defensive-ai-agents-cloudflare/1.0"


def die(msg: str, code: int = 2) -> None:
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def token(response: bool = False) -> str:
    name = "CLOUDFLARE_API_TOKEN_RESPONSE" if response else "CLOUDFLARE_API_TOKEN_READ"
    val = os.environ.get(name)
    if not val:
        die(f"missing environment variable {name}")
    return val


def since_to_iso(since: str) -> str:
    m = re.fullmatch(r"(\d+)([mhd])", since)
    if not m:
        return since  # assume ISO 8601 already
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[unit]
    return (datetime.now(timezone.utc) - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def request(method: str, path: str, params: dict | None = None, body=None, response_token: bool = False,
            retries: int = 5) -> dict:
    url = path if path.startswith("http") else BASE + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {token(response_token)}")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", UA)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < retries - 1:
                wait = int(exc.headers.get("retry-after", "0") or 0) or min(60, 2 ** (attempt + 2))
                print(f"429 rate limited, sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            detail = exc.read().decode(errors="replace")[:2000]
            die(f"HTTP {exc.code} {method} {path}: {detail}", 1)
        except urllib.error.URLError as exc:
            die(f"network error: {exc.reason}", 1)
    die("retries exhausted", 1)
    return {}


def paged(path: str, params: dict | None = None, limit: int = 1000, per_page: int = 100) -> list:
    """Cloudflare v4 page/per_page pagination using result_info.total_pages."""
    params = dict(params or {})
    out, page = [], 1
    while len(out) < limit:
        params.update({"page": page, "per_page": min(per_page, limit)})
        res = request("GET", path, params)
        items = res.get("result") or []
        out.extend(items)
        info = res.get("result_info") or {}
        total_pages = info.get("total_pages")
        if not items or (total_pages is not None and page >= total_pages) or (total_pages is None and len(items) < params["per_page"]):
            break
        page += 1
    return out[:limit]


def account(args) -> str:
    acc = args.account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    if not acc:
        die("account ID required: --account-id or CLOUDFLARE_ACCOUNT_ID")
    return acc


def emit(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


# ---------------- read commands ----------------

def cmd_zones(args):
    emit(paged("/zones", {"name": args.name}, limit=args.limit))


def cmd_dns_records(args):
    emit(paged(f"/zones/{args.zone_id}/dns_records", {"name": args.name, "type": args.type}, limit=args.limit))


def cmd_rulesets(args):
    res = request("GET", f"/zones/{args.zone_id}/rulesets")
    emit(res.get("result", res))


def cmd_lists(args):
    res = request("GET", f"/accounts/{account(args)}/rules/lists")
    emit(res.get("result", res))


def cmd_gateway_rules(args):
    res = request("GET", f"/accounts/{account(args)}/gateway/rules")
    emit(res.get("result", res))


def cmd_audit_logs(args):
    params = {"since": since_to_iso(args.since), "actor.email": args.actor_email, "direction": "desc"}
    emit(paged(f"/accounts/{account(args)}/audit_logs", params, limit=args.limit, per_page=1000))


def cmd_access_logs(args):
    params = {"since": since_to_iso(args.since), "email": args.email, "direction": "desc"}
    emit(paged(f"/accounts/{account(args)}/access/logs/access_requests", params, limit=args.limit, per_page=100))


GQL_WAF = """query ListFirewallEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: uint64) {
  viewer { zones(filter: { zoneTag: $zoneTag }) {
    firewallEventsAdaptive(filter: $filter, limit: $limit, orderBy: [datetime_DESC]) {
      datetime action source ruleId description rayName clientIP clientAsn clientASNDescription
      clientCountryName clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath
      clientRequestQuery userAgent edgeResponseStatus
    } } } }"""


def cmd_waf_events(args):
    flt = {"datetime_geq": since_to_iso(args.since),
           "datetime_leq": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if args.ip:
        flt["clientIP"] = args.ip
    if args.action:
        flt["action"] = args.action
    if args.host:
        flt["clientRequestHTTPHost"] = args.host
    body = {"query": GQL_WAF, "variables": {"zoneTag": args.zone_id, "filter": flt, "limit": args.limit}}
    res = request("POST", "/graphql", body=body)
    if res.get("errors"):
        die(f"GraphQL errors: {json.dumps(res['errors'])[:2000]}", 1)
    zones = (((res.get("data") or {}).get("viewer") or {}).get("zones") or [])
    emit(zones[0].get("firewallEventsAdaptive", []) if zones else [])


# ---------------- response commands (tier C) ----------------

def gated(args, target: str, method: str, path: str, body) -> None:
    plan = {"tier": "C", "method": method, "url": BASE + path, "body": body, "target": target}
    if not args.execute:
        emit({"dry_run": True, "would_execute": plan,
              "how_to_run": f"add --execute --confirm \"{target}\" after human approval"})
        return
    if args.confirm != target:
        die(f"--confirm must equal the target exactly ({target!r}); refusing to act")
    res = request(method, path, body=body, response_token=True)
    emit({"executed": plan, "response": res,
          "verify": "re-read the list/rule and check Security Events for the target",
          "rollback": "delete the list item / access rule created (see references/api.md)"})


def cmd_block_ip(args):
    note = args.comment or "blocked by blue-team agent after approval"
    if args.list_id:
        path = f"/accounts/{account(args)}/rules/lists/{args.list_id}/items"
        body = [{"ip": args.ip, "comment": note}]
    else:
        scope = f"/zones/{args.zone_id}" if args.zone_id else f"/accounts/{account(args)}"
        path = f"{scope}/firewall/access_rules/rules"
        target = "ip6" if ":" in args.ip else ("ip_range" if "/" in args.ip else "ip")
        body = {"mode": args.mode, "configuration": {"target": target, "value": args.ip}, "notes": note}
    gated(args, args.ip, "POST", path, body)


def cmd_revoke_access_user(args):
    gated(args, args.email, "POST", f"/accounts/{account(args)}/access/organizations/revoke_user",
          {"email": args.email})


def main() -> None:
    p = argparse.ArgumentParser(description="Cloudflare read-first API helper (JSON to stdout)")
    p.add_argument("--account-id")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("zones"); s.add_argument("--name"); s.add_argument("--limit", type=int, default=500); s.set_defaults(fn=cmd_zones)
    s = sub.add_parser("dns-records"); s.add_argument("zone_id"); s.add_argument("--name"); s.add_argument("--type")
    s.add_argument("--limit", type=int, default=2000); s.set_defaults(fn=cmd_dns_records)
    s = sub.add_parser("rulesets"); s.add_argument("zone_id"); s.set_defaults(fn=cmd_rulesets)
    s = sub.add_parser("lists"); s.set_defaults(fn=cmd_lists)
    s = sub.add_parser("gateway-rules"); s.set_defaults(fn=cmd_gateway_rules)
    s = sub.add_parser("audit-logs"); s.add_argument("--since", default="24h"); s.add_argument("--actor-email")
    s.add_argument("--limit", type=int, default=1000); s.set_defaults(fn=cmd_audit_logs)
    s = sub.add_parser("access-logs"); s.add_argument("--since", default="24h"); s.add_argument("--email")
    s.add_argument("--limit", type=int, default=500); s.set_defaults(fn=cmd_access_logs)
    s = sub.add_parser("waf-events"); s.add_argument("--zone-id", required=True); s.add_argument("--since", default="1h")
    s.add_argument("--ip"); s.add_argument("--action", help="block, managed_challenge, log, ...")
    s.add_argument("--host"); s.add_argument("--limit", type=int, default=100); s.set_defaults(fn=cmd_waf_events)

    s = sub.add_parser("block-ip", help="tier C: add IP to a List (preferred) or create an IP Access rule")
    s.add_argument("ip"); s.add_argument("--list-id"); s.add_argument("--zone-id")
    s.add_argument("--mode", default="block", choices=["block", "managed_challenge", "challenge", "js_challenge"])
    s.add_argument("--comment"); s.add_argument("--execute", action="store_true"); s.add_argument("--confirm")
    s.set_defaults(fn=cmd_block_ip)
    s = sub.add_parser("revoke-access-user", help="tier C: revoke a user's Cloudflare Access tokens")
    s.add_argument("email"); s.add_argument("--execute", action="store_true"); s.add_argument("--confirm")
    s.set_defaults(fn=cmd_revoke_access_user)

    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
