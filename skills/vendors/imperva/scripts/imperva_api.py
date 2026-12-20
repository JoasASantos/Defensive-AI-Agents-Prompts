#!/usr/bin/env python3
"""imperva_api.py - small read-first CLI for the Imperva (Thales) Cloud WAF APIs.

Status: NOT tested against a live account. Endpoints confirmed in the published Imperva OpenAPI files
(Cloud Application Security API, https://docs.imperva.com/bundle/cloud-application-security/page/api/api.htm),
the official Thales MCP server source (https://github.com/ThalesGroup/imperva-cloud-WAF-MCP-server) and the
official Terraform provider (https://github.com/imperva/terraform-provider-incapsula), checked 2026-12.

Environment:
  IMPERVA_API_ID, IMPERVA_API_KEY   API credentials (read-only role by default)
  IMPERVA_ACCOUNT_ID                optional caid / account_id

Permissions needed:
  sites, site-status, domains, policies, rules, visits   view permissions on sites, security, traffic
  block-ip (tier C)   separate key whose role can modify site security (ACL) settings

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
block-ip prints a dry run unless --execute and --confirm <ip> are both given. Standard library only.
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

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5
MY = "https://my.imperva.com"
API = "https://api.imperva.com"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


class Imperva:
    def __init__(self):
        self.api_id = os.environ.get("IMPERVA_API_ID")
        self.api_key = os.environ.get("IMPERVA_API_KEY")
        self.caid = os.environ.get("IMPERVA_ACCOUNT_ID")
        if not self.api_id or not self.api_key:
            die("IMPERVA_API_ID and IMPERVA_API_KEY must be set")

    def call(self, method, url, params=None, v1=False):
        if params:
            params = {k: v for k, v in params.items() if v is not None and v != ""}
            url += "?" + urllib.parse.urlencode(params)
        headers = {"x-API-Id": self.api_id, "x-API-Key": self.api_key, "Accept": "application/json",
                   "User-Agent": UA}
        data = b"" if method == "POST" else None
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        for attempt in range(MAX_RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    raw = resp.read()
                    body = json.loads(raw) if raw else {}
                    if v1 and isinstance(body, dict) and body.get("res") not in (0, "0", None):
                        die("API error res=%s: %s" % (body.get("res"), body.get("res_message")))
                    return body
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < MAX_RETRIES - 1:
                    wait = 2 ** attempt
                    ra = e.headers.get("Retry-After")
                    if ra and ra.isdigit():
                        wait = min(60, int(ra))
                    print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                    time.sleep(wait)
                    continue
                detail = e.read().decode("utf-8", "replace")[:2000]
                die("HTTP %s on %s: %s" % (e.code, url.split("?")[0], detail))
            except urllib.error.URLError as e:
                die("network error: %s" % e.reason)
        die("gave up after %d retries" % MAX_RETRIES)

    def v3_paged(self, url, params, limit, page_key="page", size_key="size", size=100):
        out, page = [], 0
        while len(out) < limit:
            p = dict(params)
            p[page_key], p[size_key] = page, min(size, limit - len(out))
            r = self.call("GET", url, p)
            batch = r.get("data") or []
            out.extend(batch)
            meta = r.get("meta") or {}
            page += 1
            total_pages = meta.get("totalPages")
            if not batch or (total_pages is not None and page >= total_pages):
                break
        return out[:limit]


def csv(v):
    return ",".join(x.strip() for x in v.split(",")) if v else None


def cmd_sites(c, a):
    data = c.v3_paged(API + "/sites-mgmt/v3/sites/extended",
                      {"caid": a.caid or c.caid, "names": csv(a.names), "siteIds": csv(a.site_ids)}, a.limit)
    return {"count": len(data), "sites": data}


def cmd_site_status(c, a):
    return c.call("POST", MY + "/api/prov/v1/sites/status", {"site_id": a.site_id}, v1=True)


def cmd_domains(c, a):
    data = c.v3_paged(API + "/site-domain-manager/v3/domains",
                      {"caid": a.caid or c.caid, "siteIds": csv(a.site_ids), "names": csv(a.names)}, a.limit)
    return {"count": len(data), "domains": data}


def cmd_policies(c, a):
    return c.call("GET", API + "/policies/v2/policies", {"caid": a.caid or c.caid, "extended": "true"})


def cmd_rules(c, a):
    data = c.v3_paged(MY + "/api/prov/v3/rules",
                      {"caid": a.caid or c.caid, "siteIds": csv(a.site_ids), "categories": csv(a.categories)},
                      a.limit, page_key="page_num", size_key="page_size")
    return {"count": len(data), "rules": data}


def cmd_visits(c, a):
    params = {"site_id": a.site_id, "time_range": a.time_range, "start": a.start, "end": a.end,
              "security": csv(a.security), "ip": a.ip, "country": a.country, "visit_id": a.visit_id,
              "list_live_visits": "true" if a.live else "false"}
    out, page = [], 0
    while len(out) < a.limit:
        p = dict(params, page_num=page, page_size=min(100, a.limit - len(out)))
        r = c.call("POST", MY + "/api/visits/v1", p, v1=True)
        batch = r.get("visits") or []
        out.extend(batch)
        page += 1
        if len(batch) < p["page_size"]:
            break
    return {"filters": {k: v for k, v in params.items() if v}, "count": len(out), "visits": out}


def current_denylist(status):
    for rule in (((status.get("security") or {}).get("acls") or {}).get("rules") or []):
        if rule.get("id") == "api.acl.blacklisted_ips":
            return list(rule.get("ips") or [])
    return []


def cmd_block_ip(c, a):
    try:
        ip = str(ipaddress.ip_network(a.ip, strict=False)) if "/" in a.ip else str(ipaddress.ip_address(a.ip))
    except ValueError:
        die("not an IP address or CIDR: %s" % a.ip, 2)
    status = c.call("POST", MY + "/api/prov/v1/sites/status", {"site_id": a.site_id}, v1=True)
    before = current_denylist(status)
    if a.remove:
        after = [x for x in before if x != ip]
    else:
        after = before + ([ip] if ip not in before else [])
    plan = {"action": "waf.block" if not a.remove else "waf.block (rollback)", "tier": "C", "site_id": a.site_id,
            "ip": ip, "endpoint": "POST /api/prov/v1/sites/configure/acl rule_id=api.acl.blacklisted_ips",
            "denylist_before": before, "denylist_after": after}
    if after == before:
        plan["note"] = "No change needed"
        return plan
    if not a.execute or a.confirm != ip:
        plan["dry_run"] = True
        plan["note"] = "Not executed. Requires human approval, then --execute --confirm %s" % ip
        return plan
    r = c.call("POST", MY + "/api/prov/v1/sites/configure/acl",
               {"site_id": a.site_id, "rule_id": "api.acl.blacklisted_ips", "ips": ",".join(after)}, v1=True)
    return {"executed": True, "plan": plan, "response": {"res": r.get("res"), "res_message": r.get("res_message")},
            "verify": "site-status %s shows the list; visits --ip %s --security api.threats.action.block_ip"
                      % (a.site_id, ip),
            "rollback": "block-ip %s --site-id %s --remove --execute --confirm %s" % (ip, a.site_id, ip)}


def main():
    p = argparse.ArgumentParser(description="Imperva Cloud WAF API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sites", help="list sites (sites-mgmt v3)")
    s.add_argument("--caid")
    s.add_argument("--names")
    s.add_argument("--site-ids")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("site-status", help="site status incl. WAF rule actions and ACLs (v1)")
    s.add_argument("site_id")

    s = sub.add_parser("domains", help="list domains (v3)")
    s.add_argument("--caid")
    s.add_argument("--site-ids")
    s.add_argument("--names")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("policies", help="account policies (v2, extended)")
    s.add_argument("--caid")

    s = sub.add_parser("rules", help="custom rules (v3)")
    s.add_argument("--caid")
    s.add_argument("--site-ids")
    s.add_argument("--categories")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("visits", help="visits with security filters (v1, max 100 per page)")
    s.add_argument("--site-id", required=True)
    s.add_argument("--time-range", default="today",
                   choices=["today", "last_7_days", "last_30_days", "last_90_days", "month_to_date", "custom"])
    s.add_argument("--start", help="epoch ms (time-range custom)")
    s.add_argument("--end", help="epoch ms (time-range custom)")
    s.add_argument("--security", help="comma list, e.g. api.threats.sql_injection,api.threats.action.block_ip")
    s.add_argument("--ip")
    s.add_argument("--country")
    s.add_argument("--visit-id")
    s.add_argument("--live", action="store_true", help="include visits still in progress")
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("block-ip", help="TIER C: add/remove an IP in a site's IP denylist (dry run by default)")
    s.add_argument("ip")
    s.add_argument("--site-id", required=True)
    s.add_argument("--remove", action="store_true", help="rollback: remove the IP from the denylist")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the IP")

    a = p.parse_args()
    c = Imperva()
    handlers = {"sites": cmd_sites, "site-status": cmd_site_status, "domains": cmd_domains,
                "policies": cmd_policies, "rules": cmd_rules, "visits": cmd_visits, "block-ip": cmd_block_ip}
    print(json.dumps(handlers[a.cmd](c, a), indent=2, default=str))


if __name__ == "__main__":
    main()
