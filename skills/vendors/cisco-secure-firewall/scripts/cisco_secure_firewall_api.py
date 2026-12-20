#!/usr/bin/env python3
"""cisco_secure_firewall_api.py - small read-first CLI for Cisco Secure Firewall (FMC) and Cisco Umbrella.

Status: NOT tested against a live FMC or Umbrella org. Endpoints from Cisco's FMC REST docs and DevNet code
(https://www.cisco.com/c/en/us/support/docs/security/firepower-management-center/215918-how-to-generate-authentication-token-for.html,
https://developer.cisco.com/docs/cisco-security-cloud-control-firewall-manager/) and the Umbrella API docs
(https://developer.cisco.com/docs/cloud-security/), checked 2026-12. See references/api.md.

Environment:
  FMC_BASE_URL, FMC_USERNAME, FMC_PASSWORD   FMC API user (read-only role by default)
  FMC_DOMAIN_UUID                            optional; otherwise taken from the token response
  FMC_VERIFY_SSL                             "false" disables TLS verification (labs only)
  UMBRELLA_API_KEY, UMBRELLA_API_SECRET      Umbrella API key (read-only by default)
  UMBRELLA_BASE_URL                          default https://api.umbrella.com

Permissions per subcommand:
  fmc-*                     FMC read-only role
  umbrella-dns/proxy/firewall   reports.granularEvents:read
  umbrella-lists/list       policies.destinationLists:read, policies.destinations:read
  umbrella-domain           investigate.investigate:read (tier E: public domains only)
  fmc-block-ip   (tier C)   FMC object-management write -- separate response user
  umbrella-block (tier C)   policies.destinations:write -- separate response key

Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Response actions print a dry run unless --execute and --confirm <target> are both given.
Standard library only.
"""
import argparse
import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def send(req, ctx=None, want_headers=False):
    for attempt in range(MAX_RETRIES):
        try:
            with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
                raw = resp.read()
                body = json.loads(raw) if raw else {}
                return (body, resp.headers) if want_headers else body
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < MAX_RETRIES - 1:
                ra = e.headers.get("Retry-After")
                wait = int(ra) if ra and ra.isdigit() else 2 ** attempt
                wait = max(1, min(60, wait))
                print(json.dumps({"warning": "HTTP 429, backing off", "seconds": wait}), file=sys.stderr)
                time.sleep(wait)
                continue
            detail = e.read().decode("utf-8", "replace")[:2000]
            die("HTTP %s on %s: %s" % (e.code, req.full_url.split("?")[0], detail))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)
    die("gave up after %d retries" % MAX_RETRIES)


class FMC:
    def __init__(self):
        self.base = (os.environ.get("FMC_BASE_URL") or "").rstrip("/")
        self.user = os.environ.get("FMC_USERNAME")
        self.pw = os.environ.get("FMC_PASSWORD")
        if not (self.base and self.user and self.pw):
            die("FMC_BASE_URL, FMC_USERNAME and FMC_PASSWORD must be set")
        self.ctx = None
        if os.environ.get("FMC_VERIFY_SSL", "true").lower() == "false":
            self.ctx = ssl._create_unverified_context()
        self.token = None
        self.token_exp = 0
        self.domain = os.environ.get("FMC_DOMAIN_UUID")

    def _auth(self):
        if self.token and time.time() < self.token_exp:
            return
        basic = base64.b64encode(("%s:%s" % (self.user, self.pw)).encode()).decode()
        req = urllib.request.Request(self.base + "/api/fmc_platform/v1/auth/generatetoken", data=b"",
                                     method="POST", headers={"Authorization": "Basic " + basic, "User-Agent": UA})
        _, headers = send(req, self.ctx, want_headers=True)
        self.token = headers.get("X-auth-access-token")
        if not self.token:
            die("FMC returned no X-auth-access-token")
        self.domain = self.domain or headers.get("DOMAIN_UUID")
        self.token_exp = time.time() + 25 * 60  # token lives 30 min
        if not self.domain:
            die("no DOMAIN_UUID; set FMC_DOMAIN_UUID")

    def call(self, method, path, params=None, body=None):
        self._auth()
        url = "%s/api/fmc_config/v1/domain/%s%s" % (self.base, self.domain, path)
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        headers = {"X-auth-access-token": self.token, "Accept": "application/json", "User-Agent": UA}
        if data is not None:
            headers["Content-Type"] = "application/json"
        return send(urllib.request.Request(url, data=data, method=method, headers=headers), self.ctx)

    def items(self, path, limit, params=None, expanded=True):
        out, offset = [], 0
        while len(out) < limit:
            p = dict(params or {})
            p.update({"offset": offset, "limit": min(1000, limit - len(out))})
            if expanded:
                p["expanded"] = "true"
            r = self.call("GET", path, p)
            batch = r.get("items") or []
            out.extend(batch)
            offset += len(batch)
            pages = (r.get("paging") or {})
            if not batch or offset >= pages.get("count", 0):
                break
        return out


class Umbrella:
    def __init__(self):
        self.base = os.environ.get("UMBRELLA_BASE_URL", "https://api.umbrella.com").rstrip("/")
        self.key = os.environ.get("UMBRELLA_API_KEY")
        self.secret = os.environ.get("UMBRELLA_API_SECRET")
        if not self.key or not self.secret:
            die("UMBRELLA_API_KEY and UMBRELLA_API_SECRET must be set")
        self.token = None
        self.token_exp = 0

    def _auth(self):
        if self.token and time.time() < self.token_exp - 60:
            return
        basic = base64.b64encode(("%s:%s" % (self.key, self.secret)).encode()).decode()
        req = urllib.request.Request(self.base + "/auth/v2/token", data=b"grant_type=client_credentials",
                                     method="POST", headers={"Authorization": "Basic " + basic,
                                                             "Content-Type": "application/x-www-form-urlencoded",
                                                             "Accept": "application/json", "User-Agent": UA})
        body = send(req)
        self.token = body.get("access_token")
        if not self.token:
            die("Umbrella token request returned no access_token")
        self.token_exp = time.time() + int(body.get("expires_in", 3600))

    def call(self, method, path, params=None, body=None):
        self._auth()
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json", "User-Agent": UA}
        if data is not None:
            headers["Content-Type"] = "application/json"
        return send(urllib.request.Request(url, data=data, method=method, headers=headers))

    def activity(self, kind, a, extra=None):
        out, offset, page = [], 0, 500
        while len(out) < a.limit:
            params = {"from": a.since, "to": a.until, "limit": min(page, a.limit - len(out)), "offset": offset}
            params.update(extra or {})
            r = self.call("GET", "/reports/v2/activity" + ("/" + kind if kind else ""), params)
            batch = r.get("data") or []
            out.extend(batch)
            offset += len(batch)
            if len(batch) < params["limit"]:
                break
        return {"type": kind or "all", "from": a.since, "to": a.until, "count": len(out), "events": out}


# ---------------- FMC subcommands ----------------
def cmd_fmc_devices(a):
    return {"devices": FMC().items("/devices/devicerecords", a.limit)}


def cmd_fmc_policies(a):
    return {"policies": FMC().items("/policy/accesspolicies", a.limit, expanded=False)}


def cmd_fmc_rules(a):
    f = FMC()
    rules = f.items("/policy/accesspolicies/%s/accessrules" % urllib.parse.quote(a.policy_id), a.limit)
    return {"policy_id": a.policy_id, "count": len(rules), "rules": rules}


def _flat(o):
    return json.dumps(o, default=str).lower()


def cmd_fmc_find_rules(a):
    """Naive text match of an IP/FQDN/object name across expanded rules (literal values and object names).
    It does not resolve CIDR containment or nested groups: use the MCP find_rules_by_ip_or_fqdn for that."""
    f = FMC()
    policies = f.items("/policy/accesspolicies", 200, expanded=False)
    if a.policy_id:
        policies = [p for p in policies if p.get("id") == a.policy_id]
    needle = a.indicator.lower()
    hits = []
    for p in policies:
        for r in f.items("/policy/accesspolicies/%s/accessrules" % p["id"], 5000):
            if needle in _flat({k: r.get(k) for k in ("sourceNetworks", "destinationNetworks", "urls", "name")}):
                hits.append({"policy": p.get("name"), "policy_id": p["id"], "rule": r.get("name"),
                             "rule_id": r.get("id"), "action": r.get("action"), "enabled": r.get("enabled")})
    return {"indicator": a.indicator, "match": "literal-text", "count": len(hits), "rules": hits,
            "note": "Literal match only; nested groups and CIDR containment are not resolved."}


def cmd_fmc_objects(a):
    kinds = {"hosts": "/object/hosts", "networks": "/object/networks", "networkgroups": "/object/networkgroups",
             "fqdns": "/object/fqdns", "urls": "/object/urls", "dynamicobjects": "/object/dynamicobjects"}
    params = {"filter": a.filter} if a.filter else None
    return {"type": a.type, "objects": FMC().items(kinds[a.type], a.limit, params)}


def cmd_fmc_pending(a):
    return {"deployable_devices": FMC().items("/deployment/deployabledevices", 500)}


def cmd_fmc_block_ip(a):
    action = "remove" if a.remove else "add"
    path = "/object/dynamicobjects/%s/mappings" % urllib.parse.quote(a.object_id)
    plan = {"action": "fmc dynamic object mapping " + action, "tier": "C", "method": "PUT",
            "endpoint": path + "?action=" + action, "object_id": a.object_id, "mappings": a.ips}
    target = ",".join(a.ips)
    if not a.execute or a.confirm != target:
        plan.update({"dry_run": True,
                     "note": "Not executed. Requires human approval, then --execute --confirm '%s'" % target})
        return plan
    r = FMC().call("PUT", path, {"action": action}, {"mappings": a.ips})
    return {"executed": True, "request": plan, "response": r,
            "verify": "GET %s and confirm the IPs are %s" % (path, "absent" if a.remove else "present"),
            "rollback": "same command with %s" % ("no --remove" if a.remove else "--remove")}


# ---------------- Umbrella subcommands ----------------
def cmd_umbrella_activity(kind):
    def run(a):
        extra = {}
        for k in ("domains", "verdict", "identityids", "threats", "urls"):
            v = getattr(a, k, None)
            if v:
                extra[k] = v
        return Umbrella().activity(kind, a, extra)
    return run


def cmd_umbrella_lists(a):
    return Umbrella().call("GET", "/policies/v2/destinationlists", {"limit": 100, "page": 1})


def cmd_umbrella_list(a):
    u = Umbrella()
    out, page = [], 1
    while len(out) < a.limit:
        r = u.call("GET", "/policies/v2/destinationlists/%s/destinations" % urllib.parse.quote(a.list_id),
                   {"page": page, "limit": 100})
        batch = r.get("data") or []
        out.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return {"list_id": a.list_id, "count": len(out), "destinations": out[: a.limit]}


def cmd_umbrella_domain(a):
    path = "/investigate/v2/domains/categorization/%s" % urllib.parse.quote(a.domain, safe="")
    return Umbrella().call("GET", path, {"showLabels": "true"})


def cmd_umbrella_block(a):
    path = "/policies/v2/destinationlists/%s/destinations" % urllib.parse.quote(a.list_id)
    body = [{"destination": d, "comment": a.comment} for d in a.destinations]
    target = ",".join(a.destinations)
    plan = {"action": "umbrella add to destination list", "tier": "C", "method": "POST", "endpoint": path,
            "body": body}
    if len(body) > 500:
        die("max 500 destinations per request")
    if not a.execute or a.confirm != target:
        plan.update({"dry_run": True,
                     "note": "Not executed. Requires human approval, then --execute --confirm '%s'" % target})
        return plan
    r = Umbrella().call("POST", path, body=body)
    return {"executed": True, "request": plan, "response": r,
            "verify": "umbrella-list %s and check the destinations are present" % a.list_id,
            "rollback": "DELETE %s/remove with the destination IDs (see references/api.md)" % path}


def main():
    p = argparse.ArgumentParser(description="Cisco Secure Firewall (FMC) + Umbrella API helper (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("fmc-devices", help="managed FTD devices")
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("fmc-policies", help="access control policies")
    s.add_argument("--limit", type=int, default=200)
    s = sub.add_parser("fmc-rules", help="access rules of one policy (expanded)")
    s.add_argument("policy_id")
    s.add_argument("--limit", type=int, default=5000)
    s = sub.add_parser("fmc-find-rules", help="literal search of an IP/FQDN/object name across rules")
    s.add_argument("indicator")
    s.add_argument("--policy-id", default=None)
    s = sub.add_parser("fmc-objects", help="list objects of a type")
    s.add_argument("type", choices=["hosts", "networks", "networkgroups", "fqdns", "urls", "dynamicobjects"])
    s.add_argument("--filter", default=None, help="FMC filter, e.g. nameOrValue:10.1.2.3 (TODO-verify per type)")
    s.add_argument("--limit", type=int, default=1000)
    sub.add_parser("fmc-pending", help="devices with undeployed changes")

    s = sub.add_parser("fmc-block-ip", help="TIER C: add/remove IPs on a SOC block dynamic object (dry run by default)")
    s.add_argument("object_id")
    s.add_argument("ips", nargs="+")
    s.add_argument("--remove", action="store_true", help="rollback: remove the mappings")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the comma-joined IP list")

    for name, kind, extras in (("umbrella-dns", "dns", ("domains", "verdict", "identityids", "threats")),
                               ("umbrella-proxy", "proxy", ("domains", "urls", "verdict", "identityids")),
                               ("umbrella-firewall", "firewall", ("verdict", "identityids")),
                               ("umbrella-activity", "", ("domains", "verdict"))):
        s = sub.add_parser(name, help="Umbrella %s activity" % (kind or "all"))
        s.add_argument("--since", default="-24hours", help="epoch ms or relative, e.g. -24hours, -7days")
        s.add_argument("--until", default="now")
        s.add_argument("--limit", type=int, default=500)
        for e in extras:
            s.add_argument("--" + e, default=None)
        s.set_defaults(kind=kind)

    sub.add_parser("umbrella-lists", help="destination lists")
    s = sub.add_parser("umbrella-list", help="destinations in one list")
    s.add_argument("list_id")
    s.add_argument("--limit", type=int, default=1000)
    s = sub.add_parser("umbrella-domain", help="Investigate categorization (tier E: public domains only)")
    s.add_argument("domain")

    s = sub.add_parser("umbrella-block", help="TIER C: add domains/URLs to a Block destination list (dry run by default)")
    s.add_argument("list_id")
    s.add_argument("destinations", nargs="+")
    s.add_argument("--comment", default="SOC block")
    s.add_argument("--execute", action="store_true")
    s.add_argument("--confirm", default=None, help="must equal the comma-joined destinations")

    a = p.parse_args()
    handlers = {
        "fmc-devices": cmd_fmc_devices, "fmc-policies": cmd_fmc_policies, "fmc-rules": cmd_fmc_rules,
        "fmc-find-rules": cmd_fmc_find_rules, "fmc-objects": cmd_fmc_objects, "fmc-pending": cmd_fmc_pending,
        "fmc-block-ip": cmd_fmc_block_ip,
        "umbrella-dns": cmd_umbrella_activity("dns"), "umbrella-proxy": cmd_umbrella_activity("proxy"),
        "umbrella-firewall": cmd_umbrella_activity("firewall"), "umbrella-activity": cmd_umbrella_activity(""),
        "umbrella-lists": cmd_umbrella_lists, "umbrella-list": cmd_umbrella_list,
        "umbrella-domain": cmd_umbrella_domain, "umbrella-block": cmd_umbrella_block,
    }
    print(json.dumps(handlers[a.cmd](a), indent=2, default=str))


if __name__ == "__main__":
    main()
