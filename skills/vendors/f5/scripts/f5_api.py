#!/usr/bin/env python3
"""f5_api.py: read-first F5 BIG-IP iControl REST (and Distributed Cloud) helper for blue-team agents.

Status: NOT tested against a live BIG-IP or XC tenant. Python 3 standard library only.
Docs:
  iControl REST            https://clouddocs.f5.com/api/icontrol-rest/
  Token auth               https://community.f5.com/kb/technicalarticles/demystifying-icontrol-rest-part-6-token-based-authentication/286793
  AFM address-list         https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_security_firewall_address-list.html
  Distributed Cloud APIs   https://docs.cloud.f5.com/docs-v2/platform/how-to/volt-automation/apis

Environment:
  F5_HOST                  BIG-IP management address (https://bigip.example.net or host[:port])
  F5_USER / F5_PASS        read account (role Guest/Auditor or Application Security Operations read: see README)
  F5_RESPONSE_USER / F5_RESPONSE_PASS   response account (Firewall Manager on the IR partition) for --execute actions
  F5_CA_BUNDLE             CA file for the management certificate (recommended); --insecure disables verification
  F5XC_API_URL / F5XC_API_TOKEN         Distributed Cloud tenant (https://<tenant>.console.ves.volterra.io) and API token

Examples:
  f5_api.py version
  f5_api.py asm-events --since 2h --ip 203.0.113.7 --top 200
  f5_api.py asm-policies
  f5_api.py address-lists
  f5_api.py block-ip IR_BLOCKLIST 203.0.113.7                 # dry run
  f5_api.py block-ip IR_BLOCKLIST 203.0.113.7 --execute --confirm 203.0.113.7
  f5_api.py xc-namespaces
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

UA = "defensive-ai-agents-f5/1.0"
INSECURE = False


def die(msg: str, code: int = 2) -> None:
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name: str) -> str:
    v = os.environ.get(name)
    if not v:
        die(f"missing environment variable {name}")
    return v


def ssl_ctx():
    if INSECURE:
        print("WARNING: TLS verification disabled (--insecure)", file=sys.stderr)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca = os.environ.get("F5_CA_BUNDLE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def http(method: str, url: str, headers: dict, body=None, retries: int = 5):
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in headers.items():
            req.add_header(k, v)
        req.add_header("User-Agent", UA)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=90, context=ssl_ctx()) as resp:
                text = resp.read().decode()
                return json.loads(text) if text.strip() else {}
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 503) and attempt < retries - 1:
                wait = int(exc.headers.get("Retry-After", "0") or 0) or min(60, 2 ** (attempt + 2))
                print(f"HTTP {exc.code}, sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"HTTP {exc.code} {method} {url.split('?')[0]}: {exc.read().decode(errors='replace')[:2000]}", 1)
        except urllib.error.URLError as exc:
            die(f"network error: {exc.reason}", 1)
    die("retries exhausted", 1)


# ---------------- BIG-IP ----------------

def bigip_base() -> str:
    h = env("F5_HOST")
    return h.rstrip("/") if h.startswith("http") else f"https://{h}"


_TOKENS: dict = {}


def bigip_token(response: bool = False) -> str:
    """POST /mgmt/shared/authn/login with loginProviderName 'tmos' -> X-F5-Auth-Token."""
    if response in _TOKENS:
        return _TOKENS[response]
    user = env("F5_RESPONSE_USER" if response else "F5_USER")
    pwd = env("F5_RESPONSE_PASS" if response else "F5_PASS")
    res = http("POST", bigip_base() + "/mgmt/shared/authn/login", {},
               {"username": user, "password": pwd, "loginProviderName": os.environ.get("F5_LOGIN_PROVIDER", "tmos")})
    tok = (res.get("token") or {}).get("token")
    if not tok:
        die("login did not return a token", 1)
    _TOKENS[response] = tok
    return tok


def bigip(method: str, path: str, params: dict | None = None, body=None, response: bool = False):
    url = bigip_base() + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, safe="$,'/:~ ")
    return http(method, url, {"X-F5-Auth-Token": bigip_token(response)}, body)


def bigip_collect(path: str, params: dict | None = None, limit: int = 1000) -> list:
    """Follow iControl REST nextLink / $skip paging until limit."""
    params = dict(params or {})
    out = []
    res = bigip("GET", path, params)
    while True:
        out.extend(res.get("items", []))
        nxt = res.get("nextLink")
        if not nxt or len(out) >= limit:
            break
        nxt = re.sub(r"^https?://[^/]+", "", nxt)  # nextLink often uses 'localhost'
        res = http("GET", bigip_base() + nxt, {"X-F5-Auth-Token": bigip_token()})
    return out[:limit]


def emit(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def since_epoch(v: str) -> int:
    m = re.fullmatch(r"(\d+)([mhd])", v)
    if not m:
        return int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())
    n, u = int(m.group(1)), m.group(2)
    unit = {"m": "minutes", "h": "hours", "d": "days"}[u]
    return int((datetime.now(timezone.utc) - timedelta(**{unit: n})).timestamp())


def cmd_version(a):
    emit(bigip("GET", "/mgmt/tm/sys/version"))


def cmd_virtuals(a):
    emit(bigip_collect("/mgmt/tm/ltm/virtual", {"expandSubcollections": "true" if a.expand else None}))


def cmd_pools(a):
    emit(bigip_collect("/mgmt/tm/ltm/pool"))


def cmd_asm_policies(a):
    emit(bigip_collect("/mgmt/tm/asm/policies",
                       {"$select": "id,name,fullPath,enforcementMode,active,virtualServers,versionDatetime"}))


def cmd_asm_events(a):
    """ASM request log (community-documented OData filters; verify on your version)."""
    filters = []
    if a.since:
        # requestDatetime filter syntax varies by version: TODO-verify on your BIG-IP
        filters.append(f"requestDatetime gt '{datetime.fromtimestamp(since_epoch(a.since), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}'")
    if a.ip:
        filters.append(f"clientIp eq '{a.ip}'")
    if a.policy:
        filters.append(f"requestPolicy/name eq '{a.policy}'")  # community-documented field
    if a.min_rating:
        filters.append(f"enforcementState/rating ge {a.min_rating}")
    params = {"$top": a.top, "$filter": " and ".join(filters) or None}
    emit(bigip_collect("/mgmt/tm/asm/events/requests", params, limit=a.top))


def cmd_address_lists(a):
    emit(bigip_collect("/mgmt/tm/security/firewall/address-list"))


def cmd_block_ip(a):
    """Tier C: append an address to an AFM address-list (referenced by a deny rule). Read-modify-write."""
    name = a.list_name if a.list_name.startswith("~") else f"~{a.partition}~{a.list_name}"
    path = f"/mgmt/tm/security/firewall/address-list/{name}"
    current = bigip("GET", path)
    addrs = [x.get("name") for x in current.get("addresses", []) if x.get("name")]
    if a.ip in addrs:
        emit({"no_change": True, "reason": "address already present", "list": name})
        return
    body = {"addresses": [{"name": x} for x in addrs + [a.ip]]}
    plan = {"tier": "C", "method": "PATCH", "path": path, "add": a.ip, "resulting_size": len(addrs) + 1}
    if not a.execute:
        emit({"dry_run": True, "would_execute": plan, "how_to_run": f"add --execute --confirm \"{a.ip}\" after approval"})
        return
    if a.confirm != a.ip:
        die(f"--confirm must equal the target exactly ({a.ip!r}); refusing to act")
    res = bigip("PATCH", path, body=body, response=True)
    emit({"executed": plan, "response_addresses": len(res.get("addresses", [])),
          "verify": "address-lists, then AFM/ASM logs for the IP", "rollback": "PATCH the list without the address"})


# ---------------- Distributed Cloud (XC) ----------------

def cmd_xc_namespaces(a):
    url = env("F5XC_API_URL").rstrip("/") + "/api/web/namespaces"
    emit(http("GET", url, {"Authorization": f"APIToken {env('F5XC_API_TOKEN')}"}))


def main() -> None:
    global INSECURE
    p = argparse.ArgumentParser(description="F5 BIG-IP / XC read-first helper (JSON to stdout)")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("version"); s.set_defaults(fn=cmd_version)
    s = sub.add_parser("virtuals"); s.add_argument("--expand", action="store_true"); s.set_defaults(fn=cmd_virtuals)
    s = sub.add_parser("pools"); s.set_defaults(fn=cmd_pools)
    s = sub.add_parser("asm-policies"); s.set_defaults(fn=cmd_asm_policies)
    s = sub.add_parser("asm-events"); s.add_argument("--since"); s.add_argument("--ip"); s.add_argument("--policy")
    s.add_argument("--min-rating", type=int); s.add_argument("--top", type=int, default=100); s.set_defaults(fn=cmd_asm_events)
    s = sub.add_parser("address-lists"); s.set_defaults(fn=cmd_address_lists)
    s = sub.add_parser("block-ip", help="tier C: add IP/CIDR to an AFM address-list")
    s.add_argument("list_name"); s.add_argument("ip"); s.add_argument("--partition", default="Common")
    s.add_argument("--execute", action="store_true"); s.add_argument("--confirm"); s.set_defaults(fn=cmd_block_ip)
    s = sub.add_parser("xc-namespaces"); s.set_defaults(fn=cmd_xc_namespaces)
    args = p.parse_args()
    INSECURE = args.insecure
    args.fn(args)


if __name__ == "__main__":
    main()
