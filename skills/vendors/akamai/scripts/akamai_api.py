#!/usr/bin/env python3
"""akamai_api.py: read-first Akamai API helper (EdgeGrid auth) for blue-team agents.

Status: NOT tested against a live account. Python 3 standard library only (EdgeGrid signing implemented
here following https://techdocs.akamai.com/developer/docs/authenticate-with-edgegrid).
Docs:
  SIEM Integration API   https://techdocs.akamai.com/siem-integration/reference/api
  Application Security   https://techdocs.akamai.com/application-security/reference/api-summary
  Network Lists API v2   https://techdocs.akamai.com/network-lists/reference/api-summary

Environment (same names as Akamai's .edgerc env-var convention):
  AKAMAI_HOST, AKAMAI_CLIENT_TOKEN, AKAMAI_CLIENT_SECRET, AKAMAI_ACCESS_TOKEN   read API client
  AKAMAI_ACCOUNT_KEY                                                           optional account switch key
  AKAMAI_RESPONSE_HOST, AKAMAI_RESPONSE_CLIENT_TOKEN, AKAMAI_RESPONSE_CLIENT_SECRET, AKAMAI_RESPONSE_ACCESS_TOKEN
                                                                               response API client (network list write)
Required API grants: SIEM (READ-ONLY), Application Security (READ-ONLY), Network Lists (READ-ONLY);
response client: Network Lists READ-WRITE (plus activation rights).

Examples:
  akamai_api.py siem-events 12345 --since 1h --limit 5000 --decode
  akamai_api.py siem-events 12345 --offset <offset-from-previous-run>
  akamai_api.py appsec-configs
  akamai_api.py network-lists --search blocklist
  akamai_api.py append-network-list 12345_IRBLOCK 203.0.113.7               # dry run
  akamai_api.py append-network-list 12345_IRBLOCK 203.0.113.7 --execute --confirm 203.0.113.7
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

UA = "defensive-ai-agents-akamai/1.0"


def die(msg: str, code: int = 2) -> None:
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def creds(response: bool = False) -> dict:
    prefix = "AKAMAI_RESPONSE_" if response else "AKAMAI_"
    out = {}
    for k in ("HOST", "CLIENT_TOKEN", "CLIENT_SECRET", "ACCESS_TOKEN"):
        v = os.environ.get(prefix + k)
        if not v:
            die(f"missing environment variable {prefix + k}")
        out[k.lower()] = v
    out["host"] = re.sub(r"^https?://", "", out["host"]).rstrip("/")
    return out


def sign(method: str, host: str, path_qs: str, body: bytes, c: dict) -> str:
    """EdgeGrid EG1-HMAC-SHA256 Authorization header."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H:%M:%S+0000")
    nonce = str(uuid.uuid4())
    auth = f"EG1-HMAC-SHA256 client_token={c['client_token']};access_token={c['access_token']};timestamp={ts};nonce={nonce};"
    content_hash = ""
    if method == "POST" and body:
        content_hash = base64.b64encode(hashlib.sha256(body[:131072]).digest()).decode()
    data_to_sign = "\t".join([method, "https", host, path_qs, "", content_hash, auth])
    signing_key = base64.b64encode(hmac.new(c["client_secret"].encode(), ts.encode(), hashlib.sha256).digest())
    sig = base64.b64encode(hmac.new(signing_key, data_to_sign.encode(), hashlib.sha256).digest()).decode()
    return auth + f"signature={sig}"


def request(method: str, path: str, params: dict | None = None, body=None, response: bool = False,
            raw: bool = False, retries: int = 5):
    c = creds(response)
    params = {k: v for k, v in (params or {}).items() if v is not None}
    acct = os.environ.get("AKAMAI_ACCOUNT_KEY")
    if acct:
        params["accountSwitchKey"] = acct
    path_qs = path + ("?" + urllib.parse.urlencode(params) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries):
        req = urllib.request.Request(f"https://{c['host']}{path_qs}", data=data, method=method)
        req.add_header("Authorization", sign(method, c["host"], path_qs, data or b"", c))
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", UA)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                text = resp.read().decode()
                return text if raw else (json.loads(text) if text.strip() else {})
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < retries - 1:
                wait = int(exc.headers.get("Retry-After", "0") or 0) or min(60, 2 ** (attempt + 2))
                print(f"429 rate limited, sleeping {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            die(f"HTTP {exc.code} {method} {path}: {exc.read().decode(errors='replace')[:2000]}", 1)
        except urllib.error.URLError as exc:
            die(f"network error: {exc.reason}", 1)
    die("retries exhausted", 1)


def emit(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def to_epoch(v: str) -> int:
    m = re.fullmatch(r"(\d+)([mhd])", v)
    if m:
        n = int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
        return int(time.time()) - n
    if v.isdigit():
        return int(v)
    return int(datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp())


def decode_rule_field(value: str) -> list:
    """attackData rule* fields: URL-decode, split on ';', base64-decode each chunk."""
    out = []
    for chunk in urllib.parse.unquote(value or "").split(";"):
        if not chunk:
            continue
        try:
            out.append(base64.b64decode(chunk + "=" * (-len(chunk) % 4)).decode(errors="replace"))
        except (ValueError, TypeError):
            out.append(chunk)
    return out


# ---------------- read commands ----------------

def cmd_siem_events(args):
    """GET /siem/v1/configs/{configId}; offset mode or time mode (time mode wins if both given)."""
    params = {"limit": args.limit}
    if args.offset and not args.since:
        params["offset"] = args.offset
    else:
        params["from"] = to_epoch(args.since or "15m")
        if args.to:
            params["to"] = to_epoch(args.to)
    text = request("GET", f"/siem/v1/configs/{args.config_id}", params, raw=True)
    events, ctx = [], {}
    for line in text.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "offset" in obj and "total" in obj and "attackData" not in obj:
            ctx = obj
            continue
        if args.decode and isinstance(obj.get("attackData"), dict):
            ad = obj["attackData"]
            for f in ("rules", "ruleVersions", "ruleMessages", "ruleTags", "ruleData", "ruleSelectors", "ruleActions"):
                if f in ad:
                    ad[f + "Decoded"] = decode_rule_field(ad[f])
        events.append(obj)
    emit({"events": events, "offsetContext": ctx,
          "next": f"siem-events {args.config_id} --offset {ctx.get('offset')}" if ctx.get("offset") else None})


def cmd_appsec_configs(args):
    emit(request("GET", "/appsec/v1/configs"))


def cmd_appsec_versions(args):
    emit(request("GET", f"/appsec/v1/configs/{args.config_id}/versions"))


def cmd_security_policies(args):
    emit(request("GET", f"/appsec/v1/configs/{args.config_id}/versions/{args.version}/security-policies"))


def cmd_rate_policies(args):
    emit(request("GET", f"/appsec/v1/configs/{args.config_id}/versions/{args.version}/rate-policies"))


def cmd_export_config(args):
    emit(request("GET", f"/appsec/v1/export/configs/{args.config_id}/versions/{args.version}"))


def cmd_activation_history(args):
    emit(request("GET", f"/appsec/v1/configs/{args.config_id}/activations"))


def cmd_network_lists(args):
    emit(request("GET", "/network-list/v2/network-lists",
                 {"search": args.search, "includeElements": "true" if args.elements else None}))


def cmd_network_list(args):
    emit(request("GET", f"/network-list/v2/network-lists/{args.list_id}"))


def cmd_network_list_status(args):
    emit(request("GET", f"/network-list/v2/network-lists/{args.list_id}/environments/{args.env}/status"))


# ---------------- response commands (tier C) ----------------

def gated(args, target: str, method: str, path: str, body) -> None:
    plan = {"tier": "C", "method": method, "path": path, "body": body, "target": target}
    if not args.execute:
        emit({"dry_run": True, "would_execute": plan,
              "how_to_run": f"add --execute --confirm \"{target}\" after human approval"})
        return
    if args.confirm != target:
        die(f"--confirm must equal the target exactly ({target!r}); refusing to act")
    res = request(method, path, body=body, response=True)
    emit({"executed": plan, "response": res,
          "verify": "network-list-status <id> --env PRODUCTION, then siem-events for the IP",
          "rollback": "remove the element (DELETE /network-list/v2/network-lists/{id}/elements, TODO-verify) and re-activate"})


def cmd_append(args):
    # Body shape per Network Lists v2 'append' operation: TODO-verify against your API version.
    gated(args, args.element, "POST", f"/network-list/v2/network-lists/{args.list_id}/append",
          {"list": [args.element]})


def cmd_activate(args):
    gated(args, args.list_id, "POST",
          f"/network-list/v2/network-lists/{args.list_id}/environments/{args.env}/activate",
          {"comments": args.comment or "IR containment, approved", "notificationRecipients": []})


def main() -> None:
    p = argparse.ArgumentParser(description="Akamai read-first API helper (JSON to stdout)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("siem-events"); s.add_argument("config_id")
    s.add_argument("--since", help="15m, 2h, epoch or ISO (max lookback 12h)"); s.add_argument("--to")
    s.add_argument("--offset"); s.add_argument("--limit", type=int, default=10000)
    s.add_argument("--decode", action="store_true", help="decode base64 attackData rule fields")
    s.set_defaults(fn=cmd_siem_events)
    s = sub.add_parser("appsec-configs"); s.set_defaults(fn=cmd_appsec_configs)
    s = sub.add_parser("appsec-versions"); s.add_argument("config_id"); s.set_defaults(fn=cmd_appsec_versions)
    for name, fn in (("security-policies", cmd_security_policies), ("rate-policies", cmd_rate_policies),
                     ("export-config", cmd_export_config)):
        s = sub.add_parser(name); s.add_argument("config_id"); s.add_argument("version"); s.set_defaults(fn=fn)
    s = sub.add_parser("activation-history"); s.add_argument("config_id"); s.set_defaults(fn=cmd_activation_history)
    s = sub.add_parser("network-lists"); s.add_argument("--search"); s.add_argument("--elements", action="store_true")
    s.set_defaults(fn=cmd_network_lists)
    s = sub.add_parser("network-list"); s.add_argument("list_id"); s.set_defaults(fn=cmd_network_list)
    s = sub.add_parser("network-list-status"); s.add_argument("list_id")
    s.add_argument("--env", default="PRODUCTION", choices=["STAGING", "PRODUCTION"]); s.set_defaults(fn=cmd_network_list_status)

    s = sub.add_parser("append-network-list", help="tier C: add an IP/CIDR to a network list")
    s.add_argument("list_id"); s.add_argument("element")
    s.add_argument("--execute", action="store_true"); s.add_argument("--confirm"); s.set_defaults(fn=cmd_append)
    s = sub.add_parser("activate-network-list", help="tier C: activate a network list on STAGING/PRODUCTION")
    s.add_argument("list_id"); s.add_argument("--env", default="STAGING", choices=["STAGING", "PRODUCTION"])
    s.add_argument("--comment"); s.add_argument("--execute", action="store_true"); s.add_argument("--confirm")
    s.set_defaults(fn=cmd_activate)

    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
