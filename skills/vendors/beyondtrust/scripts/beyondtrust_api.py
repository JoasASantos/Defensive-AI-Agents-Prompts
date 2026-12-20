#!/usr/bin/env python3
"""beyondtrust_api.py - read-first helper for BeyondTrust Password Safe, Privileged Remote Access (PRA)
and Identity Security Insights, for blue-team agents.

Status: NOT tested against a live tenant. Endpoints confirmed in the official docs (checked 2026-12):
  Password Safe / BeyondInsight API v3: https://docs.beyondtrust.com/bips/reference/beyondinsight-and-password-safe-api-usage
  PRA Reporting API: https://docs.beyondtrust.com/pra/v1/reference/reporting-api
  PRA Command API v2 (terminate): https://docs.beyondtrust.com/pra/reference/apicommandv2sessionterminate
  PRA Configuration API (vault account users): https://docs.beyondtrust.com/pra/reference/apiconfigvaultaccountuserindex
  Insights API: https://docs.beyondtrust.com/insights/docs/get-started-with-the-insights-api
  (Insights /v1/detections parameters are TODO-verify.)

Environment:
  Password Safe   BT_PS_URL=https://pws.example.com (script appends /BeyondTrust/api/public/v3)
                  either BT_PS_CLIENT_ID + BT_PS_CLIENT_SECRET (OAuth client credentials, API registration)
                  or     BT_PS_API_KEY + BT_PS_RUNAS [+ BT_PS_PWD]          (PS-Auth header)
                  Response actions use BT_PS_RESPONSE_* equivalents (separate API user).
  PRA             BT_PRA_URL=https://access.example.com, BT_PRA_CLIENT_ID, BT_PRA_CLIENT_SECRET
                  Response: BT_PRA_RESPONSE_CLIENT_ID, BT_PRA_RESPONSE_CLIENT_SECRET (Command API permission)
  Insights        BT_INSIGHTS_SITE_ID (UUID), BT_INSIGHTS_TOKEN (personal access token of a read-only user)

Permissions (read): Password Safe roles Requestor / Session Auditor / Active Session Reviewer (Read),
  "User Audits (Read)", "User Accounts Management (Read)"; PRA API account with Reporting API and Configuration
  API (read) access; Insights read-only user PAT.
Permissions (tier C, separate credentials): "Password Safe API Global Quarantine (Full control)" (terminate),
  "Password Safe Account Management (Full control)" (rotate); PRA API account with Command API access.

Response actions only run with --execute AND --confirm <same target>; otherwise they print a dry run.
Standard library only. Output: JSON on stdout, errors on stderr, non-zero exit on failure.
"""
import argparse
import base64
import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

UA = "defensive-ai-agents-beyondtrust/1.0"
MAX_RETRIES = 5


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def env(name, required=True):
    v = os.environ.get(name)
    if required and not v:
        die(f"set {name}")
    return v


def parse_time(value):
    """'24h', '7d', '30m' or ISO 8601 -> aware datetime (UTC)."""
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return datetime.now(timezone.utc) - {"m": timedelta(minutes=n), "h": timedelta(hours=n),
                                             "d": timedelta(days=n)}[unit]
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        die(f"bad time value {value!r} (use 24h, 7d or ISO 8601)")
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def send(opener, req):
    """Return (body_bytes, headers). Retries on 429/503 with Retry-After or exponential backoff."""
    for attempt in range(MAX_RETRIES + 1):
        try:
            with opener.open(req, timeout=90) as r:
                return r.read(), r.headers
        except urllib.error.HTTPError as e:
            if e.code in (429, 503) and attempt < MAX_RETRIES:
                ra = e.headers.get("Retry-After", "")
                wait = int(ra) if ra.isdigit() else 2 ** attempt
                print(f"HTTP {e.code}, sleeping {min(wait, 60)}s", file=sys.stderr)
                time.sleep(min(wait, 60))
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die(f"HTTP {e.code} {req.get_method()} {req.full_url.split('?')[0]}: {detail}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


def as_json(raw):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return {"raw": raw.decode("utf-8", "replace")[:2000]}


# ---------------------------------------------------------------- Password Safe
class PasswordSafe:
    """Session-cookie client: authenticate (OAuth or PS-Auth), POST Auth/SignAppin, call, POST Auth/Signout."""

    def __init__(self, response=False):
        p = "BT_PS_RESPONSE_" if response else "BT_PS_"
        self.base = env("BT_PS_URL").rstrip("/") + "/BeyondTrust/api/public/v3"
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        cid, secret = os.environ.get(p + "CLIENT_ID"), os.environ.get(p + "CLIENT_SECRET")
        if cid and secret:
            body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": cid,
                                           "client_secret": secret}).encode()
            req = urllib.request.Request(self.base + "/Auth/connect/token", data=body, method="POST",
                                         headers={"Content-Type": "application/x-www-form-urlencoded",
                                                  "User-Agent": UA})
            tok = as_json(send(self.opener, req)[0]) or {}
            if "access_token" not in tok:
                die("Password Safe token response had no access_token")
            self.auth = "Bearer " + tok["access_token"]
        else:
            key, runas = os.environ.get(p + "API_KEY"), os.environ.get(p + "RUNAS")
            if not (key and runas):
                die(f"set {p}CLIENT_ID/{p}CLIENT_SECRET or {p}API_KEY/{p}RUNAS")
            self.auth = f"PS-Auth key={key}; runas={runas};"
            pwd = os.environ.get(p + "PWD")
            if pwd:
                self.auth += f" pwd=[{pwd}];"
        self.call("POST", "/Auth/SignAppin")

    def call(self, method, path, params=None, body=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        data = json.dumps(body).encode() if body is not None else (b"" if method == "POST" else None)
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": self.auth, "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": UA})
        return as_json(send(self.opener, req)[0])

    def paged(self, path, params, limit, page=1000):
        """limit/offset paging. Handles both bare arrays and {Data, TotalCount} containers."""
        out, offset = [], 0
        while len(out) < limit:
            q = dict(params, limit=min(page, limit - len(out)), offset=offset)
            data = self.call("GET", path, q)
            if isinstance(data, dict) and "Data" in data:
                rows = data.get("Data") or []
            elif isinstance(data, list):
                rows = data
            else:
                rows = [data] if data else []
            out.extend(rows)
            total = data.get("TotalCount") if isinstance(data, dict) else None
            offset += len(rows)
            if not rows or len(rows) < q["limit"] or (total is not None and offset >= total):
                break
        return out[:limit]

    def close(self):
        try:
            self.call("POST", "/Auth/Signout")
        except SystemExit:
            pass


# ---------------------------------------------------------------- PRA
class PRA:
    def __init__(self, response=False):
        p = "BT_PRA_RESPONSE_" if response else "BT_PRA_"
        self.site = env("BT_PRA_URL").rstrip("/")
        self.opener = urllib.request.build_opener()
        basic = base64.b64encode(f"{env(p + 'CLIENT_ID')}:{env(p + 'CLIENT_SECRET')}".encode()).decode()
        req = urllib.request.Request(self.site + "/oauth2/token", data=b"grant_type=client_credentials",
                                     method="POST", headers={"Authorization": "Basic " + basic,
                                                             "Content-Type": "application/x-www-form-urlencoded",
                                                             "Accept": "application/json", "User-Agent": UA})
        tok = as_json(send(self.opener, req)[0]) or {}
        if "access_token" not in tok:
            die("PRA token response had no access_token")
        self.token = tok["access_token"]

    def raw(self, method, url, accept="application/json"):
        req = urllib.request.Request(url, method=method, headers={
            "Authorization": "Bearer " + self.token, "Accept": accept, "User-Agent": UA})
        return send(self.opener, req)

    def report(self, params):
        """Reporting API returns XML; convert to nested dicts."""
        body, _ = self.raw("GET", self.site + "/api/reporting?" + urllib.parse.urlencode(params), "application/xml")
        try:
            return xml_to_obj(ET.fromstring(body))
        except ET.ParseError:
            die("reporting API did not return XML: " + body.decode("utf-8", "replace")[:300])

    def config_paged(self, path, limit):
        url, out = self.site + "/api/config/v1" + path + "?per_page=100", []
        while url and len(out) < limit:
            body, headers = self.raw("GET", url)
            rows = as_json(body) or []
            out.extend(rows if isinstance(rows, list) else [rows])
            url = None
            for part in (headers.get("Link") or "").split(","):
                m = re.search(r'<([^>]+)>;\s*rel="next"', part)
                if m:
                    url = m.group(1)
        return out[:limit]


def xml_to_obj(el):
    tag = el.tag.split("}")[-1]
    node = dict(el.attrib)
    for child in el:
        ctag, cval = child.tag.split("}")[-1], xml_to_obj(child)[child.tag.split("}")[-1]]
        if ctag in node:
            if not isinstance(node[ctag], list):
                node[ctag] = [node[ctag]]
            node[ctag].append(cval)
        else:
            node[ctag] = cval
    text = (el.text or "").strip()
    if text:
        if node:
            node["_text"] = text
        else:
            node = text
    return {tag: node}


# ---------------------------------------------------------------- Insights
def insights_get(path, params):
    base = f"https://api.beyondtrust.io/sites/{env('BT_INSIGHTS_SITE_ID')}/insights"
    url = base + path + ("?" + urllib.parse.urlencode(params) if params else "")
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + env("BT_INSIGHTS_TOKEN"),
                                               "Accept": "application/json", "User-Agent": UA})
    return as_json(send(urllib.request.build_opener(), req)[0])


# ---------------------------------------------------------------- response actions (tier C)
ACTIONS = {
    "ps-terminate-session": ("ps", "POST", "/sessions/{t}/terminate", "idp.revoke_sessions",
                             "Terminate an active Password Safe session"),
    "ps-terminate-requests": ("ps", "POST", "/managedaccounts/{t}/requests/terminate", "idp.revoke_sessions",
                              "Terminate all active release requests for a managed account"),
    "ps-rotate": ("ps", "POST", "/managedaccounts/{t}/credentials/change", "idp.reset_credentials",
                  "Rotate a managed account credential to a new random value (UpdateSystem=true)"),
    "pra-terminate-session": ("pra", "DELETE", "/api/command/v2/session/{t}", "idp.revoke_sessions",
                              "Terminate an active PRA session (lsid)"),
}


def run_action(name, target, execute, confirm):
    product, method, path, capability, desc = ACTIONS[name]
    path = path.format(t=urllib.parse.quote(target, safe=""))
    base = (env("BT_PS_URL").rstrip("/") + "/BeyondTrust/api/public/v3") if product == "ps" \
        else env("BT_PRA_URL").rstrip("/")
    plan = {"action": name, "description": desc, "capability": capability, "tier": "C", "method": method,
            "url": base + path, "target": target}
    if not execute or confirm != target:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm <same target> after human approval.")
        emit(plan)
        return
    if product == "ps":
        ps = PasswordSafe(response=True)
        body = {} if name == "ps-rotate" else None
        result = ps.call(method, path, body=body)
        ps.close()
    else:
        pra = PRA(response=True)
        result = as_json(pra.raw(method, pra.site + path)[0])
    plan.update(dry_run=False, executed_at=datetime.now(timezone.utc).isoformat(), result=result or "ok")
    emit(plan)


def main():
    ap = argparse.ArgumentParser(description="BeyondTrust read-first API helper (JSON output).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("ps-accounts", help="Password Safe requestable managed accounts (GET ManagedAccounts)")
    s.add_argument("--type", help="system|database|domainlinked|cloud|application|recent")
    s.add_argument("--system", help="systemName")
    s.add_argument("--account", help="accountName")
    s.add_argument("--workgroup", help="workgroupName")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("ps-requests", help="release requests visible to the API user (GET Requests)")
    s.add_argument("--status", default="all", choices=["all", "active", "pending"])
    s.add_argument("--queue", default="req", choices=["req", "app"])

    s = sub.add_parser("ps-sessions", help="Password Safe sessions (GET Sessions)")
    s.add_argument("--status", help="status code or comma-delimited list")
    s.add_argument("--user-id", type=int)

    s = sub.add_parser("ps-user-audits", help="BeyondInsight user audits (GET UserAudits)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")
    s.add_argument("--username")
    s.add_argument("--action-type")
    s.add_argument("--section")
    s.add_argument("--limit", type=int, default=5000)

    s = sub.add_parser("ps-users", help="BeyondInsight users with last login (GET Users)")
    s.add_argument("--username")
    s.add_argument("--include-inactive", action="store_true")

    s = sub.add_parser("pra-sessions", help="PRA session listing (Reporting API AccessSessionListing)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until", help="omit for now")

    s = sub.add_parser("pra-session", help="PRA session detail incl. events (Reporting API AccessSession)")
    s.add_argument("lsid")

    s = sub.add_parser("pra-vault-activity", help="PRA Vault account activity (Reporting API VaultAccountActivity)")
    s.add_argument("--since", default="24h")
    s.add_argument("--until")

    s = sub.add_parser("pra-vault-account-users", help="users explicitly granted a PRA Vault account")
    s.add_argument("account_id")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("insights-identities", help="Identity Security Insights identities (GET /v1/identities)")
    s.add_argument("--param", action="append", default=[], help="extra query param key=value (TODO-verify names)")
    s = sub.add_parser("insights-detections", help="Insights detections (GET /v1/detections, TODO-verify params)")
    s.add_argument("--param", action="append", default=[], help="extra query param key=value (TODO-verify names)")

    for name, (_, _, _, cap, desc) in ACTIONS.items():
        s = sub.add_parser(name, help=f"tier C ({cap}): {desc}; dry run unless --execute --confirm")
        s.add_argument("target", help="session id, managed account id or PRA lsid")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", help="must equal target")

    a = ap.parse_args()

    if a.cmd in ACTIONS:
        run_action(a.cmd, a.target, a.execute, a.confirm)
        return

    if a.cmd.startswith("ps-"):
        ps = PasswordSafe()
        try:
            if a.cmd == "ps-accounts":
                params = {k: v for k, v in {"type": a.type, "systemName": a.system, "accountName": a.account,
                                            "workgroupName": a.workgroup}.items() if v}
                emit(ps.paged("/ManagedAccounts", params, a.limit))
            elif a.cmd == "ps-requests":
                emit(ps.call("GET", "/Requests", {"status": a.status, "queue": a.queue}))
            elif a.cmd == "ps-sessions":
                params = {k: v for k, v in {"status": a.status, "userID": a.user_id}.items() if v is not None}
                emit(ps.call("GET", "/Sessions", params))
            elif a.cmd == "ps-user-audits":
                until = parse_time(a.until) if a.until else datetime.now(timezone.utc)
                params = {"startDate": parse_time(a.since).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          "endDate": until.strftime("%Y-%m-%dT%H:%M:%SZ")}
                params.update({k: v for k, v in {"username": a.username, "actionType": a.action_type,
                                                 "section": a.section}.items() if v})
                emit(ps.paged("/UserAudits", params, a.limit))
            elif a.cmd == "ps-users":
                params = {"includeInactive": str(a.include_inactive).lower()}
                if a.username:
                    params["username"] = a.username
                emit(ps.call("GET", "/Users", params))
        finally:
            ps.close()
    elif a.cmd.startswith("pra-"):
        pra = PRA()
        if a.cmd in ("pra-sessions", "pra-vault-activity"):
            start = parse_time(a.since)
            end = parse_time(a.until) if a.until else None
            duration = int((end - start).total_seconds()) if end else 0
            report = "AccessSessionListing" if a.cmd == "pra-sessions" else "VaultAccountActivity"
            emit(pra.report({"generate_report": report, "start_time": int(start.timestamp()), "duration": duration}))
        elif a.cmd == "pra-session":
            emit(pra.report({"generate_report": "AccessSession", "lsid": a.lsid}))
        elif a.cmd == "pra-vault-account-users":
            emit(pra.config_paged(f"/vault/account/{urllib.parse.quote(a.account_id, safe='')}/user", a.limit))
    else:
        params = dict(kv.split("=", 1) for kv in a.param if "=" in kv)
        emit(insights_get("/v1/identities" if a.cmd == "insights-identities" else "/v1/detections", params))


if __name__ == "__main__":
    main()
