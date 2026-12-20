#!/usr/bin/env python3
"""microsoft_entra_id_api.py - read-first Microsoft Graph helper for Entra ID investigations.

Status: NOT tested against a live tenant. Endpoints from https://learn.microsoft.com/graph/api/overview (v1.0).

Environment (read profile):
  ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET   app-only client credentials, or
  ENTRA_ACCESS_TOKEN                                      a pre-obtained Graph bearer token
  ENTRA_CLOUD   global (default) | usgov | dod | china
Response actions use a separate app: ENTRA_RESPONSE_CLIENT_ID / ENTRA_RESPONSE_CLIENT_SECRET or ENTRA_RESPONSE_ACCESS_TOKEN.

Permissions: read = AuditLog.Read.All, User.Read.All, Directory.Read.All, RoleManagement.Read.Directory,
  IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All, Policy.Read.All, UserAuthenticationMethod.Read.All
  response (tier C) = User.RevokeSessions.All, User.EnableDisableAccount.All, IdentityRiskyUser.ReadWrite.All,
  RoleManagement.ReadWrite.Directory

Response actions run only with --execute AND --confirm <same target>; otherwise a dry run is printed.
Standard library only. JSON to stdout, errors to stderr, non-zero exit on failure.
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

CLOUDS = {
    "global": ("https://login.microsoftonline.com", "https://graph.microsoft.com"),
    "usgov": ("https://login.microsoftonline.us", "https://graph.microsoft.us"),
    "dod": ("https://login.microsoftonline.us", "https://dod-graph.microsoft.us"),
    "china": ("https://login.chinacloudapi.cn", "https://microsoftgraph.chinacloudapi.cn"),
}
UA = "defensive-ai-agents-entra/1.0"
_TOKENS = {}


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def cloud():
    name = os.environ.get("ENTRA_CLOUD", "global").lower()
    if name not in CLOUDS:
        die(f"ENTRA_CLOUD must be one of {', '.join(CLOUDS)}")
    return CLOUDS[name]


def iso_since(value):
    m = re.fullmatch(r"(\d+)([mhd])", value or "")
    if m:
        n, u = int(m.group(1)), m.group(2)
        d = {"m": timedelta(minutes=n), "h": timedelta(hours=n), "d": timedelta(days=n)}[u]
        return (datetime.now(timezone.utc) - d).strftime("%Y-%m-%dT%H:%M:%SZ")
    return value


def token(response=False):
    key = "response" if response else "read"
    if key in _TOKENS:
        return _TOKENS[key]
    pre = "ENTRA_RESPONSE_" if response else "ENTRA_"
    if os.environ.get(pre + "ACCESS_TOKEN"):
        _TOKENS[key] = os.environ[pre + "ACCESS_TOKEN"]
        return _TOKENS[key]
    tenant = os.environ.get("ENTRA_TENANT_ID")
    cid, secret = os.environ.get(pre + "CLIENT_ID"), os.environ.get(pre + "CLIENT_SECRET")
    if not (tenant and cid and secret):
        die(f"set ENTRA_TENANT_ID, {pre}CLIENT_ID and {pre}CLIENT_SECRET (or {pre}ACCESS_TOKEN)")
    login, graph = cloud()
    body = urllib.parse.urlencode({"client_id": cid, "client_secret": secret, "grant_type": "client_credentials",
                                   "scope": graph + "/.default"}).encode()
    req = urllib.request.Request(f"{login}/{tenant}/oauth2/v2.0/token", data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            _TOKENS[key] = json.loads(r.read())["access_token"]
    except urllib.error.HTTPError as e:
        die(f"token request failed: HTTP {e.code} {e.read().decode('utf-8', 'replace')[:300]}")
    return _TOKENS[key]


def call(method, url, body=None, response=False, retries=5):
    if not url.startswith("https://"):
        url = cloud()[1] + "/v1.0" + url
    data = json.dumps(body).encode() if body is not None else None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + token(response), "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": UA, "ConsistencyLevel": "eventual"})
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                raw = r.read()
                return json.loads(raw) if raw else {"status": r.status}
        except urllib.error.HTTPError as e:
            if e.code in (429, 503, 504) and attempt < retries:
                wait = int(e.headers.get("Retry-After", "0") or 0) or 2 ** attempt
                print(f"throttled ({e.code}), sleeping {min(wait, 120)}s", file=sys.stderr)
                time.sleep(min(wait, 120))
                continue
            die(f"HTTP {e.code} {method} {url.split('?')[0]}: {e.read().decode('utf-8', 'replace')[:500]}")
        except urllib.error.URLError as e:
            die(f"network error: {e.reason}")
    die("too many retries")


def paged(path, params, limit):
    qv = lambda v, safe="", encoding=None, errors=None: urllib.parse.quote(v, safe="$',:/()@")
    url = path + ("?" + urllib.parse.urlencode(params, quote_via=qv) if params else "")
    out = []
    while url and len(out) < limit:
        page = call("GET", url)
        out.extend(page.get("value", []))
        url = page.get("@odata.nextLink")
    return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def enc(v):
    return urllib.parse.quote(v, safe="@")


def combine(*clauses):
    return " and ".join(c for c in clauses if c)


def action(name, target, execute, confirm, method, path, body=None, capability=""):
    plan = {"action": name, "capability": capability, "tier": "C", "method": method,
            "url": cloud()[1] + "/v1.0" + path, "body": body, "target": target}
    if not execute or confirm != target:
        plan.update(dry_run=True, note="Not executed. Re-run with --execute --confirm <same target> after human approval.")
        return emit(plan)
    result = call(method, path, body=body, response=True)
    plan.update(dry_run=False, executed_at=datetime.now(timezone.utc).isoformat(), result=result)
    emit(plan)


def main():
    p = argparse.ArgumentParser(description="Entra ID read-first Graph helper (JSON output).")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("signins", "audits"):
        s = sub.add_parser(name, help="sign-in logs" if name == "signins" else "directory audit logs")
        s.add_argument("--since", default="24h")
        s.add_argument("--until")
        s.add_argument("--user", help="UPN (signins) or initiator UPN (audits)")
        s.add_argument("--filter", help="extra OData $filter clause")
        s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("risky-users", help="Identity Protection risky users (P2)")
    s.add_argument("--level", choices=["low", "medium", "high"])
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("risk-detections", help="Identity Protection risk detections (P2)")
    s.add_argument("--user-id", help="object id")
    s.add_argument("--since", default="7d")
    s.add_argument("--limit", type=int, default=500)

    for name, h in [("user", "user profile"), ("groups", "memberOf"), ("methods", "authentication methods"),
                    ("roles", "directory role assignments of the user")]:
        s = sub.add_parser(name, help=h)
        s.add_argument("user", help="UPN or object id")

    sub.add_parser("privileged", help="all directory role assignments with principals")
    sub.add_parser("ca-policies", help="Conditional Access policies")
    s = sub.add_parser("consents", help="delegated OAuth2 permission grants")
    s.add_argument("--client-id", help="service principal object id of the client app")
    s.add_argument("--limit", type=int, default=1000)

    for name, h in [("revoke-sessions", "revoke refresh tokens/sessions"), ("disable", "accountEnabled=false"),
                    ("enable", "accountEnabled=true"), ("confirm-compromised", "set user risk to high (P2)"),
                    ("dismiss-risk", "dismiss user risk (rollback)"), ("remove-role", "delete a roleAssignment by id")]:
        s = sub.add_parser(name, help="tier C: " + h)
        s.add_argument("target", help="UPN or object id (object id required for confirm-compromised/dismiss-risk), "
                                       "or role assignment id for remove-role")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm")

    a = p.parse_args()

    if a.cmd in ("signins", "audits"):
        field = "createdDateTime" if a.cmd == "signins" else "activityDateTime"
        clauses = [f"{field} ge {iso_since(a.since)}"]
        if a.until:
            clauses.append(f"{field} le {iso_since(a.until)}")
        if a.user:
            clauses.append(f"userPrincipalName eq '{a.user}'" if a.cmd == "signins"
                           else f"initiatedBy/user/userPrincipalName eq '{a.user}'")
        path = "/auditLogs/signIns" if a.cmd == "signins" else "/auditLogs/directoryAudits"
        emit(paged(path, {"$filter": combine(*clauses, a.filter), "$top": min(a.limit, 1000)}, a.limit))
    elif a.cmd == "risky-users":
        params = {"$filter": f"riskLevel eq '{a.level}'"} if a.level else {}
        emit(paged("/identityProtection/riskyUsers", params, a.limit))
    elif a.cmd == "risk-detections":
        f = combine(f"detectedDateTime ge {iso_since(a.since)}", f"userId eq '{a.user_id}'" if a.user_id else "")
        emit(paged("/identityProtection/riskDetections", {"$filter": f}, a.limit))
    elif a.cmd == "user":
        emit(call("GET", f"/users/{enc(a.user)}?$select=id,displayName,userPrincipalName,accountEnabled,"
                         "department,jobTitle,employeeType,createdDateTime,signInSessionsValidFromDateTime,"
                         "onPremisesSyncEnabled,userType&$expand=manager($select=displayName,userPrincipalName)"))
    elif a.cmd == "groups":
        emit(paged(f"/users/{enc(a.user)}/memberOf", {}, 5000))
    elif a.cmd == "methods":
        emit(call("GET", f"/users/{enc(a.user)}/authentication/methods"))
    elif a.cmd == "roles":
        uid = call("GET", f"/users/{enc(a.user)}?$select=id")["id"]
        emit(paged("/roleManagement/directory/roleAssignments",
                   {"$filter": f"principalId eq '{uid}'", "$expand": "roleDefinition"}, 1000))
    elif a.cmd == "privileged":
        emit(paged("/roleManagement/directory/roleAssignments", {"$expand": "principal"}, 10000))
    elif a.cmd == "ca-policies":
        emit(paged("/identity/conditionalAccess/policies", {}, 1000))
    elif a.cmd == "consents":
        params = {"$filter": f"clientId eq '{a.client_id}'"} if a.client_id else {}
        emit(paged("/oauth2PermissionGrants", params, a.limit))
    elif a.cmd == "revoke-sessions":
        action(a.cmd, a.target, a.execute, a.confirm, "POST", f"/users/{enc(a.target)}/revokeSignInSessions",
               capability="idp.revoke_sessions")
    elif a.cmd in ("disable", "enable"):
        action(a.cmd, a.target, a.execute, a.confirm, "PATCH", f"/users/{enc(a.target)}",
               {"accountEnabled": a.cmd == "enable"}, capability=f"idp.{a.cmd}_user")
    elif a.cmd in ("confirm-compromised", "dismiss-risk"):
        verb = "confirmCompromised" if a.cmd == "confirm-compromised" else "dismiss"
        action(a.cmd, a.target, a.execute, a.confirm, "POST", f"/identityProtection/riskyUsers/{verb}",
               {"userIds": [a.target]}, capability="idp.reset_credentials")
    elif a.cmd == "remove-role":
        action(a.cmd, a.target, a.execute, a.confirm, "DELETE",
               f"/roleManagement/directory/roleAssignments/{enc(a.target)}", capability="idp.remove_role")


if __name__ == "__main__":
    main()
