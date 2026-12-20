#!/usr/bin/env python3
"""SailPoint Identity Security Cloud (ISC) read-mostly CLI for blue-team agents.

Status: NOT tested against a live tenant. Built from the public v3 OpenAPI spec.
Docs:   https://developer.sailpoint.com/docs/api/v3/
Spec:   https://github.com/sailpoint-oss/api-specs (idn/sailpoint-api.v3.yaml)

Environment:
  SAIL_BASE_URL        https://<tenant>.api.identitynow.com   (required)
  SAIL_CLIENT_ID       OAuth client id (client credentials or PAT)
  SAIL_CLIENT_SECRET   OAuth client secret
  SAIL_ACCESS_TOKEN    optional: use this bearer token instead of client credentials

Scopes (read): sp:search:read, idn:accounts:read, idn:campaign:read
Scopes (tier C, separate credentials): idn:accounts-state:manage

Read-only by default. disable-account / enable-account only print what they would do unless
--execute AND --confirm <account-id> are both given.
Output: JSON on stdout, errors on stderr, non-zero exit code on failure. Standard library only.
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

PAGE_LIST = 250      # v3 list endpoints max
PAGE_SEARCH = 1000   # per search call; searchAfter for more


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def since_to_es(since):
    m = re.fullmatch(r"(\d+)([mhd])", since or "")
    if not m:
        die("--since must look like 30m, 24h or 7d")
    return "now-%s%s" % (m.group(1), m.group(2))


class Client:
    def __init__(self):
        self.base = os.environ.get("SAIL_BASE_URL", "").rstrip("/")
        if not self.base:
            die("SAIL_BASE_URL is not set")
        self.token = os.environ.get("SAIL_ACCESS_TOKEN")

    def _token(self):
        if self.token:
            return self.token
        cid, sec = os.environ.get("SAIL_CLIENT_ID"), os.environ.get("SAIL_CLIENT_SECRET")
        if not cid or not sec:
            die("set SAIL_ACCESS_TOKEN or SAIL_CLIENT_ID and SAIL_CLIENT_SECRET")
        data = urllib.parse.urlencode({"grant_type": "client_credentials",
                                       "client_id": cid, "client_secret": sec}).encode()
        body, _ = self._send(urllib.request.Request(self.base + "/oauth/token", data=data, method="POST",
                             headers={"Content-Type": "application/x-www-form-urlencoded"}))
        self.token = body.get("access_token") or die("no access_token in token response")
        return self.token

    def _send(self, req, attempt=0):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read().decode("utf-8") or "null"
                return json.loads(raw), dict(r.headers)
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 6:
                wait = int(e.headers.get("Retry-After") or 2 ** attempt)
                print("429 rate limited, sleeping %ss" % wait, file=sys.stderr)
                time.sleep(min(wait, 60))
                return self._send(req, attempt + 1)
            detail = e.read().decode("utf-8", "replace")[:2000]
            die("HTTP %s %s: %s" % (e.code, req.full_url, detail))
        except urllib.error.URLError as e:
            die("network error: %s" % e.reason)

    def call(self, method, path, params=None, body=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token(), "Accept": "application/json",
            "Content-Type": "application/json"})
        return self._send(req)

    def list_all(self, path, params, limit):
        out, offset = [], 0
        while len(out) < limit:
            p = dict(params or {}, limit=min(PAGE_LIST, limit - len(out)), offset=offset)
            page, _ = self.call("GET", path, p)
            if not isinstance(page, list) or not page:
                break
            out.extend(page)
            offset += len(page)
            if len(page) < p["limit"]:
                break
        return out

    def search(self, index, query, limit, sort=None):
        sort = sort or (["created", "id"] if index in ("events", "accountactivities") else ["id"])
        body = {"indices": [index], "query": {"query": query}, "sort": sort}
        out = []
        while len(out) < limit:
            want = min(PAGE_SEARCH, limit - len(out))
            page, _ = self.call("POST", "/v3/search", {"limit": want}, body)
            if not isinstance(page, list) or not page:
                break
            out.extend(page)
            last = page[-1]
            try:
                body["searchAfter"] = [str(last[f]) for f in sort]
            except KeyError:
                break  # cannot continue without sort values
            if len(page) < want:
                break
        return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def gated(args, action, target, method, path, body):
    plan = {"action": action, "tier": "C", "method": method, "path": path, "body": body}
    if not args.execute or args.confirm != target:
        plan["executed"] = False
        plan["note"] = "dry-run: re-run with --execute --confirm %s after human approval" % target
        return emit(plan)
    res, _ = Client().call(method, path, None, body)
    plan.update(executed=True, result=res)
    emit(plan)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("search", help="POST /v3/search on one index")
    s.add_argument("index")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=250)

    s = sub.add_parser("events", help="events index over a time window")
    s.add_argument("--since", default="24h")
    s.add_argument("--query", default="*", help="extra query_string, ANDed")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("identity", help="find identity by name, email or id")
    s.add_argument("term")

    s = sub.add_parser("privileged", help="identities with privileged access")
    s.add_argument("--source", help="source name filter")
    s.add_argument("--limit", type=int, default=1000)

    s = sub.add_parser("accounts", help="GET /v3/accounts")
    s.add_argument("--identity-id")
    s.add_argument("--source-id")
    s.add_argument("--uncorrelated", action="store_true")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("account", help="GET /v3/accounts/{id}")
    s.add_argument("id")

    s = sub.add_parser("account-activities", help="GET /v3/account-activities")
    s.add_argument("--identity-id", help="requested-for")
    s.add_argument("--limit", type=int, default=250)

    s = sub.add_parser("certifications", help="GET /v3/certifications")
    s.add_argument("--filters")
    s.add_argument("--limit", type=int, default=250)

    s = sub.add_parser("aggregate", help="terms aggregation on a field")
    s.add_argument("index")
    s.add_argument("field")
    s.add_argument("--query", default="*")
    s.add_argument("--size", type=int, default=25)

    for name in ("disable-account", "enable-account"):
        s = sub.add_parser(name, help="tier C: %s (dry-run unless --execute --confirm <id>)" % name)
        s.add_argument("id")
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm", default="")

    args = ap.parse_args()
    if args.cmd in ("disable-account", "enable-account"):
        verb = args.cmd.split("-")[0]
        return gated(args, "idp.%s_user" % verb, args.id, "POST",
                     "/v3/accounts/%s/%s" % (urllib.parse.quote(args.id), verb), {})

    c = Client()
    if args.cmd == "search":
        emit(c.search(args.index, args.query, args.limit))
    elif args.cmd == "events":
        q = "created:[%s TO now] AND (%s)" % (since_to_es(args.since), args.query)
        emit(c.search("events", q, args.limit))
    elif args.cmd == "identity":
        t = args.term.replace('"', '\\"')
        q = 'id:"%s" OR name:"%s" OR email:"%s" OR displayName:"%s"' % (t, t, t, t)
        emit(c.search("identities", q, 10))
    elif args.cmd == "privileged":
        inner = "privileged:true"
        if args.source:
            inner += ' AND source.name:"%s"' % args.source.replace('"', '\\"')
        emit(c.search("identities", "@access(%s)" % inner, args.limit))
    elif args.cmd == "accounts":
        f = []
        if args.identity_id:
            f.append('identityId eq "%s"' % args.identity_id)
        if args.source_id:
            f.append('sourceId eq "%s"' % args.source_id)
        if args.uncorrelated:
            f.append("uncorrelated eq true")
        emit(c.list_all("/v3/accounts", {"filters": " and ".join(f) or None}, args.limit))
    elif args.cmd == "account":
        emit(c.call("GET", "/v3/accounts/" + urllib.parse.quote(args.id))[0])
    elif args.cmd == "account-activities":
        emit(c.list_all("/v3/account-activities", {"requested-for": args.identity_id}, args.limit))
    elif args.cmd == "certifications":
        emit(c.list_all("/v3/certifications", {"filters": args.filters}, args.limit))
    elif args.cmd == "aggregate":
        body = {"indices": [args.index], "aggregationType": "DSL", "query": {"query": args.query},
                "aggregationsDsl": {"top": {"terms": {"field": args.field, "size": args.size}}}}
        emit(c.call("POST", "/v3/search/aggregate", None, body)[0])


if __name__ == "__main__":
    main()
