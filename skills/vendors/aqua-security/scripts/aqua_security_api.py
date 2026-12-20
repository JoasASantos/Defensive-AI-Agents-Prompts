#!/usr/bin/env python3
"""Aqua Platform (SaaS) read-only CLI for blue-team agents (Python 3 standard library only).

Tested status: NOT tested against a live tenant.
Docs: Aqua API reference is behind a customer login (docs.aquasec.com). Endpoints and the HMAC token flow were
confirmed from Aqua's open-source Terraform provider (github.com/aquasecurity/terraform-provider-aquasec,
client/*.go and consts/consts.go) and support article 16000127855 (checked 2026-12).

Environment:
  AQUA_URL          SaaS console URL: https://cloud.aquasec.com | https://eu-1.cloud.aquasec.com |
                    https://asia-1.cloud.aquasec.com | https://asia-2.cloud.aquasec.com | https://ap-2.cloud.aquasec.com
  AQUA_API_KEY      API key (Settings > API Keys), read-only role
  AQUA_API_SECRET   API secret (used to HMAC-sign the token request)
  AQUA_TOKEN        optional pre-issued bearer token (skips the signed token request)
  AQUA_ESE_URL      optional Workload Protection URL (https://<env-id>.cloud.aquasec.com), skips /v1/envs discovery
  AQUA_RESPONSE_API_KEY / AQUA_RESPONSE_API_SECRET  separate key used only by gated write actions
Required permissions: read on Images, Risks/Vulnerabilities, Enforcers, Runtime Policies (names TODO-verify).
Output: JSON on stdout, errors on stderr, non-zero exit on failure.
Write actions (tier C) print the planned request unless --execute AND --confirm "<registry>/<repo>:<tag>" are given.
"""
import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-aqua/1.0"
REGIONS = {
    "https://cloud.aquasec.com": ("https://api.cloudsploit.com", "https://prov.cloud.aquasec.com"),
    "https://eu-1.cloud.aquasec.com": ("https://eu-1.api.cloudsploit.com", "https://prov-eu-1.cloud.aquasec.com"),
    "https://asia-1.cloud.aquasec.com": ("https://asia-1.api.cloudsploit.com", "https://prov-asia-1.cloud.aquasec.com"),
    "https://asia-2.cloud.aquasec.com": ("https://asia-2.api.cloudsploit.com", "https://prov-asia-2.cloud.aquasec.com"),
    "https://ap-2.cloud.aquasec.com": ("https://ap-2.api.cloudsploit.com", "https://prov-ap-2.cloud.aquasec.com"),
}


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def http(method, url, headers, body=None, retries=5):
    data = body.encode() if isinstance(body, str) else body
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", UA)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in headers.items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < retries:
                wait = e.headers.get("Retry-After")
                time.sleep(float(wait) if wait and wait.isdigit() else min(2 ** attempt, 30))
                continue
            die(f"HTTP {e.code} on {method} {urllib.parse.urlsplit(url).path}: {e.read().decode(errors='replace')[:500]}")
        except urllib.error.URLError as e:
            die(f"connection error on {url}: {e.reason}")
    die("retries exhausted")


class Client:
    def __init__(self, key_env="AQUA_API_KEY", secret_env="AQUA_API_SECRET"):
        self.console = os.environ.get("AQUA_URL", "https://cloud.aquasec.com").rstrip("/")
        if self.console not in REGIONS:
            die("AQUA_URL must be a SaaS console URL (see header); self-hosted Aqua is not supported by this script")
        self.token_url, self.prov_url = REGIONS[self.console]
        self.read_only = key_env == "AQUA_API_KEY"
        self.token = os.environ.get("AQUA_TOKEN") if self.read_only else None
        self.key, self.secret = os.environ.get(key_env), os.environ.get(secret_env)
        if not self.token:
            if not self.key or not self.secret:
                die(f"set {key_env} and {secret_env} (or AQUA_TOKEN)")
            self.token = self._token()
        self.ese = os.environ.get("AQUA_ESE_URL", "").rstrip("/") or self._ese_url()

    def _token(self):
        path = "/v2/tokens"
        # Short-lived token (minutes, 1-1500) limited to the HTTP methods this client needs
        # ("API methods the token has access to" per the Terraform provider schema; value format TODO-verify).
        methods = ["GET"] if self.read_only else ["GET", "POST"]
        body = json.dumps({"validity": 30, "allowed_endpoints": methods}, separators=(",", ":"))
        ts = str(int(time.time()))
        sig = hmac.new(self.secret.encode(), (ts + "POST" + path + body).encode(), hashlib.sha256).hexdigest()
        resp = http("POST", self.token_url + path, {"X-API-Key": self.key, "X-Timestamp": ts, "X-Signature": sig}, body)
        tok = resp.get("data")
        if not isinstance(tok, str):
            die("token response missing 'data' string")
        return tok

    def _ese_url(self):
        resp = http("GET", self.prov_url + "/v1/envs", {"Authorization": "Bearer " + self.token})
        ese = (resp.get("data") or {}).get("ese_url")
        if not ese:
            die("could not discover ese_url from /v1/envs; set AQUA_ESE_URL")
        return "https://" + ese

    def get(self, path, params=None):
        url = self.ese + path
        if params:
            url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        return http("GET", url, {"Authorization": "Bearer " + self.token})

    def post(self, path, payload):
        return http("POST", self.ese + path, {"Authorization": "Bearer " + self.token}, json.dumps(payload))

    def paged(self, path, params, limit, pagesize=100):
        out, page = [], 1
        while len(out) < limit:
            p = dict(params, page=page, pagesize=min(pagesize, limit))
            resp = self.get(path, p)
            items = resp.get("result") or []
            out.extend(items)
            count = resp.get("count")
            if not items or (isinstance(count, int) and page * p["pagesize"] >= count):
                break
            page += 1
        return out[:limit]


def emit(obj):
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")


def q(s):
    return urllib.parse.quote(s, safe="")


def cmd_whoami_env(a):
    c = Client()
    emit({"console": c.console, "token_url": c.token_url, "ese_url": c.ese, "token_obtained": bool(c.token)})


def cmd_registries(a):
    emit(Client().get("/api/v1/registries"))


def cmd_image(a):
    emit(Client().get(f"/api/v2/images/{q(a.registry)}/{urllib.parse.quote(a.repo, safe='/')}/{q(a.tag)}"))


def cmd_vulns(a):
    params = {"include_vpatch_info": "true", "show_negligible": str(a.show_negligible).lower(),
              "hide_base_image": "false", "image_name": a.image, "registry_name": a.registry}
    emit(Client().paged("/api/v2/risks/vulnerabilities", params, a.limit))


def cmd_enforcer_groups(a):
    c = Client()
    emit(c.get(f"/api/v1/hostsbatch/{q(a.name)}") if a.name else c.get("/api/v1/hostsbatch"))


def cmd_runtime_policy(a):
    emit(Client().get(f"/api/v2/runtime_policies/{q(a.name)}"))


def cmd_acks(a):
    emit(Client().get("/api/v2/risks/acknowledge", {"order_by": "date"}))


def cmd_disallow(a, allow=False):
    target = f"{a.registry}/{a.repo}:{a.tag}"
    path = "/api/v1/images/allow" if allow else "/api/v1/images/disallow"
    payload = {"comment": a.comment, "images": [{"registry": a.registry, "repository": a.repo, "tag": a.tag}]}
    if not a.execute or a.confirm != target:
        emit({"dry_run": True, "tier": "C", "plan": {"method": "POST", "path": path, "body": payload},
              "rollback": "allow-image" if not allow else "disallow-image",
              "how_to_execute": f'after human approval re-run with --execute --confirm "{target}"'})
        return
    c = Client("AQUA_RESPONSE_API_KEY", "AQUA_RESPONSE_API_SECRET")
    emit({"executed": path, "target": target, "response": c.post(path, payload)})


def main():
    p = argparse.ArgumentParser(description="Aqua Platform read-only CLI (write actions gated)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("whoami-env", help="authenticate and show resolved endpoints")
    s.set_defaults(func=cmd_whoami_env)
    s = sub.add_parser("registries", help="list registries")
    s.set_defaults(func=cmd_registries)
    s = sub.add_parser("image", help="get one image (scan status, assurance, disallowed)")
    s.add_argument("--registry", required=True)
    s.add_argument("--repo", required=True)
    s.add_argument("--tag", required=True)
    s.set_defaults(func=cmd_image)
    s = sub.add_parser("vulns", help="vulnerability risks (optionally for one image)")
    s.add_argument("--image", help="repo:tag, e.g. library/nginx:1.25")
    s.add_argument("--registry", help="registry name as shown in Aqua")
    s.add_argument("--show-negligible", action="store_true")
    s.add_argument("--limit", type=int, default=500)
    s.set_defaults(func=cmd_vulns)
    s = sub.add_parser("enforcer-groups", help="list enforcer groups or get one")
    s.add_argument("--name")
    s.set_defaults(func=cmd_enforcer_groups)
    s = sub.add_parser("runtime-policy", help="get a runtime policy by name")
    s.add_argument("name")
    s.set_defaults(func=cmd_runtime_policy)
    s = sub.add_parser("acks", help="list acknowledged (risk-accepted) vulnerabilities")
    s.set_defaults(func=cmd_acks)
    for name, allow in (("disallow-image", False), ("allow-image", True)):
        s = sub.add_parser(name, help=f"TIER C: {name} (dry run unless --execute --confirm)")
        s.add_argument("--registry", required=True)
        s.add_argument("--repo", required=True)
        s.add_argument("--tag", required=True)
        s.add_argument("--comment", required=True, help="ticket / justification")
        s.add_argument("--confirm", help='must equal "<registry>/<repo>:<tag>"')
        s.add_argument("--execute", action="store_true")
        s.set_defaults(func=lambda a, allow=allow: cmd_disallow(a, allow))
    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
