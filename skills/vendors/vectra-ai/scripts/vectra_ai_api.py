#!/usr/bin/env python3
"""vectra_ai_api.py: read-first CLI for the Vectra AI Platform REST API (v3.x, RUX / SaaS).

Tested status : NOT tested against a live tenant. Written from the official OpenAPI spec.
Docs          : https://apidocs.vectra.ai/ (spec: https://apidocs.vectra.ai/vectraai-rest-api.yaml)
                https://docs.vectra.ai/configuration/access/api-rux/v34-api-guide-rux
Auth          : OAuth2 client credentials. POST {VECTRA_BASE_URL}/oauth2/token with HTTP Basic
                (client_id:client_secret) and grant_type=client_credentials, then Bearer token.
Required role : an API client with a read-only role ("read" scope) for every read subcommand.
                The close-* subcommands need an API client whose role can triage/close detections.
                Keep that client separate from the read client.
Environment   : VECTRA_BASE_URL (e.g. https://123456789.ab1.portal.vectra.ai), VECTRA_CLIENT_ID,
                VECTRA_CLIENT_SECRET, optional VECTRA_API_VERSION (default v3.4).

Standard library only. JSON to stdout, errors to stderr, non-zero exit on failure.
Read-only by default: close-* subcommands print a dry run unless --execute and --confirm <id> are given.

Examples:
  vectra_ai_api.py detections --since 24h --state active --limit 200
  vectra_ai_api.py detection 1234
  vectra_ai_api.py entities --type host --prioritized --limit 50
  vectra_ai_api.py entity 42 --type account
  vectra_ai_api.py detection-events --since 1h
  vectra_ai_api.py lockdown
  vectra_ai_api.py investigate "SELECT query, COUNT(*) AS c FROM network.dns._all WHERE timestamp >= date_add('day', -1, now()) GROUP BY query ORDER BY c DESC LIMIT 50"
  vectra_ai_api.py close-detection 1234 --reason benign --execute --confirm 1234
"""
import argparse
import base64
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "defensive-ai-agents-prompts/vectra-ai-cli"


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def env(name, required=True, default=None):
    val = os.environ.get(name, default)
    if required and not val:
        die(f"missing environment variable {name}")
    return val


def since_to_iso(since):
    """'24h', '7d', '30m' -> ISO 8601 UTC string; ISO strings pass through."""
    if not since:
        return None
    units = {"m": 60, "h": 3600, "d": 86400}
    if since[-1] in units and since[:-1].isdigit():
        t = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=int(since[:-1]) * units[since[-1]])
        return t.strftime("%Y-%m-%dT%H:%M:%SZ")
    return since


class Client:
    def __init__(self):
        self.base = env("VECTRA_BASE_URL").rstrip("/")
        self.version = env("VECTRA_API_VERSION", required=False, default="v3.4")
        self.cid = env("VECTRA_CLIENT_ID")
        self.secret = env("VECTRA_CLIENT_SECRET")
        self.token = None
        self.token_exp = 0
        self.last_status = None

    def _token(self):
        if self.token and time.time() < self.token_exp - 60:
            return self.token
        basic = base64.b64encode(f"{self.cid}:{self.secret}".encode()).decode()
        body = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode()
        req = urllib.request.Request(self.base + "/oauth2/token", data=body, method="POST", headers={
            "Authorization": "Basic " + basic,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json", "User-Agent": UA})
        data = self._send(req, auth=False)
        self.token = data.get("access_token")
        if not self.token:
            die("token response did not contain access_token")
        self.token_exp = time.time() + int(data.get("expires_in", 3600))
        return self.token

    def _send(self, req, auth=True, raw=False):
        for attempt in range(6):
            if auth:
                req.add_header("Authorization", "Bearer " + self._token())
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    self.last_status = resp.status
                    payload = resp.read()
                    if raw:
                        return payload
                    return json.loads(payload) if payload else {}
            except urllib.error.HTTPError as e:
                if e.code == 429 or e.code >= 500:
                    wait = int(e.headers.get("Retry-After", "0") or 0) or min(60, 2 ** attempt * 2)
                    print(f"HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
                    time.sleep(wait)
                    continue
                if e.code == 401 and auth and attempt == 0:
                    self.token = None
                    continue
                die(f"HTTP {e.code} {e.reason}: {e.read()[:500].decode(errors='replace')}")
            except urllib.error.URLError as e:
                die(f"connection error: {e.reason}")
        die("giving up after repeated 429/5xx responses")

    def url(self, path, params=None):
        u = f"{self.base}/api/{self.version}/{path.lstrip('/')}"
        if params:
            u += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")})
        return u

    def get(self, path, params=None, raw=False):
        req = urllib.request.Request(self.url(path, params), headers={"Accept": "application/json", "User-Agent": UA})
        return self._send(req, raw=raw)

    def send_json(self, method, path, body):
        req = urllib.request.Request(self.url(path), data=json.dumps(body).encode(), method=method, headers={
            "Content-Type": "application/json", "Accept": "application/json", "User-Agent": UA})
        return self._send(req)

    def paged(self, path, params, limit):
        """Page-number pagination with DRF-style 'next' links."""
        params = dict(params)
        params.setdefault("page_size", min(limit, 1000))
        out, url = [], self.url(path, params)
        while url and len(out) < limit:
            req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
            data = self._send(req)
            if isinstance(data, list):
                out.extend(data)
                break
            out.extend(data.get("results", []))
            url = data.get("next")
        return out[:limit]

    def checkpoint(self, path, params, limit):
        """Checkpoint pagination for /events/* (from, limit, next_checkpoint, remaining_count)."""
        params = dict(params)
        out = []
        while len(out) < limit:
            params["limit"] = min(1000, limit - len(out))
            data = self.get(path, params)
            events = data.get("events", [])
            out.extend(events)
            if not events or not data.get("remaining_count"):
                break
            params["from"] = data.get("next_checkpoint")
        return out[:limit]


def gated(args, target, action, call):
    if not args.execute or args.confirm != str(target):
        print(json.dumps({"dry_run": True, "would_do": action, "target": str(target),
                          "how_to_execute": f"add --execute --confirm {target} after human approval"}, indent=2))
        return
    print(json.dumps(call(), indent=2))


def main():
    p = argparse.ArgumentParser(description="Vectra AI Platform API (read-only by default)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("detections", help="list detections (GET /detections)")
    s.add_argument("--since", help="last_timestamp_gte, e.g. 24h, 7d or ISO time")
    s.add_argument("--state", choices=["active", "inactive", "fixed"], help="detection state filter")
    s.add_argument("--category", help="detection_category, e.g. 'command & control'")
    s.add_argument("--src-ip")
    s.add_argument("--entity-id")
    s.add_argument("--host-id")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("detection", help="get one detection")
    s.add_argument("id")

    s = sub.add_parser("entities", help="list entities (hosts and accounts) by urgency")
    s.add_argument("--type", choices=["host", "account"])
    s.add_argument("--prioritized", action="store_true")
    s.add_argument("--since", help="last_detection_timestamp_gte")
    s.add_argument("--name")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("entity", help="get one entity")
    s.add_argument("id")
    s.add_argument("--type", choices=["host", "account"], required=True)

    for name in ("host", "account"):
        s = sub.add_parser(name, help=f"get one {name} (GET /{name}s/<id>)")
        s.add_argument("id")
    s = sub.add_parser("hosts", help="list hosts (GET /hosts)")
    s.add_argument("--name")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("detection-events", help="detection event stream (GET /events/detections)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("entity-scoring", help="entity scoring events (GET /events/entity_scoring)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)
    s = sub.add_parser("audits", help="audit events (GET /events/audits)")
    s.add_argument("--since", default="24h")
    s.add_argument("--limit", type=int, default=500)

    s = sub.add_parser("lockdown", help="entities currently in lockdown (GET /lockdown)")
    s.add_argument("--type", choices=["host", "account", "traffic"])

    s = sub.add_parser("assignments", help="list assignments")
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("pcap", help="download a detection PCAP (GET /detections/<id>/pcap)")
    s.add_argument("id")
    s.add_argument("--out", required=True, help="output file path (evidence store)")

    s = sub.add_parser("investigate", help="run an Investigations SQL query (POST /investigations, then poll)")
    s.add_argument("sql")
    s.add_argument("--timeout", type=int, default=300)

    for name, path in (("close-detection", "detections"), ("close-host", "hosts"), ("close-account", "accounts")):
        s = sub.add_parser(name, help=f"close a {path[:-1]} (PATCH /{path}/<id>/close), gated")
        s.add_argument("id")
        s.add_argument("--reason", choices=["remediated", "benign"], required=True)
        s.add_argument("--execute", action="store_true")
        s.add_argument("--confirm")

    args = p.parse_args()
    c = Client()
    r = None

    if args.cmd == "detections":
        r = c.paged("detections", {"last_timestamp_gte": since_to_iso(args.since), "state": args.state,
                                   "detection_category": args.category, "src_ip": args.src_ip,
                                   "entity_id": args.entity_id, "host_id": args.host_id,
                                   "ordering": "-last_timestamp"}, args.limit)
    elif args.cmd == "detection":
        r = c.get(f"detections/{args.id}")
    elif args.cmd == "entities":
        r = c.paged("entities", {"type": args.type, "is_prioritized": "true" if args.prioritized else None,
                                 "last_detection_timestamp_gte": since_to_iso(args.since), "name": args.name},
                    args.limit)
    elif args.cmd == "entity":
        r = c.get(f"entities/{args.id}", {"type": args.type})
    elif args.cmd in ("host", "account"):
        r = c.get(f"{args.cmd}s/{args.id}")
    elif args.cmd == "hosts":
        r = c.paged("hosts", {"name": args.name}, args.limit)
    elif args.cmd in ("detection-events", "entity-scoring", "audits"):
        path = {"detection-events": "events/detections", "entity-scoring": "events/entity_scoring",
                "audits": "events/audits"}[args.cmd]
        r = c.checkpoint(path, {"event_timestamp_gte": since_to_iso(args.since)}, args.limit)
    elif args.cmd == "lockdown":
        r = c.get("lockdown", {"type": args.type})
    elif args.cmd == "assignments":
        r = c.paged("assignments", {}, args.limit)
    elif args.cmd == "pcap":
        data = c.get(f"detections/{args.id}/pcap", raw=True)
        with open(args.out, "wb") as fh:
            fh.write(data)
        r = {"saved": args.out, "bytes": len(data)}
    elif args.cmd == "investigate":
        sub_r = c.send_json("POST", "investigations", {"query": args.sql, "version": "1.0"})
        rid = sub_r.get("request_id") or sub_r.get("requestId")
        if not rid:
            die(f"no requestId in response: {sub_r}")
        deadline = time.time() + args.timeout
        while True:
            r = c.get(f"investigations/{rid}")
            if c.last_status != 202:  # 202 = still processing, 200 = results ready
                break
            if time.time() > deadline:
                die(f"investigation {rid} still running after {args.timeout}s")
            time.sleep(13)  # endpoint is rate-limited to 5 requests/min per user
    elif args.cmd.startswith("close-"):
        path = {"close-detection": "detections", "close-host": "hosts", "close-account": "accounts"}[args.cmd]
        gated(args, args.id, f"PATCH /api/{c.version}/{path}/{args.id}/close reason={args.reason}",
              lambda: c.send_json("PATCH", f"{path}/{args.id}/close", {"reason": args.reason}))
        return
    print(json.dumps(r, indent=2, default=str))


if __name__ == "__main__":
    main()
