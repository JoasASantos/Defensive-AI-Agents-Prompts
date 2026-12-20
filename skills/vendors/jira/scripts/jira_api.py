#!/usr/bin/env python3
"""Jira Cloud REST API v3 CLI for blue-team agents (read-only by default, gated case writes).

Status: not tested against a live tenant. Standard library only.
Auth: Basic base64(email:api_token) from env JIRA_EMAIL + JIRA_API_TOKEN; site JIRA_BASE_URL
      (https://<site>.atlassian.net). Optional separate writer: JIRA_RESPONSE_EMAIL + JIRA_RESPONSE_API_TOKEN.
Permissions: read = Browse Projects on the security project (OAuth scopes read:jira-work, read:jira-user);
             writes (comment/create/transition) = Add Comments / Create Issues / Transition Issues (write:jira-work).
Docs: https://developer.atlassian.com/cloud/jira/platform/rest/v3/intro/
      https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/
      https://developer.atlassian.com/cloud/jira/platform/rate-limiting/
Writes (comment, create, transition) only run with --execute --confirm <ISSUE-KEY or PROJECT>; otherwise dry run.
No delete operations are implemented.
"""
import argparse
import base64
import json
import os
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def die(msg, code=1):
    print(json.dumps({"error": msg}), file=sys.stderr)
    sys.exit(code)


def auth(write=False):
    if write and os.environ.get("JIRA_RESPONSE_EMAIL") and os.environ.get("JIRA_RESPONSE_API_TOKEN"):
        user, tok = os.environ["JIRA_RESPONSE_EMAIL"], os.environ["JIRA_RESPONSE_API_TOKEN"]
    else:
        user, tok = os.environ.get("JIRA_EMAIL"), os.environ.get("JIRA_API_TOKEN")
    if not user or not tok:
        die("Set JIRA_EMAIL and JIRA_API_TOKEN (and JIRA_BASE_URL)")
    return "Basic " + base64.b64encode(("%s:%s" % (user, tok)).encode()).decode()


def request(method, path, params=None, body=None, write=False, retries=4):
    base = os.environ.get("JIRA_BASE_URL", "").rstrip("/")
    if not base:
        die("Set JIRA_BASE_URL (https://<site>.atlassian.net)")
    url = base + path
    if params:
        url += "?" + urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": auth(write), "Accept": "application/json", "User-Agent": "defensive-ai-agents/1.0"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    delay = 2.0
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {"status": resp.status}
        except urllib.error.HTTPError as e:
            # Retry only reads (GET and read-only POST searches); writes are not retried automatically.
            if e.code in (429, 503) and not write and attempt < retries:
                wait = float(e.headers.get("Retry-After") or delay) * random.uniform(0.7, 1.3)
                print("HTTP %s (%s), retrying in %.1fs" % (e.code, e.headers.get("RateLimit-Reason", "-"), wait),
                      file=sys.stderr)
                time.sleep(wait)
                delay = min(delay * 2, 60)
                continue
            detail = e.read().decode("utf-8", "replace")[:500]
            die("HTTP %s on %s %s: %s" % (e.code, method, path, detail))
        except urllib.error.URLError as e:
            die("Network error: %s" % e.reason)
    die("Retries exhausted")


def adf(text):
    """Plain text -> minimal Atlassian Document Format (one paragraph per line block)."""
    paras = [p for p in text.split("\n\n") if p.strip()] or [text]
    return {"type": "doc", "version": 1,
            "content": [{"type": "paragraph", "content": [{"type": "text", "text": p}]} for p in paras]}


def paged(path, key, limit, params=None):
    """startAt/maxResults pagination (comments, changelog, user search)."""
    out, start = [], 0
    while len(out) < limit:
        p = dict(params or {}, startAt=start, maxResults=min(100, limit - len(out)))
        r = request("GET", path, p)
        items = r.get(key, []) if isinstance(r, dict) else r
        out += items
        if not items or (isinstance(r, dict) and (r.get("isLast") or start + len(items) >= r.get("total", 10 ** 9))):
            break
        start += len(items)
    return out[:limit]


def cmd_myself(a):
    return request("GET", "/rest/api/3/myself")


def cmd_search(a):
    out, token = [], None
    while len(out) < a.limit:
        r = request("GET", "/rest/api/3/search/jql",
                    {"jql": a.jql, "fields": a.fields, "maxResults": min(100, a.limit - len(out)),
                     "nextPageToken": token})
        out += r.get("issues", [])
        new = r.get("nextPageToken")
        if not new or new == token or r.get("isLast"):
            break
        token = new
    return {"jql": a.jql, "count": len(out), "issues": out[: a.limit]}


def cmd_count(a):
    return request("POST", "/rest/api/3/search/approximate-count", body={"jql": a.jql})


def cmd_get(a):
    return request("GET", "/rest/api/3/issue/" + urllib.parse.quote(a.key),
                   {"fields": a.fields, "expand": "names"})


def cmd_comments(a):
    return paged("/rest/api/3/issue/%s/comment" % urllib.parse.quote(a.key), "comments", a.limit)


def cmd_changelog(a):
    return paged("/rest/api/3/issue/%s/changelog" % urllib.parse.quote(a.key), "values", a.limit)


def cmd_transitions(a):
    return request("GET", "/rest/api/3/issue/%s/transitions" % urllib.parse.quote(a.key))


def cmd_fields(a):
    types = request("GET", "/rest/api/3/issue/createmeta/%s/issuetypes" % urllib.parse.quote(a.project))
    items = types.get("issueTypes") or types.get("values") or []
    if not a.issuetype:
        return items
    match = [t for t in items if t.get("name", "").lower() == a.issuetype.lower()]
    if not match:
        die("Issue type %r not found in %s" % (a.issuetype, a.project))
    return request("GET", "/rest/api/3/issue/createmeta/%s/issuetypes/%s" % (urllib.parse.quote(a.project), match[0]["id"]))


def cmd_user_search(a):
    return request("GET", "/rest/api/3/user/search", {"query": a.query, "maxResults": a.limit})


def gated(a, target, plan, fn):
    if a.execute and a.confirm == target:
        plan["executed"] = True
        plan["result"] = fn()
    else:
        plan.update(executed=False, dry_run=True, note="Not executed. Re-run with --execute --confirm %s" % target)
    return plan


def read_text(a):
    if getattr(a, "text_file", None):
        with open(a.text_file) as fh:
            return fh.read()
    return a.text or ""


def cmd_comment(a):
    text = read_text(a)
    if not text:
        die("--text or --text-file required")
    plan = {"op": "comment", "tier": "R*", "key": a.key, "text": text}
    return gated(a, a.key, plan, lambda: request("POST", "/rest/api/3/issue/%s/comment" % urllib.parse.quote(a.key),
                                                body={"body": adf(text)}, write=True))


def cmd_create(a):
    desc = ""
    if a.description_file:
        with open(a.description_file) as fh:
            desc = fh.read()
    elif a.description:
        desc = a.description
    fields = {"project": {"key": a.project}, "issuetype": {"name": a.type}, "summary": a.summary}
    if desc:
        fields["description"] = adf(desc)
    if a.labels:
        fields["labels"] = [l.strip() for l in a.labels.split(",") if l.strip()]
    if a.extra:
        fields.update(json.loads(a.extra))
    plan = {"op": "create", "tier": "R*", "fields": fields}
    return gated(a, a.project, plan, lambda: request("POST", "/rest/api/3/issue", body={"fields": fields}, write=True))


def cmd_transition(a):
    avail = request("GET", "/rest/api/3/issue/%s/transitions" % urllib.parse.quote(a.key)).get("transitions", [])
    match = [t for t in avail if t.get("id") == a.to or t.get("name", "").lower() == a.to.lower()
             or (t.get("to") or {}).get("name", "").lower() == a.to.lower()]
    if not match:
        die("Transition %r not available; options: %s" % (a.to, [t.get("name") for t in avail]))
    t = match[0]
    plan = {"op": "transition", "tier": "R*", "key": a.key, "transition": {"id": t["id"], "name": t.get("name"),
            "to": (t.get("to") or {}).get("name")}}
    body = {"transition": {"id": t["id"]}}
    if a.comment:
        body["update"] = {"comment": [{"add": {"body": adf(a.comment)}}]}
    return gated(a, a.key, plan, lambda: request("POST", "/rest/api/3/issue/%s/transitions" % urllib.parse.quote(a.key),
                                                body=body, write=True))


def main():
    p = argparse.ArgumentParser(description="Jira Cloud REST v3 client (JSON to stdout; writes gated)")
    s = p.add_subparsers(dest="cmd", required=True)
    x = s.add_parser("myself", help="GET /rest/api/3/myself (check credentials)"); x.set_defaults(f=cmd_myself)
    x = s.add_parser("search", help="GET /rest/api/3/search/jql (nextPageToken pagination)")
    x.add_argument("jql"); x.add_argument("--fields", default="summary,status,priority,assignee,labels,created,updated")
    x.add_argument("--limit", type=int, default=100); x.set_defaults(f=cmd_search)
    x = s.add_parser("count", help="POST /rest/api/3/search/approximate-count"); x.add_argument("jql"); x.set_defaults(f=cmd_count)
    x = s.add_parser("get", help="GET /rest/api/3/issue/{key}"); x.add_argument("key"); x.add_argument("--fields"); x.set_defaults(f=cmd_get)
    x = s.add_parser("comments", help="GET /rest/api/3/issue/{key}/comment"); x.add_argument("key"); x.add_argument("--limit", type=int, default=200); x.set_defaults(f=cmd_comments)
    x = s.add_parser("changelog", help="GET /rest/api/3/issue/{key}/changelog"); x.add_argument("key"); x.add_argument("--limit", type=int, default=500); x.set_defaults(f=cmd_changelog)
    x = s.add_parser("transitions", help="GET /rest/api/3/issue/{key}/transitions"); x.add_argument("key"); x.set_defaults(f=cmd_transitions)
    x = s.add_parser("fields", help="GET /rest/api/3/issue/createmeta/{project}/issuetypes[/{id}]")
    x.add_argument("project"); x.add_argument("issuetype", nargs="?"); x.set_defaults(f=cmd_fields)
    x = s.add_parser("user-search", help="GET /rest/api/3/user/search"); x.add_argument("query"); x.add_argument("--limit", type=int, default=10); x.set_defaults(f=cmd_user_search)
    for name, fn in (("comment", cmd_comment), ("create", cmd_create), ("transition", cmd_transition)):
        x = s.add_parser(name, help="%s (R*, dry run unless --execute --confirm)" % name)
        if name in ("comment", "transition"):
            x.add_argument("key")
        if name == "comment":
            x.add_argument("--text"); x.add_argument("--text-file")
        if name == "create":
            x.add_argument("--project", required=True); x.add_argument("--type", required=True)
            x.add_argument("--summary", required=True); x.add_argument("--description")
            x.add_argument("--description-file"); x.add_argument("--labels")
            x.add_argument("--extra", help='JSON of extra fields, e.g. {"customfield_10050": {"value": "High"}}')
        if name == "transition":
            x.add_argument("--to", required=True, help="transition id, transition name or target status name")
            x.add_argument("--comment")
        x.add_argument("--execute", action="store_true"); x.add_argument("--confirm", default="")
        x.set_defaults(f=fn)
    a = p.parse_args()
    json.dump(a.f(a), sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
