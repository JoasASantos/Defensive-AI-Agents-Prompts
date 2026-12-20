#!/usr/bin/env python3
"""Build a self-contained offline HTML dashboard from the template and a data JSON (stdlib only).

Usage:
  python3 -I build_dashboard.py --template dashboard-template.html --data data.json --out dashboard.html
  python3 -I build_dashboard.py --template dashboard-template.html --data data.json \
      --csv-table "Oldest open alerts=open_alerts.csv" --out dashboard.html

- Validates the data against the contract in data-contract.md (minimal checks).
- Escapes the JSON so it can never close the <script> element (<, >, &, U+2028, U+2029).
- Refuses to embed values that look like secrets.
- Never fetches anything from the network.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from pathlib import Path

DATA_BLOCK = re.compile(r'(<script type="application/json" id="dashboard-data">)(.*?)(</script>)', re.S)
SECRET = re.compile(r"(AKIA[0-9A-Z]{16}|xox[bpas]-[0-9A-Za-z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
                    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.|(?i:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S{6,})")
COLOR = re.compile(r"^(sev-(critical|high|medium|low|informational)|st-(good|warn|bad|neutral)|cat[1-8])$")


def safe_json(obj) -> str:
    text = json.dumps(obj, ensure_ascii=False, indent=1)
    return (text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def to_number(v: str):
    try:
        f = float(v.replace(",", "")) if isinstance(v, str) else v
        return int(f) if isinstance(f, float) and f.is_integer() else f
    except (ValueError, AttributeError):
        return v


def csv_table(spec: str) -> dict:
    title, _, path = spec.partition("=")
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        return {"id": re.sub(r"\W+", "_", title.lower()), "title": title, "columns": [], "rows": []}
    cols = []
    for key in rows[0].keys():
        values = [r[key] for r in rows if r.get(key) not in (None, "")]
        numeric = values and all(isinstance(to_number(v), (int, float)) for v in values)
        ctype = "severity" if key.lower() in ("severity", "urgency", "risk_level") else ("number" if numeric else "string")
        cols.append({"key": key, "label": key, "type": ctype})
    for r in rows:
        for c in cols:
            if c["type"] == "number":
                r[c["key"]] = to_number(r[c["key"]]) if r[c["key"]] not in (None, "") else None
    return {"id": re.sub(r"\W+", "_", title.lower()).strip("_"), "title": title, "columns": cols, "rows": rows}


def check(data: dict) -> list[str]:
    problems = []
    if not isinstance(data.get("meta"), dict) or not data["meta"].get("title"):
        problems.append("meta.title is required")
    for k in data.get("kpis", []):
        if k.get("unit") == "%" and k.get("n") is None:
            problems.append(f"kpi {k.get('id')}: rate without n (sample size)")
    donuts = [c for c in data.get("charts", []) if c.get("type") not in ("line", "bar")]
    if donuts:
        problems.append(f"unsupported chart types (use line or bar): {[c.get('id') for c in donuts]}")
    for c in data.get("charts", []):
        for s in c.get("series", []) + c.get("bars", []):
            if s.get("color") and not COLOR.match(str(s["color"])):
                problems.append(f"chart {c.get('id')}: color {s['color']!r} is not a palette token")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--csv-table", action="append", default=[], help='"Title=path.csv", repeatable')
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    data = json.loads(Path(args.data).read_text(encoding="utf-8"))
    data.setdefault("tables", [])
    for spec in args.csv_table:
        data["tables"].append(csv_table(spec))

    problems = check(data)
    blob = json.dumps(data, ensure_ascii=False)
    if SECRET.search(blob):
        problems.append("data contains a value that looks like a secret; redact it as [REDACTED:secret]")
    if problems:
        for p in problems:
            print(f"ERROR {p}", file=sys.stderr)
        return 1

    template = Path(args.template).read_text(encoding="utf-8")
    if not DATA_BLOCK.search(template):
        print("ERROR template has no dashboard-data block", file=sys.stderr)
        return 1
    payload = "\n" + safe_json(data) + "\n"
    html = DATA_BLOCK.sub(lambda m: m.group(1) + payload + m.group(3), template, count=1)
    Path(args.out).write_text(html, encoding="utf-8")
    print(f"wrote {args.out} ({len(html):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
