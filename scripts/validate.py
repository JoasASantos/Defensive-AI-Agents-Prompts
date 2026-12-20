#!/usr/bin/env python3
"""Validate every skill in the repository and (optionally) regenerate the catalog.

Checks:
  - SKILL.md has YAML frontmatter with name/description
  - name is kebab-case, <= 64 chars, equals its folder name, unique across the repo
  - description is non-empty and <= 1024 chars
  - capabilities referenced in the body exist in docs/capability-contract.md
  - relative links to references/ files resolve
  - required sections are present

Usage:
  python3 scripts/validate.py            # validate
  python3 scripts/validate.py --catalog  # validate and rewrite docs/catalog.md
No third-party dependencies.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "skills"
CONTRACT = ROOT / "docs" / "capability-contract.md"
CATALOG = ROOT / "docs" / "catalog.md"

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
CAP_PREFIXES = ("siem", "edr", "idp", "email", "fw", "proxy", "dns", "ndr", "waf", "cloud", "cspm",
                "k8s", "dlp", "ti", "sandbox", "asset", "user", "vuln", "case", "notify", "endpoint", "saas",
                "scm", "cicd", "sbom", "registry", "secrets", "app", "db", "asm", "ct", "cert", "domain", "tls",
                "brand", "osint", "ot", "remote_access", "ai", "emulation", "dashboard", "change", "audit", "grc",
                "docs", "data", "backup", "training")
CAP_RE = re.compile(r"`((?:%s)\.[a-z_]+)`" % "|".join(CAP_PREFIXES))
REQUIRED_SECTIONS = ("## When to use", "## Workflow", "## Output", "## Guardrails")
CATEGORY_ORDER = ["soc-operations", "incident-response", "threat-hunting", "detection-engineering",
                  "digital-forensics", "cloud-identity", "network-security", "data-protection",
                  "vuln-intel", "automation", "dashboards", "response-actions", "application-security",
                  "email-security", "endpoint-security", "ot-ics-security", "ai-security", "purple-team",
                  "attack-surface", "threat-intel-ops", "governance-compliance", "vendors"]
INTEGRATIONS = ROOT / "integrations"
SECRET_RE = re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[bp]-[A-Za-z0-9-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
                       r"|sk-[A-Za-z0-9]{32,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.)")


def parse_frontmatter(text: str) -> tuple[dict, str]:
    """Parse the small YAML subset used in SKILL.md frontmatter."""
    if not text.startswith("---"):
        raise ValueError("missing frontmatter")
    end = text.find("\n---", 3)
    if end == -1:
        raise ValueError("unterminated frontmatter")
    raw, body = text[3:end], text[end + 4:]
    data: dict = {}
    meta: dict = {}
    lines = raw.strip("\n").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        if line.startswith("  ") and "metadata" in data:
            k, _, v = line.strip().partition(":")
            meta[k.strip()] = v.split(" #")[0].strip().strip('"\'')
            i += 1
            continue
        key, _, val = line.partition(":")
        key, val = key.strip(), val.strip()
        if val in (">-", ">", "|", "|-"):
            block = []
            i += 1
            while i < len(lines) and (lines[i].startswith("  ") or not lines[i].strip()):
                block.append(lines[i].strip())
                i += 1
            joiner = " " if val.startswith(">") else "\n"
            data[key] = joiner.join(b for b in block if b).strip()
            continue
        data[key] = val.strip('"\'') if val else {}
        i += 1
    if meta:
        data["metadata"] = meta
    return data, body


def known_capabilities() -> set[str]:
    caps: set[str] = set()
    # Every backticked capability in a table row's first column (rows may list several, separated by " / ").
    for line in CONTRACT.read_text().splitlines():
        if line.startswith("| `"):
            first = line.split("|")[1]
            caps.update(re.findall(r"`([a-z0-9_]+\.[a-z_]+)`", first))
    return caps


def main() -> int:
    write_catalog = "--catalog" in sys.argv
    caps = known_capabilities()
    errors: list[str] = []
    warnings: list[str] = []
    seen: dict[str, Path] = {}
    rows: list[tuple[str, str, str, str]] = []

    skill_files = sorted(SKILLS.glob("*/*/SKILL.md"))
    if not skill_files:
        print("no skills found", file=sys.stderr)
        return 1

    for path in skill_files:
        rel = path.relative_to(ROOT)
        folder = path.parent.name
        category = path.parent.parent.name
        text = path.read_text(encoding="utf-8")
        try:
            fm, body = parse_frontmatter(text)
        except ValueError as exc:
            errors.append(f"{rel}: {exc}")
            continue

        name = fm.get("name", "")
        desc = fm.get("description", "")
        if not isinstance(name, str) or not NAME_RE.match(name) or len(name) > 64:
            errors.append(f"{rel}: invalid name {name!r}")
        if name != folder:
            errors.append(f"{rel}: name {name!r} != folder {folder!r}")
        if name in seen:
            errors.append(f"{rel}: duplicate name, also in {seen[name]}")
        seen[name] = rel
        if not isinstance(desc, str) or not desc:
            errors.append(f"{rel}: missing description")
        elif len(desc) > 1024:
            errors.append(f"{rel}: description is {len(desc)} chars (max 1024)")
        if category not in CATEGORY_ORDER:
            warnings.append(f"{rel}: unknown category folder {category!r}")

        for section in REQUIRED_SECTIONS:
            if not re.search(rf"^{re.escape(section)}", body, re.M):
                errors.append(f"{rel}: missing section '{section}'")

        # Only the "Capabilities used" section declares capabilities; elsewhere `dns.log` or
        # `user.name` are usually log or field names.
        cap_section = re.search(r"^## Capabilities used\n(.*?)(?=^## )", body, re.M | re.S)
        if not cap_section:
            warnings.append(f"{rel}: no '## Capabilities used' section")
        scope = cap_section.group(1) if cap_section else ""
        unknown = sorted({c for c in CAP_RE.findall(scope) if c not in caps})
        if unknown:
            errors.append(f"{rel}: unknown capabilities {unknown}")

        for link in re.findall(r"\]\(((?:\./)?references/[^)#\s]+)", text):
            if not (path.parent / link).exists():
                errors.append(f"{rel}: broken link {link}")
        for ref in re.findall(r"`(references/[\w./-]+\.md)`", text):
            if not (path.parent / ref).exists():
                warnings.append(f"{rel}: referenced file not found {ref}")

        lines = text.count("\n")
        if lines > 500:
            warnings.append(f"{rel}: {lines} lines; consider moving material to references/")

        tier = fm.get("metadata", {}).get("tier", "") if isinstance(fm.get("metadata"), dict) else ""
        short = re.split(r"(?<=[.])\s", desc, maxsplit=1)[0] if isinstance(desc, str) else ""
        rows.append((category, name, tier, short))

    # Integration packs: required files, valid JSON, no literal secrets, scripts compile.
    import json, py_compile
    packs = sorted(p for p in INTEGRATIONS.glob("*") if p.is_dir()) if INTEGRATIONS.exists() else []
    for pack in packs:
        rel = pack.relative_to(ROOT)
        for req in ("README.md", "capabilities.yaml", "mcp.json"):
            if not (pack / req).exists():
                errors.append(f"{rel}: missing {req}")
        if (pack / "mcp.json").exists():
            try:
                json.loads((pack / "mcp.json").read_text())
            except ValueError as exc:
                errors.append(f"{rel}/mcp.json: invalid JSON ({exc})")
        if not (SKILLS / "vendors" / pack.name / "SKILL.md").exists():
            warnings.append(f"{rel}: no matching skills/vendors/{pack.name}/SKILL.md")
    for f in list(INTEGRATIONS.rglob("*")) + list((SKILLS / "vendors").rglob("*")) if INTEGRATIONS.exists() else []:
        if f.is_file() and f.suffix in (".md", ".json", ".yaml", ".yml", ".py", ".toml"):
            if SECRET_RE.search(f.read_text(errors="ignore")):
                errors.append(f"{f.relative_to(ROOT)}: looks like it contains a literal secret")
        if f.is_file() and f.suffix == ".py":
            try:
                compile(f.read_text(errors="ignore"), str(f), "exec")
            except SyntaxError as exc:
                errors.append(f"{f.relative_to(ROOT)}: does not compile ({exc})")

    for w in warnings:
        print(f"WARN  {w}")
    for e in errors:
        print(f"ERROR {e}")
    print(f"\n{len(skill_files)} skills, {len(packs)} integration packs checked, {len(errors)} error(s), {len(warnings)} warning(s)")

    if write_catalog and not errors:
        out = ["# Skill Catalog", "", "Generated by `scripts/validate.py --catalog`. Do not edit by hand.", ""]
        cats = sorted({r[0] for r in rows}, key=lambda c: (CATEGORY_ORDER.index(c) if c in CATEGORY_ORDER else 99, c))
        for cat in cats:
            out += [f"## {cat}", "", "| Skill | Tier | What it does |", "|---|---|---|"]
            for c, n, t, s in rows:
                if c == cat:
                    out.append(f"| [`{n}`](../skills/{c}/{n}/SKILL.md) | {t} | {s.replace('|', '/')} |")
            out.append("")
        CATALOG.write_text("\n".join(out), encoding="utf-8")
        print(f"wrote {CATALOG.relative_to(ROOT)}")

    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
