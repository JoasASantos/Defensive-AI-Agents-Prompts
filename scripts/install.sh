#!/usr/bin/env bash
# Install Defensive AI Agents Prompts (blue-team skills) into one or more AI agent runtimes.
#
# Skills live in skills/<category>/<skill>/SKILL.md; agents expect a flat
# <skills-dir>/<skill>/SKILL.md layout, so this script flattens on install.
#
# Usage:
#   scripts/install.sh [--target claude|opencode|codex|agents|all] [--scope user|project]
#                      [--mode symlink|copy] [--category NAME]... [--skill NAME]...
#                      [--vendor NAME]... [--all-vendors] [--dest DIR] [--uninstall] [--list] [--dry-run]
#
# Vendor skills (skills/vendors/*) are only installed when named with --vendor or --all-vendors.
#
# Examples:
#   scripts/install.sh --target claude                       # all skills, ~/.claude/skills (symlinks)
#   scripts/install.sh --target all --scope project          # into ./.claude/skills, ./.opencode/skills, ./.agents/skills
#   scripts/install.sh --target codex --category soc-operations --mode copy
#   scripts/install.sh --dest ~/my-agent/skills --skill alert-triage --skill ioc-enrichment
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKILLS_DIR="$REPO_DIR/skills"

TARGETS=() ; CATEGORIES=() ; ONLY=() ; VENDORS=() ; ALL_VENDORS=0
SCOPE="user" ; MODE="symlink" ; DEST="" ; UNINSTALL=0 ; LIST=0 ; DRY=0

die() { echo "error: $*" >&2; exit 1; }
usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)    TARGETS+=("${2:?}"); shift 2 ;;
    --scope)     SCOPE="${2:?}"; shift 2 ;;
    --mode)      MODE="${2:?}"; shift 2 ;;
    --category)  CATEGORIES+=("${2:?}"); shift 2 ;;
    --skill)     ONLY+=("${2:?}"); shift 2 ;;
    --vendor)    VENDORS+=("${2:?}"); shift 2 ;;
    --all-vendors) ALL_VENDORS=1; shift ;;
    --dest)      DEST="${2:?}"; shift 2 ;;
    --uninstall) UNINSTALL=1; shift ;;
    --list)      LIST=1; shift ;;
    --dry-run)   DRY=1; shift ;;
    -h|--help)   usage ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

[[ "$SCOPE" == "user" || "$SCOPE" == "project" ]] || die "--scope must be user or project"
[[ "$MODE" == "symlink" || "$MODE" == "copy" ]] || die "--mode must be symlink or copy"

# Resolve the skills directory for a runtime.
target_dir() {
  local t="$1"
  if [[ "$SCOPE" == "project" ]]; then
    case "$t" in
      claude)   echo "$PWD/.claude/skills" ;;
      opencode) echo "$PWD/.opencode/skills" ;;
      codex|agents) echo "$PWD/.agents/skills" ;;
      *) die "unknown target: $t" ;;
    esac
  else
    case "$t" in
      claude)   echo "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills" ;;
      opencode) echo "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/skills" ;;
      codex)    echo "${CODEX_HOME:-$HOME/.codex}/skills" ;;
      agents)   echo "$HOME/.agents/skills" ;;
      *) die "unknown target: $t" ;;
    esac
  fi
}

contains() { local x="$1"; shift; for e in "$@"; do [[ "$e" == "$x" ]] && return 0; done; return 1; }

# Collect the selected skill directories.
SELECTED=()
while IFS= read -r skill_md; do
  dir="$(dirname "$skill_md")"
  name="$(basename "$dir")"
  category="$(basename "$(dirname "$dir")")"
  if [[ "$category" == "vendors" ]]; then
    # Vendor skills are opt-in.
    if [[ $ALL_VENDORS -eq 1 ]] || { [[ ${#VENDORS[@]} -gt 0 ]] && contains "$name" "${VENDORS[@]}"; }; then
      SELECTED+=("$dir")
    fi
    continue
  fi
  if [[ ${#CATEGORIES[@]} -gt 0 ]] && ! contains "$category" "${CATEGORIES[@]}"; then continue; fi
  if [[ ${#ONLY[@]} -gt 0 ]] && ! contains "$name" "${ONLY[@]}"; then continue; fi
  SELECTED+=("$dir")
done < <(find "$SKILLS_DIR" -mindepth 3 -maxdepth 3 -name SKILL.md | sort)

[[ ${#SELECTED[@]} -gt 0 ]] || die "no skills matched the filters"

if [[ $LIST -eq 1 ]]; then
  for d in "${SELECTED[@]}"; do
    printf '%-22s %s\n' "$(basename "$(dirname "$d")")" "$(basename "$d")"
  done
  exit 0
fi

DIRS=()
if [[ -n "$DEST" ]]; then
  DIRS+=("$DEST")
else
  [[ ${#TARGETS[@]} -gt 0 ]] || TARGETS=("claude")
  if contains "all" "${TARGETS[@]}"; then TARGETS=(claude opencode codex); fi
  for t in "${TARGETS[@]}"; do DIRS+=("$(target_dir "$t")"); done
fi

run() { if [[ $DRY -eq 1 ]]; then echo "[dry-run] $*"; else "$@"; fi; }

for out in $(printf '%s\n' "${DIRS[@]}" | sort -u); do
  run mkdir -p "$out"
  count=0
  for d in "${SELECTED[@]}"; do
    name="$(basename "$d")"
    dest="$out/$name"
    if [[ $UNINSTALL -eq 1 ]]; then
      if [[ -L "$dest" ]] || [[ -f "$dest/.daap" ]]; then run rm -rf "$dest"; count=$((count+1)); fi
      continue
    fi
    if [[ -e "$dest" || -L "$dest" ]]; then
      # Replace only what we installed earlier; never clobber an unrelated skill.
      if [[ -L "$dest" ]] || [[ -f "$dest/.daap" ]]; then run rm -rf "$dest"
      else echo "skip: $dest exists and was not installed by Defensive-AI-Agents-Prompts" >&2; continue; fi
    fi
    if [[ "$MODE" == "symlink" ]]; then
      run ln -s "$d" "$dest"
    else
      run cp -R "$d" "$dest"
      # Copies need the shared docs the skills point to.
      run mkdir -p "$dest/references"
      run cp "$REPO_DIR/docs/conventions.md" "$REPO_DIR/docs/capability-contract.md" "$dest/references/"
      run touch "$dest/.daap"
    fi
    count=$((count+1))
  done
  verb=$([[ $UNINSTALL -eq 1 ]] && echo "removed" || echo "installed")
  echo "$verb $count skill(s) -> $out"
done

if [[ $UNINSTALL -eq 0 && $DRY -eq 0 ]]; then
  echo
  echo "Shared rules: $REPO_DIR/docs/conventions.md and docs/capability-contract.md"
  echo "Optional: copy templates/capabilities.example.yaml to your project as capabilities.yaml and map your tools."
fi
