#!/usr/bin/env bash
# Defensive AI Agents Prompts: quick installer for macOS / Linux / WSL / Git Bash.
#
# One-liner (no clone needed):
#   curl -fsSL https://raw.githubusercontent.com/JoasASantos/Defensive-AI-Agents-Prompts/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/JoasASantos/Defensive-AI-Agents-Prompts/main/install.sh | bash -s -- --target claude
#
# From a clone:
#   ./install.sh                 # auto-detect installed agents (Claude Code, OpenCode, Codex) and install all skills
#   ./install.sh --target all    # install for every supported agent
#   ./install.sh --update        # pull the latest skills, then reinstall
#   ./install.sh --uninstall     # remove the skills this installer put in place
#
#   ./install.sh --vendor crowdstrike-falcon --vendor wiz   # add vendor skills (opt-in)
#
# Any other option goes to scripts/install.sh (--category, --skill, --vendor, --all-vendors, --scope, --mode, --dest, --list, --dry-run).
# Environment: DAAP_HOME (where to keep the repo, default ~/.defensive-ai-agents-prompts), DAAP_REPO, DAAP_REF.
set -euo pipefail

DAAP_REPO="${DAAP_REPO:-https://github.com/JoasASantos/Defensive-AI-Agents-Prompts}"
DAAP_REF="${DAAP_REF:-main}"
DAAP_HOME="${DAAP_HOME:-$HOME/.defensive-ai-agents-prompts}"

c_blue=$'\033[1;34m'; c_green=$'\033[1;32m'; c_yellow=$'\033[1;33m'; c_off=$'\033[0m'
[[ -t 1 ]] || { c_blue=""; c_green=""; c_yellow=""; c_off=""; }
say()  { printf '%s==>%s %s\n' "$c_blue" "$c_off" "$*"; }
warn() { printf '%s!!%s  %s\n' "$c_yellow" "$c_off" "$*" >&2; }

UPDATE=0
PASS=()
HAS_TARGET=0
for arg in "$@"; do
  case "$arg" in
    --update) UPDATE=1 ;;
    --target|--dest|--list) HAS_TARGET=1; PASS+=("$arg") ;;
    *) PASS+=("$arg") ;;
  esac
done

# 1. Locate the repository: this script's folder when run from a clone, otherwise DAAP_HOME.
SELF="${BASH_SOURCE[0]:-}"
if [[ -n "$SELF" && -f "$(dirname "$SELF")/scripts/install.sh" ]]; then
  REPO_DIR="$(cd "$(dirname "$SELF")" && pwd)"
else
  REPO_DIR="$DAAP_HOME"
  if [[ -d "$REPO_DIR/.git" ]]; then
    UPDATE=1
  elif [[ ! -f "$REPO_DIR/scripts/install.sh" ]]; then
    say "Downloading Defensive AI Agents Prompts to $REPO_DIR"
    if command -v git >/dev/null 2>&1; then
      git clone --depth 1 --branch "$DAAP_REF" "$DAAP_REPO.git" "$REPO_DIR"
    else
      command -v curl >/dev/null 2>&1 || { echo "need git or curl" >&2; exit 1; }
      tmp="$(mktemp -d)"
      curl -fsSL "$DAAP_REPO/archive/refs/heads/$DAAP_REF.tar.gz" | tar -xz -C "$tmp"
      mkdir -p "$REPO_DIR" && cp -R "$tmp"/*/. "$REPO_DIR"/ && rm -rf "$tmp"
    fi
  fi
fi

if [[ $UPDATE -eq 1 ]]; then
  if [[ -d "$REPO_DIR/.git" ]]; then
    say "Updating $REPO_DIR"
    git -C "$REPO_DIR" pull --ff-only --quiet || warn "git pull failed; installing the local copy"
  else
    warn "$REPO_DIR is not a git clone; skipping update"
  fi
fi

# 2. Auto-detect agents when no --target/--dest was given.
if [[ $HAS_TARGET -eq 0 ]]; then
  detected=()
  { command -v claude >/dev/null 2>&1 || [[ -d "$HOME/.claude" ]]; } && detected+=(claude)
  { command -v opencode >/dev/null 2>&1 || [[ -d "${XDG_CONFIG_HOME:-$HOME/.config}/opencode" ]]; } && detected+=(opencode)
  { command -v codex >/dev/null 2>&1 || [[ -d "${CODEX_HOME:-$HOME/.codex}" ]]; } && detected+=(codex)
  if [[ ${#detected[@]} -eq 0 ]]; then
    warn "No supported agent detected; installing for Claude Code (~/.claude/skills). Use --target to choose."
    detected=(claude)
  else
    say "Detected agents: ${detected[*]}"
  fi
  for t in "${detected[@]}"; do PASS+=(--target "$t"); done
fi

# 3. Install.
"$REPO_DIR/scripts/install.sh" ${PASS[@]+"${PASS[@]}"}

printf '\n%sDefensive AI Agents Prompts ready.%s Restart your agent and try: "triage this alert" or "hunt for lateral movement".\n' "$c_green" "$c_off"
printf 'Repo: %s  ·  Update later: %s/install.sh --update\n' "$REPO_DIR" "$REPO_DIR"
