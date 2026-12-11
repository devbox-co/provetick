#!/usr/bin/env bash
# adapted from mattpocock/skills@de544d8 skills/engineering/diagnosing-bugs/scripts/hitl-loop.template.sh, MIT; see NOTICE
# Human-in-the-loop reproduction loop.
# Copy this file, edit the steps below, and run it.
# The agent runs the script; the user follows prompts in their terminal.
#
# Usage:
#   bash hitl-loop.template.sh
#
# Two helpers:
#   step "<instruction>"          → show instruction, wait for Enter
#   capture VAR "<question>"      → show question, read response into VAR
#
# At the end, captured values are printed as KEY=VALUE for the agent to parse; use `show` so a
# value whose KEY matches TOKEN|SECRET|KEY|PASSWORD is printed as <redacted>.
#
# `capture` prints its value back to the terminal, where the agent reads it,
# so capture observations, and leave signing in to the user as a `step`.

set -euo pipefail

step() {
  printf '\n>>> %s\n' "$1"
  read -r -p "    [Enter when done] " _
}

capture() {
  local var="$1" question="$2" answer
  printf '\n>>> %s\n' "$question"
  read -r -p "    > " answer
  printf -v "$var" '%s' "$answer"
}

# show KEY VALUE: print KEY=VALUE, redacting the value when KEY looks like a secret.
show() {
  local key="$1" value="$2" up
  up=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
  case "$up" in
    *TOKEN*|*SECRET*|*KEY*|*PASSWORD*) value='<redacted>' ;;
  esac
  printf '%s=%s\n' "$key" "$value"
}

# --- edit below ---------------------------------------------------------

step "Open the app at http://localhost:3000 and sign in."

capture ERRORED "Click the 'Export' button. Did it throw an error? (y/n)"

capture ERROR_MSG "Paste the error message (or 'none'):"

# --- edit above ---------------------------------------------------------

printf '\n--- Captured ---\n'
show ERRORED "$ERRORED"
show ERROR_MSG "$ERROR_MSG"
