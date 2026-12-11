---
name: doctor
description: Read-only harness health check for this project: runs harness-doctor and explains each problem. Type /harness:doctor.
disable-model-invocation: true
argument-hint: "[nothing, or --offline]"
---

# Doctor

`harness-doctor` checks, read-only and in about 2 seconds, whether the harness is installed,
wired and switched on for THIS project. You run it, explain what it found, and hand over the fixes.
You change nothing.

## Steps
1. **Run** `harness-doctor` (add `--offline` only if the person asked or GitHub is unreachable).
   Each line is ✓ (fine), ⚠ (works, worth fixing) or ✗ (the harness is not protecting them), with
   a `fix:` line under every ⚠ and ✗. Exit 1 means at least one ✗. `harness-doctor --json` gives
   the same checks as data.
2. **Lead with the ✗ lines**, then the ⚠ lines, one plain sentence each: what it means for them,
   not how the check works. Examples:
   - `registered` ✗: "the plugin is not installed for this folder, so no guard runs here";
   - `double-hooks` ✗: "your repo still runs its old copy of the hooks, so every check fires twice";
   - `worktree-writable` ✗: "your sandbox settings deny writes to all of `.claude`, so agents in
     worktrees cannot write files; deny the controls one by one instead" (the fix line has the list);
   - `gh-login` ⚠ "the sandbox blocks gh's ...": "your GitHub login is fine; Claude Code's sandbox
     stops gh, so do not log in again" (the fix line has the fallback; never suggest `gh auth login`);
   - `switches` ⚠: "the hard-stop guard is off on this machine (your local switches file)";
   - `model-env` ⚠ ANTHROPIC_BASE_URL: "your requests go to a proxy, not straight to Anthropic";
   - `cache` ⚠: "several versions are cached, so a `harness/*/bin/...` path breaks; use the
     version-proof line it shows".
   If everything is ✓, say so in one line.
3. **Give each fix as the exact thing to type**, copied from its `fix:` line. Who does what:
   - You may run read-only follow-ups yourself: `harness-check layout`, `harness-report status`,
     `gh auth status`, `harness-setup` (dry run, no `--write`).
   - The person does, themselves, in a terminal (VS Code: Ctrl+` opens one; the `fix:` line has
     the version-proof form; in the terminal version of Claude Code also as `! ...` at the prompt,
     never in the VS Code chat, which sends a `!` line to Claude as text): `harness-setup --write`
     (after they read its dry-run diff; never `--accept-allow` unless they said yes to those lines),
     `harness-report consent --yes`, `gh auth login`, `claude plugin install|update ...` and restarting
     Claude Code, editing `~/.claude/settings.json` or `installed_plugins.json`.
   - `setup-git`, repo invite, plugin update: offer `/harness:setup` (it does those after their ok).
   - A switch turned off in the team file `.claude/switches.json` is a team decision: say who to
     ask (`git log -1 -- .claude/switches.json`), do not flip it.
   - `hook-import`, `guard-bash` or `crashes` problems: offer `/harness:report` (a problem report).
4. **Re-check**: after they act, run `harness-doctor` again and say what changed. Exception: a
   `gh-login` ⚠ about the sandbox stays after the `"gh *"` exclusion (the doctor's own gh call
   is still sandboxed); confirm that one with `gh auth status` run directly. A plugin update
   or settings change needs a Claude Code restart before the doctor sees it.

## Rules
- Read-only: never run `harness-setup --write`, `harness-report consent`, `gh auth login`,
  `gh auth setup-git`, a plugin install or update, or edit any settings or switches file. Those
  go through the person or `/harness:setup`.
- Never print or ask for a token or an env value; the doctor shows only that a variable is set.
- Do not soften a ✗: a guard that is off or not wired protects nobody.
