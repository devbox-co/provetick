---
name: report
description: Harness stats, problem reports and feedback: consent, your stats, scrubbed issues. Type /harness:report.
disable-model-invocation: true
argument-hint: "[problem description, or nothing to send stats]"
---

# Report

The developer should never need to know the commands; you run them. Every outward step needs an explicit yes first, with one exception: short, generic feedback items (step 6) are queued without asking and posted at the next daily run for a developer who has consented.

## Steps
1. **Explain in three lines**: (a) usage stats are off in this build (no stats key ships with it): counts stay on this machine (`harness-report show`); (b) crash issues, problem reports and feedback are issues in the plugin repo, scrubbed and generic, public (anyone can read them) with the poster shown; (c) one consent covers crash issues and feedback, all of it is optional, and a consent given before 0.3.1 reads `stale` once because the text now also lists per-hook timings, hook timeouts and exits, the Claude Code version and the rule, decision and duration in crash issues.
2. **Consent**: run `harness-report consent` (it shows the status and explains); `harness-report status` is one line, and `consent yes` there means consented (`stale` or `no` means not). If not given, ask plainly. Never run `harness-report consent --yes` yourself, and never try to answer its code: Claude is instructed never to give consent. It needs an interactive terminal and a 4-character code typed back on it; that is a speed bump, not a hard lock (a program can fake a terminal), so this rule is what keeps consent the person's. If they want to opt in, tell them to run it in a terminal (VS Code: Ctrl+` opens one) with the version-proof line `H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-report" consent --yes` and type back the code it shows (in the terminal version of Claude Code they can also type `! harness-report consent --yes` at the prompt; the VS Code chat sends a `!` line to Claude as text), then re-check with `harness-report consent`. "No" or silence means everything stays on this machine.
3. **Show their stats**: `harness-report show`; summarise in plain words (total cost as subagents + main session, busiest and slowest hooks, hook timeouts, failed verifies, crashes). Add `--days N` if they ask for another window.
4. **Send** (consent given): the report goes daily by itself at session start; to send now, `harness-report send --dry-run`, show what would be sent, and on yes run `harness-report send`. Usage stats are off in this build (no stats key ships with it): say so plainly (`harness-report send` only prints a dry run), and that crash issues and feedback post only after their consent; do not work around it.
5. **Report a problem** (a crash, a tool that misbehaves, a step that went wrong). You write the repro from this session; the developer only reads it.
   - Fill the template yourself, scrubbed (no secrets, env values, customer data, emails, project, product, client or person names, no paths outside the plugin; commands in words):
     - **Title**: one line, what broke.
     - **Steps** (a temp file, numbered): the shortest sequence that shows it, from this session.
     - **Expected** and **Actual**: one line each; Actual quotes only the harness's own message.
     - **Body** (a temp file): two or three lines of context. The tool appends the environment block itself (plugin, python, OS and Claude Code versions, recent crash fingerprints); do not add versions or paths by hand.
   - Run `harness-report issue --title "<title>" --body-file <body> --steps-file <steps> --expected "<expected>" --actual "<actual>"` without `--yes`: it scrubs the draft (a secret or a profile `feedback.denyWords` word refuses; paths, emails, IPs replaced), prints it and posts nothing. Show that printed draft and say what you removed.
   - Only after the developer's explicit yes to that shown draft, run the same command with `--yes`; anything else (no answer, "maybe", a change) means no `--yes`, and a changed draft is shown again first. `issue` does not need consent, only that yes. It dedupes by title fingerprint and files a `harness-bug` issue.
   - If `issue` is unavailable, print the exact command for them: `gh issue create --repo <plugin repo> --label harness-bug --title "<title>" --body-file <tmp file>`.
6. **Wrong block, confusing message, idea**: these are feedback, queued automatically, no draft approval.
   - Write a short, generic body (what the harness did, the rule id or the harness's own message, why it was wrong or unclear, what would be better), scrubbed as in step 5.
   - `--kind wrong-block` for a guard that asked or blocked when it should not have, `--kind confusing` for a harness message that misled, `--kind idea` for anything else.
   - Run `harness-report feedback --kind <kind> --title "<title>" --body-file <file> --yes`. It only queues; the next daily run posts it as a `harness-feedback` issue labelled `kind:<kind>`, and only with consent (without it the item waits and the command says so). Tell them one line: "queued harness feedback: <title> - say 'don't send' to drop it".
7. **The queue**: `harness-report feedback --list` shows what is waiting and any REFUSED item (kept, never posted); on "don't send" (or "drop that"), `harness-report feedback --drop <id>`. To fix a refused item, queue the edited text again with the same title.
8. **Problems found automatically**: crash issues are filed at session start for a consented developer. To file now: `harness-report problems --dry-run`, show the list, post with `harness-report problems` on yes.
9. **Close**: say what was sent, filed or queued and that a fix ships as a plugin version bump that auto-update delivers. Delete the temp files.

## Rules
- Issues are public (anyone can read them) on the plugin repo, with the poster shown. Never put secrets, env values, customer data, file paths, emails, project, product or client names, or the developer's name in them; write generically before the file exists, and tell them what you removed.
- Do not run `send`, `problems` or `issue --yes` without a yes in this conversation. `send` and `problems` also need consent; `issue` does not (it files only the draft they approved).
- The one exception: `feedback ... --yes` runs without a per-item yes, for a short, generic, scrubbed item, always followed by the one-line notice. It only queues; consent decides whether it ever posts.
- Never run `consent --yes` or `consent --revoke` yourself; give the developer the terminal line (VS Code: Ctrl+` opens one) `H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-report" consent --revoke` (in the terminal version of Claude Code also `! harness-report consent --revoke` at the prompt). For consent itself the same two forms apply with `--yes`; it needs a real terminal. Or tell them to set the `stats` switch to `off`.
- Never edit `feedback.denyWords`, hooks, rules or settings to get a draft through or to "fix" a wrong block here; a harness change is filed here and fixed by the plugin's maintainers.
- Details: `docs/REPORTING.md`.
