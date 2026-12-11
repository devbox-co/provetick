# Harness playbook

**Guard the irreversible, not the routine.** The model plans its own steps against a goal contract; hooks stop only what cannot be undone.

## The flow
`/harness:ticket` resumes or creates the ticket, then routes: a bug to `harness:diagnosing-bugs` (no theory until a command fails on the bug); a feature to `harness:grilling`, `harness:prototype` when talk cannot settle it, then `harness:tdd`; large work to `/harness:to-spec`, `/harness:to-tickets`, `/harness:implement` (typed by the human). Then verify > `harness:review` > done-check > draft PR > `/harness:retro` (optional). State lives in the ticket file via `ticket-state`; verification via `verify --<tier> --ticket <id>`; done only when `ticket-state done-check` exits 0.

## Modes (profile globs set it; raise-only)
| Mode | Flow | Agents |
|---|---|---|
| lean | edit, verify, review | code-reviewer |
| standard | + independent verifier | + verifier |
| strict | + plan stop for the owner's go, plan review | + security-reviewer, escalate |

## Hard stops (ask the owner every time)
Production writes outside the test account; deploys and migration applies; merge to a main branch; force-push or history rewrite; real sends; money; deleting data or branches; installing packages or plugins; secrets in outgoing requests. Everything else, including commit, push of a feature branch and a draft PR, runs freely. Projects add their own stops in `guards.hardStops`.

## Models
| Role | Model | Effort |
|---|---|---|
| Lead | Opus | high |
| scout | Haiku | low |
| worker, verifier | Sonnet | medium |
| code-reviewer, security-reviewer | Sonnet | medium |
| escalate | Opus | high; only for the hardest problems or a strict plan review |

No retry budget (0.4.0): a bug follows `harness:diagnosing-bugs`, whose red-command gate replaces it.

## Reports and evidence
- **Terse reports**: every agent file ends with an `## Output contract`: verdict first, numbered findings with `file:line` and evidence, a word cap, no restating the brief. The verifier keeps its five headings (the SubagentStop hook checks them).
- **Noisy reads go to scout**: more than about 3 files, logs, large greps or full test output are read by a Haiku `scout`; the lead gets only its summary and never pastes long tool output.
- **PR evidence footer**: every PR body ends with the `<!-- harness-evidence v1 -->` block defined in [skills/ticket/references/deliver.md](skills/ticket/references/deliver.md).
- **Incident to regression**: every real bug, incident or bypass fixed adds a failing-first test or eval case; a guard bypass adds a guardrail catalog entry (`dev/evals/guardrails` in the source repo). `dev/tests/test_skill_contracts.py` keeps these rules in place.

## How learning and updates flow
- **Lessons**: `harness-learn add` records a project lesson (committed in the repo, under `paths.lessons`) or a shared one (outbox plus a printed, not run, `gh issue create` command for the plugin repo). Agents recall index-first: `harness-learn search` (capped index lines), then `harness-learn show <id>`.
- **Fixes**: a hook crash is logged; session-start shows the count; `/harness:report` files it, and the plugin repo's maintainers fix it with a regression case.
- **Releases**: each release bumps `version` in `plugin.json`; marketplace `autoUpdate` delivers it to the team. A profile's `minVersion` makes session-start say "update" when a developer is behind.
- **Per-developer settings** a plugin cannot ship (auto mode, model, status line) come from `harness-setup`, run once.

## PR hand-off and evidence footer
The ticket's deliver step builds the draft PR: the shape, the stale-evidence check, the `<!-- harness-evidence v1 -->` footer and its no-ticket form are defined in [skills/ticket/references/deliver.md](skills/ticket/references/deliver.md). The lead may commit, push a feature branch and open a draft PR; never merge, deploy or apply migrations.
