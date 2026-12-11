---
name: review
description: Review changes since a fixed point on two axes, Standards and Spec (Security on risky paths), in parallel agents. Use for review this branch or before a PR.
---

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/code-review/SKILL.md, MIT; see NOTICE -->

Two-axis review of the changes since a fixed point:

- **Standards**: does the code conform to this repo's documented coding standards, and is it correct and safe? Run by `harness:code-reviewer`, which also carries the 12-smell baseline (Fowler, _Refactoring_ ch.3); a documented repo standard overrides a smell.
- **Spec**: does the code faithfully implement what was asked? Run by `harness:verifier`, which tests the acceptance criteria cold.
- **Security**, only when the diff touches auth, roles, input, APIs, webhooks, secrets, payments or sends: `harness:security-reviewer`.

The agents run in parallel so they don't pollute each other's context, each with a fresh context window (all Sonnet). This skill aggregates their reports. It is named `review` so it never replaces the built-in `/code-review`.

## Process

### 1. Pin the fixed point

Whatever the user said is the fixed point (a commit SHA, branch, tag, `HEAD~5`). Inside a ticket with none given, use the ticket's base: `git merge-base origin/<main branch> HEAD`. Otherwise ask.

The diff is `git diff --merge-base <fixed-point>` plus the untracked files (`git ls-files --others --exclude-standard`). List the commits with `git log <fixed-point>..HEAD --oneline`.

Before going further confirm the fixed point resolves (`git rev-parse <fixed-point>`) and the diff is non-empty. A bad ref or an empty diff fails here, not inside parallel agents.

### 2. Find the spec

In this order:

1. The active ticket's goal contract: `ticket-state show <id>` (objective, numbered acceptance criteria). A task ticket with a `parent:` also has a spec ticket: `ticket-state show <parent>`; the spec's text is the wider source.
2. A path or ticket id the user passed.
3. A spec file matching the branch name or feature.
4. If nothing is found, ask. If the user says there is no spec, skip the Spec agent and say so in the report.

### 3. Find the standards sources

Search the repo for every file that documents how code should be written: `CLAUDE.md`, `AGENTS.md`, `CONTRIBUTING.md`, a coding-standards file, `.claude/rules/`, and the docs the profile points at. List them for the Standards agent. Anything tooling already enforces is skipped.

### 4. Spawn the agents in parallel

Issue all calls together, in the foreground: one message of parallel Agent calls, no `run_in_background`. Never end your turn while a reviewer runs; if one does run in the background, wait for every report before you continue. Then aggregate what comes back.

- **Standards** (`harness:code-reviewer`): both diff commands, the commit list, the standards files from step 3. Brief: "Review as the Standards axis. Keep your Output contract: the `Verdict:` line first, then numbered findings with `file:line`. Include (a) every place the diff violates a documented standard, citing file and rule, (b) correctness and security defects you can prove, (c) any baseline smell, named, with the hunk quoted; smells are judgement calls."
- **Spec** (`harness:verifier`): both diff commands, the commit list, the spec text and the numbered acceptance criteria. Brief: "Test each numbered claim cold. A new user-facing value must be reachable from the app's navigation; URL-only, data-only or log-only is a gap. Return your five-section report: put requirements that are missing, partial or look done but are wrong under Results per acceptance criterion, and behaviour in the diff nobody asked for under Out-of-scope observations. Quote the requirement for each."
- **Security** (`harness:security-reviewer`), only on the risky paths above: both diff commands and the commit list.

### 5. Aggregate

Present the reports under `## Standards`, `## Spec` and `## Security` (when it ran), verbatim or lightly cleaned. Do **not** merge or rerank findings across axes; the axes are deliberately separate (see _Why separate axes_).

End with one line: the total findings per axis and the worst issue _within each axis_. Don't pick a single winner across axes.

### 6. Record each review

Inside a ticket, record each report right away, one call per axis: `ticket-state review <id> --reviewer code-reviewer|verifier|security-reviewer --round <n> --verdict <v> --findings "<one line>"` (verdict: `no-blocking` or `blocking-open` for the reviewers, `PASS`, `FAIL` or `PARTIAL` for the verifier). `done-check` reads the latest of each. Fix what is real, commit, and run the next round on the new commit; never edit during the review.

## Why separate axes

A change can pass one axis and fail the other:

- Code that follows every standard but implements the wrong thing: **Standards pass, Spec fail.**
- Code that does exactly what was asked but breaks the project's conventions: **Spec pass, Standards fail.**

Reporting them separately stops one axis from masking the other.
