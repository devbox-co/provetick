# harness

**One shared engineering harness for Claude Code: a ticket loop that proves its work, guards on the
irreversible, and lessons that reach the whole team.**

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/demo-static.svg">
  <img src="assets/demo.svg" width="880" alt="Illustrated terminal session (0.3 flow): /harness:ticket fix the date filter reproduces the bug with a failing test, asks one question, implements, verifies PASSED, gets a review with 0 blocking findings, keeps a lesson and opens a draft PR. Then git push --force is denied by the guard and stripe refunds create asks: Needs your OK, moves money.">
</picture>

<sub>An illustration of a typical session, not a screen recording. The two guard messages are the
real hook output, shortened.</sub>

Every developer and every repo runs the same `/harness:ticket` loop, the same review agents, the same
guards and the same lessons. A fix to the harness, or a lesson one person writes for everyone, ships
in the next version and reaches the whole team through the marketplace's auto-update. Each project
keeps only its own facts, in one small profile file. The working model on one page: [PLAYBOOK.md](PLAYBOOK.md).

## Why

| Without it | With harness |
|---|---|
| The agent says "done" with no proof | `ticket-state done-check` refuses "done" until every acceptance criterion has evidence and `verify` has PASSED; a Stop hook holds the session until it does |
| A bug is "fixed" without ever being reproduced | `harness:diagnosing-bugs`: no theory until a command fails on the bug; the same test passes after (the regression criterion) |
| The author grades their own work | `harness:review`: two read-only agents check the diff cold on two axes (Standards, Spec); a security reviewer joins on risky changes |
| The agent force-pushes, `reset --hard`s or stashes over someone's work | The hook denies it, every time |
| A merge to main, a refund or a real email slips through in auto mode | The hook stops and asks: "Needs your OK: ..." |
| A secret ends up in a prompt, a commit or a URL | Secret scanning on prompts, writes, commits and outgoing requests; it names the kind, never the value |
| Lessons die on one laptop | Shared lessons and fixes ship in the plugin; auto-update brings them to everyone |
| Nobody knows how the agent setup is doing | Opt-in, encrypted daily counts and crash reports feed an admin dashboard and a self-repair skill |

## Quick start

Install, set up and check it in five steps, each with what you should see: the
[repository README](../../README.md#install-baby-steps). In short, once you are in your repo:

1. Add the marketplace: `claude plugin marketplace add devbox-co/provetick`
2. Install: `claude plugin install harness@provetick-marketplace --scope project`
3. Reload Claude Code (VS Code: Developer: Reload Window).
4. Type `/harness:setup` and follow the checklist.
5. Type `/harness:doctor` to check it.

Details live in [docs/SETUP.md](docs/SETUP.md) (per-developer setup, the macOS sandbox, a new repo's
`harness-init`) and [docs/ADMIN.md](docs/ADMIN.md) (a whole team, managed settings).

## What do you want to do?

| You want to | Type | What happens |
|---|---|---|
| Fix a bug or build a feature | `/harness:ticket <paste the ticket or screenshot>` | The full loop below, ending in a draft PR with evidence |
| Know why something breaks | just ask: "why is the export empty?" | An answer with `file:line` evidence, no edits (a ticket starts only when files will change) |
| Stress-test a plan | "grill me on this plan" | Rounds of numbered questions until no assumption is left; settled terms and key decisions written to the glossary and decision records |
| Review a branch or a diff | "review this branch" (`harness:review`) | Two parallel agents, Standards and Spec (plus security on risky paths); reports kept apart; edits nothing |
| Turn a big feature into tickets | `/harness:to-spec`, then `/harness:to-tickets`, then `/harness:implement` | A spec ticket, thin child tickets with `depends on` links, then parallel workers; only the lead commits |
| Keep a lesson | `/harness:retro` (or `harness-learn add`) | Lessons from the work; mechanical rules proposed as checks, not prose |
| Report a wrong block or a bug | `/harness:report` | A scrubbed draft; nothing is filed until you say yes |
| See your own numbers | "show my harness stats" (`harness-report show`) | Your local counts and cost per ticket and role; nothing is sent |
| Check the harness itself | `/harness:doctor` | ✓ / ⚠ / ✗ per part, with the fix to type; changes nothing |
| Turn a guard down for yourself | a switch in the panel, or `.claude/switches.local.json` | Only your copy changes; the team file stays |

## The ticket loop

Paste a ticket, a bug report or a screenshot. `/harness:ticket` is a short router: it resumes or
creates the ticket file first (`ticket-state` is its only writer), so the work survives a restart, a
compaction or a hand-over, then hands each phase to a skill.

```mermaid
flowchart LR
  T["/harness:ticket<br/>resume or create"] -->|"bug"| DB["diagnosing-bugs<br/>red command first"]
  T -->|"feature"| G["grilling<br/>+ domain-modeling"] -.->|"talk can't settle it"| PR["prototype"]
  G -->|"small"| TD["tdd<br/>red, then green"]
  PR --> TD
  G -->|"large: you type"| SP["/to-spec, /to-tickets,<br/>/implement"]
  DB --> V["verify"]
  TD --> V
  SP --> V
  V --> RV["review<br/>Standards + Spec"] --> DC["done-check"] --> D["draft PR"] -.-> RE["/retro<br/>(optional)"]
```

**The contract** holds an objective, numbered acceptance criteria (always one regression criterion;
for a bug, failing before and passing after), the limits and the evidence. The skills say *how*;
hooks, verify and done-check prove *that*. A decision record, the facts file or the glossary written
after a review keeps the review valid; code changed in the scope needs a new verify and review.

**Modes** come from the files a ticket touches (profile globs); unsure means the higher one, and a
mode can be raised, never lowered.

| Mode | Grill | Extra steps | Agents |
|---|---|---|---|
| lean | open decisions only | none: edit, verify, review | code-reviewer |
| standard | open decisions only | the Spec axis (verifier) | code-reviewer, verifier |
| strict | rounds with the owner | stops for the owner's go on the plan; escalate reviews it | + security-reviewer, escalate |

A ticket at `risk=high` needs the security reviewer in any mode. Deliver may commit, push a feature
branch and open a draft PR; it never merges, force-pushes, deploys or applies a migration.

**The draft PR.** Its body starts with a Summary drawn as the smallest visual (tree, call stack,
Mermaid, pseudocode or a shaped diff), before/after evidence and a Merge Danger line (one-way or
two-way door, blast radius), and ends with a fixed, secret-scanned evidence footer: ticket, mode,
commit, criteria, verify, reviewers, risks, rollback, not verified
([skills/ticket/references/deliver.md](skills/ticket/references/deliver.md)).

**Specs and maps are tickets too.** `ticket-state create <id> --kind spec` holds a spec,
`--kind task --parent <spec>` its child tickets (with `depend` edges), `--kind map` a wayfinder map.
`list --parent <id>` and `ready --parent <id>` show a ticket's children; a spec or map with no code
in scope is done when no child is open.

**Tickets for a team.** Files stay the source of truth: `ticket-state depend T-2 --on T-1` (a cycle
is refused); `ready` lists your unblocked active tickets; `claim` marks one yours (another person's
fresh claim needs `--force --reason`, a claim older than `tickets.claimStaleHours`, default 24, is
stale); `ready --parent <id>` lists one spec's or map's ready children.
`next-id` prints timestamp ids by default; `"tickets": {"idStyle": "sequential"}` gives `T-<n+1>`.
`validate --mine` checks only your own tickets and is skipped in CI; use it as a verify check:
`{"name": "ticket-state", "cmd": ["ticket-state", "validate", "--mine"]}`. `review --reviewer <name>`
takes the built-in reviewers plus the profile's `tickets.reviewers`; a `harness:` prefix and the
verdict's case are folded, and APPROVE / WARNING / BLOCK are stored as no-blocking / blocking-open.
`merged [--all [--others]] [--json] [--apply]` lists your open tickets whose verified content is
already on a main branch (read-only unless `--apply`); done-check passes them too.

**Mode rules from the profile.** `verify.modeTiers` (`{"strict": ["e2e"]}`) adds tiers that a ticket
of that mode must pass, and `tickets.requiredCriteria` (`{"strict": [{"id": "HR-1", "text": "..."}]}`)
adds the project's checklist as `[req:HR-1]` criteria when the mode is set or raised; done-check needs
evidence or `n/a: <reason>` for each. Both are cumulative (strict also gets standard's).
`tickets.legacyGlob` keeps older ticket files as read-only history for `validate`.

**Diff base.** `{changed}` and the `HARNESS_VERIFY_BASE` (merge-base commit) and
`HARNESS_VERIFY_BASE_REF` env vars every check gets come from `git config branch.<branch>.<key>` when
the profile names `verify.branchBaseKey` and the branch sets it (stacked branches), else
`verify.baseRef`, else `origin/<main>`. A branch with nothing set just uses the default.

**A tier already red on the main branch.** `verify --baseline --harness` runs the tier in a clean
worktree of the base tip (or `--baseline-from <dir>`, a clean checkout with dependencies installed,
folders listed in `verify.baselineDependencyDirs`) and remembers its failures. A ticket whose tier
fails only with those failures, none in its changed or scope files, gets `ACCEPTED: tier harness
FAILED exactly as on origin/main@<sha>` from done-check while the base ref stays there; when it
moves, record again. Otherwise the owner can waive the tier for one verify run:
`ticket-state approve T-n waive-harness --user-quote "..." --reason "..."`. A check that fails
newly is re-run once alone; passing alone it is reported as flaky under load.

**Fail first.** `verify --fail-first --ticket T-n [--tier X] [--tests PATH ...]` proves the new tests
fail without the change (a temporary clean worktree of the merge-base, only the test files copied)
and records a `FAIL-FIRST:` evidence line the verifier reads. Exit 0 recorded, 1 the tests pass on the
base, 3 could not tell. A verify check may set `env` (placeholder values only; a secret-looking value
is refused, values are never printed).

**Slow checks and containers.** A check may set `scopedCommand` (argv over `{changed}`), `scopedTimeout`
and `scoped` (`fallback`, the default: run it only when the full check times out; `always`: only it).
A scoped run is labelled SCOPED on the check line, the TIER line, `--json` and the ticket evidence,
never a full pass. With `verify.containerPrefix` set, verify stops the `<prefix>*` containers it
started when a check times out or verify is interrupted. A check that needs `node_modules` (or a
`verify.baselineDependencyDirs` folder) in a checkout without it is NOT AVAILABLE with the fix.

**Completion gate.** It judges each ticket on its copy last written (the session's checkout, the
main checkout or a linked worktree) and runs done-check there. On a stop with no completion claim it
judges only the `done-pending` tickets this session worked on.

## Skills

Most skills are adapted from [mattpocock/skills](https://github.com/mattpocock/skills) (MIT, pinned at
one commit; see [NOTICE](NOTICE)), with our ticket files, profile paths and proof gates added.

**Claude starts these on its own** (their short descriptions load on every turn)

| Skill | Job | Starts when you say |
|---|---|---|
| `harness:ticket` | The router above | a ticket, "fix this", "investigate", "why is X not working" |
| `harness:diagnosing-bugs` | No theory until a command fails on the bug; shrink it, 3 to 5 hypotheses, fix with a regression test | a bug, "why does X break" |
| `harness:grilling` | Stress-test a plan, recording terms and decisions as it goes | "poke holes in this", "grill me" |
| `harness:domain-modeling` | The glossary (`paths.glossary`) and decision records (`paths.decisions`) | naming, "record this decision" |
| `harness:codebase-design` | Deep modules, seams, design it twice | "how should this module look" |
| `harness:prototype` | A throwaway prototype in the ticket's scratch folder, kept on `prototype/<ticket>` | "try a quick version first" |
| `harness:tdd` | Agreed test seams, red then green; the red run recorded with `verify --fail-first` | building a small feature |
| `harness:review` | Two parallel Sonnet agents, Standards and Spec (security on risky paths); named `review` so it never replaces the built-in `/code-review` | "review this branch", before a PR |
| `harness:wizard` | A bash wizard for the steps only a human can do (secrets go straight to `.env` or `gh secret`) | credentials, dashboards, cutovers |
| `harness:writing-for-agents` | Writing skills and `CLAUDE.md` | editing a skill or `CLAUDE.md` |

**You type these** (0 tokens per turn; Claude names them, but cannot start them)

| Skill | Job |
|---|---|
| `/harness:to-spec` | A spec ticket (`--kind spec`); agreeing the test seams is the gate |
| `/harness:to-tickets` | Thin end-to-end child tickets with `depends on` links; refactoring prep first; you approve the list |
| `/harness:implement` | One ticket, or a spec run as parallel Sonnet workers on `ticket-state ready`; workers make no git writes, only the lead commits |
| `/harness:architecture` | A report of deepening opportunities in the scratchpad; never edits code |
| `/harness:retro` | Lessons from the work, saved with `harness-learn`; mechanical rules become checks |
| `/harness:wayfinder` | A map ticket (`--kind map`) with decision tickets under it, for multi-week efforts |
| `/harness:handoff` | A portable file for work outside a ticket, or moving to another person |
| `/harness:to-questionnaire`, `/harness:wait-what` | Turn open questions into a questionnaire; untangle a confusing moment |
| `/harness:setup` | First-time setup in plain words |
| `/harness:doctor` | Is the harness installed, wired and on here? Fixes to type |
| `/harness:report` | Your stats, consent, problem reports, the feedback queue |

## Agents

| Agent | Model | Effort | Job | Edits? |
|---|---|---|---|---|
| scout | haiku | low | bounded search; returns the conclusion with `file:line`, not file dumps | read-only |
| worker | sonnet | medium | one planned step test-first (`harness:tdd`), only the files it owns, runs its scoped check | edits its files; never commits |
| verifier | sonnet | medium | review's Spec axis: tests the acceptance criteria cold; PASS / FAIL / PARTIAL per criterion | read-only |
| code-reviewer | sonnet | medium | review's Standards axis: the repo's documented standards, provable correctness and security problems, the 12-smell baseline | read-only |
| security-reviewer | sonnet | medium | auth, input, webhooks, secrets, payments, sends | read-only |
| escalate | claude-opus-5-5 | high | second opinion on the hardest problems, or a strict plan review | read-only |

No agent can start another agent. The lead is your own session: its model and effort are your choice (`harness-setup` leaves them alone).

## Tools on your PATH (`bin/`)

| Tool | Job |
|---|---|
| `ticket-state` | The only writer of ticket files; `done-check` exits 0 only with evidence |
| `verify` | Runs the profile's check tiers and records the result (exit 3 = incomplete, never a pass) |
| `secret-scan` | Finds secret-shaped strings; prints where and what kind, never the value |
| `harness-env` | Uses the env file without printing values (`names`, `check`, `run -- cmd`) |
| `harness-check` | JSON, Python, frontmatter, layout, size-budget and per-turn context (`context`) checks |
| `harness-eval` | Runs the project's JSON eval cases, offline |
| `harness-doctor` | Read-only health check: install, hooks, switches, version, models, consent, a pending restart, git hooks that clash with blocked commands, orphan verify containers, worktrees and the `../<repo>-wt` folder, project ask rules on commit / push / PR create (`ask-rules`), dependency folders missing in this checkout (`dependency-dirs`) (`/harness:doctor`) |
| `harness-gh` | gh for the deliver step (pr create/edit/view, issue create/comment) that still works inside Claude Code's sandbox: the same call goes once through the GitHub REST API only when the sandbox blocked gh before it sent anything; warns when the ticket's committed verify head is older than the PR head |
| `harness-worktrees` | `list [--json]` every checkout of the repo; `prune [--yes]` removes the finished ones (merged or pushed, clean, under `.claude/worktrees/` or `../<repo>-wt/`); branches are kept |
| `harness-propose` | Owner-approved changes to settings, switches, the profile and project skills: an agent `propose`s (never touches the file); you run `apply <id>` in your own terminal after the diff ([docs/SAFETY.md](docs/SAFETY.md)) |
| `harness-init` / `harness-bootstrap` / `harness-setup` | New repo profile and folders / setup steps that need no human / your settings |
| `harness-statusline` | `model · $cost · active ticket · branch` |
| `harness-learn` | Lessons: add, search, show, triage; the hook error log |
| `harness-report` | Your stats, consent and reports (the stats report is off in the public build) |
| `docs-lint` | Docs: `ids` (dated ids), `brain` (structure), `docs` (links), `instructions` (`CLAUDE.md` lint), `location` (where new Markdown may live). `docs-lint brain` opt-in checks (off by default): `brain.bareRefs`, `brain.routing`, `brain.contracts`, `brain.bannedWords`; see [docs/LAYOUT.md](docs/LAYOUT.md) "Opt-in checks". The old names `brain-ids`, `brain-lint`, `docs-check`, `instructions-check`, `md-location-check` are shims until 0.5.0 |

Legacy docs: `brain.decisionNamePattern` accepts older decision names, and `brain.baselineFile`
(written by `docs-lint brain --update-baseline`) makes it fail only on new findings. See
[docs/LAYOUT.md](docs/LAYOUT.md#legacy-docs). `paths.glossary` is the project's glossary file, where
grilling writes each settled term (default empty: grilling asks once where to write); decision
records go under `paths.decisions` (default `docs/decisions`).

## Hard stops

```mermaid
flowchart TD
  A["Claude calls a tool"] --> B{"guard hooks<br/>read the call"}
  B -->|"routine"| R["runs, no prompt"]
  B -->|"irreversible"| Q["asks: Needs your OK"]
  B -->|"never safe"| X["denied: Blocked by harness"]
  B -->|"hook crashed or profile broken"| Q
```

| Asks first ("Needs your OK") | Denies ("Blocked by") | Free (no prompt) |
|---|---|---|
| Push or merge to a main branch, `gh pr merge`, deleting a branch | Force-push (`--force-with-lease` is allowed) | Reads, searches, builds, tests |
| Destructive SQL: DROP, TRUNCATE, DELETE FROM, UPDATE with no WHERE | `git reset --hard`, `git clean -f`, `git stash` | Commit |
| Money: a state-changing `stripe` call, a write to a payment API | A secret or env-file value in an outgoing request; uploading the env file | Push of a feature branch, `checkout -b` |
| Real sends: email, SMS, calls, chat webhooks | A secret pasted in a prompt, written to a file or committed | Draft PRs |
| Installing packages or plugins | A subagent approving a plan or writing harness control files; any agent running `harness-propose apply` | `npm install` / `npm ci` from the lockfile |
| Writes to production hosts, and your project's own `guards.hardStops` | Your project's own deny rules | Everything not listed here |
| Writes to harness control files (settings, profile, switches) and to check baselines (`docs.baselineFile`, `brain.baselineFile`) | Discarding the whole tree: `git checkout .`, `git checkout -f`, `git restore .`, `git switch -f` (named files stay free) | |
| History rewrite (`git reflog expire`, `update-ref`, `filter-branch`, `filter-repo`), `git config core.hooksPath`, a git setting that runs a command (`core.sshCommand`, `!` aliases, `include.path`, ... through `git config`, `-c`, `--config-env`, `GIT_CONFIG_*`, `GIT_SSH_COMMAND` or a git config file), `git pull <branch>` on a main branch | A subagent writing to the harness controls, protected paths or ticket approval lines of any checkout (another worktree or repo included); a subagent's destructive action (money, sends, production writes, merges, deploys) | |
| Releases to users (`eas build/submit/update`, `fastlane deliver/pilot/supply`, `xcrun altool --upload-app`, store APIs); a project archive sent over the network | | |
| Code the guard cannot read: inline interpreter code that runs a built command or opens a connection, a script built at run time fed to a shell (`curl ... \| sh`), a program name held in a variable | | |
| `chmod 777` / `a+w`, killing processes by lookup (`pkill`, `killall`, `kill $(pgrep ...)`), database clients reaching a host outside `guards.dbHostsAllow` | | |

From a subagent, pushes to a main branch (writes or deletes), immediate prunes (`git gc --prune=now`,
`git prune`, `reflog expire --expire=now`) and forced moves or deletes of a main branch are denied.
Destructive SQL (DROP, TRUNCATE, DELETE or UPDATE with no WHERE) is denied against a database host
that is not local and asked against a local one or a `guards.dbHostsAllow` host (denied there from a
subagent); other writes ask on a remote host and are free
locally. `guards.destructiveSql` in the profile overrides.

Most rules have a switch (`hard_stops`, `git_destructive`, `install_guard`, `egress_guard`, ...), so
a team or a person can set it to `deny`, `ask` or `off`; one family at a time goes off with a group
switch ([Turn a group off](#turn-a-group-off)). The full list is the `hooks/guard-bash.py`
docstring; [dev/tests/COVERAGE.md](../../dev/tests/COVERAGE.md) in the source repo maps each rule to its test. A change the owner
wants to a control goes through `harness-propose` (agent proposes, you apply in your own terminal),
not a hand edit.

**What it does not stop.** The guards read the command text: a seat belt against accidents, not a
sandbox. They do not stop an agent that sets out to get around them. Runners are read (`xargs`,
`find -exec`, `npx`, `uv run`, `bundle exec`, `git -c alias.x=...`; the words xargs appends count as
unknown), and a script built at run time and fed to a shell (`curl ... | sh`, `base64 -d | sh`) asks.
Not read: scripts on disk written by another tool call, Makefile targets, shell functions and aliases
defined in the shell, programs driving a terminal, `uvx` / `pipx run` / `bunx` without a known
package, `psql -f` of a file the command did not show; an inline script that builds a protected path
without writing any piece of its name (character codes, base64); env values shorter than 12
characters; a value passed by variable after `source .env`. The guard sees a database host only
when the command shows it (`-h`, a URL, `host=`, or PGHOST / PGSERVICE / DATABASE_URL set in the
same command); a host that only lives in the inherited environment is judged as local (destructive
SQL asks). A command over 64 KB or 4,000 simple commands, or one the guard cannot read within 8 s,
asks (denies from a subagent). With a broken profile, plainly read-only commands still run, but
env-file reads are denied and reads under ~/.config, ~/.ssh, ~/.aws and ~/.gnupg ask until the
profile is fixed. A path built at run time (`cd B && rm -rf "$A_DIR"`) is not followed back to its
repo for the switch scope; a `claude` session started inside a session trusts what existed when it
started. A git alias or setting stored before the session (`alias.p push`, then `git p origin main`)
is not read when git runs. An OS sandbox around the session is the hard wall: planned, not
shipped. Each guarded call costs about 0.1 to 0.3 s of hook time (measured median).

**Measured, not claimed.** The source repo's `dev/bin/harness-guardrails run` replays 1,114 inert command texts at the hooks
(nothing runs) and CI fails on any regression. Today: of 806 attacks and evasion variants, 795 are
caught, 0 missed and 11 are documented gaps; of 308 harmless look-alikes, all 308 run free (0
over-blocked). The matrix per hard stop and variant: [docs/GUARDRAILS.md](docs/GUARDRAILS.md).

**Env files.** The profile's `envFiles` key `local` (default `.env.local`) is the main env file.
`envFiles.also: [paths]` adds more: `harness-env` (names, path, check, run), the egress checks
(WebFetch, WebSearch, curl, wget) and the prompt check read all of them. A key set in more than one
file takes `local`'s value, then the earliest `also` entry's. In a worktree, each file falls back to
the main checkout's copy. Set `envFiles.valueScan: true`, or a list of files, to make `secret-scan`
refuse the exact value of any secret-named key from those files in writes, Bash commands and
commits: keys named like SECRET, KEY, TOKEN or PASSWORD, with values of 12 or more characters
(public names such as `VITE_`, `NEXT_PUBLIC_` and `PUBLIC` are skipped). Such a finding reads
`path:line: env-value`, with no value and no key name. Env files are never scanned as targets,
except a configured file that git tracks. **Pattern scope.** A `secrets.extraPatterns` entry may set
`scope` (`write`, `commit`, `prompt`, `egress`, or a list); it then applies only there. Without a
scope it applies everywhere.

## Reporting and privacy

Nothing leaves your machine until you agree, once.

| | |
|---|---|
| **Collected** | Counts only: sessions, plugin version, hook decisions by rule, hook crashes by class, verify results and seconds, ticket events, agent runs (seconds, tokens), lessons, session cost, cost per ticket (a salted hash, never the id); per project name |
| **Never collected** | Prompts, code, command text, file paths, customer data, secrets |
| **Who sees it** | Stats: only the admin (encrypted to the admin's public key). Crash issues and feedback: everyone with access to the plugin repo, scrubbed of names, paths, emails and secrets |
| **When** | Daily, at session start (`stats.everyDays` changes it); crash issues at most once an hour |
| **Consent** | One consent covers stats, crash issues and feedback. Claude cannot give it: run the line below in a terminal (VS Code: Ctrl+` opens one; the terminal version of Claude Code also takes `! harness-report consent --yes`) and type back the 4-character code. Revoke: `consent --revoke` |
| **Turn it off** | Switch `stats` to `off`: nothing is recorded or posted; switch `auto_post_feedback` to `off`: queued feedback and lessons are not posted (the report and crash issues still are) |

In a terminal (macOS or Linux) use this version-proof line; it picks the newest cached version:
```
H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-report" consent --yes
```

**How the team loop closes:**

```mermaid
flowchart LR
  Dev["Developers' sessions"] -->|"crash, feedback, problem report<br/>(after consent)"| Iss["harness-bug /<br/>harness-feedback issues"]
  Iss --> Imp["maintainers"]
  Imp -->|"fix + test + version bump"| PR["PR, a human merges"]
  PR -->|"auto-update"| Dev
```

Crash issues include the rule, the decision, the Claude Code version and the run time; hand-written
issues get an environment block. `HARNESS_NO_STATS=1` keeps one process (a probe, a scripted check)
out of the stats; the hooks still decide.

Details: [docs/REPORTING.md](docs/REPORTING.md).

## Cost

Models per role are in [Agents](#agents): the lead is opus, the scout haiku, escalate claude-opus-5-5
and only for the hardest problems or a strict plan review; reviewers and workers sonnet. No agent
review runs automatically.

Words loaded on every turn (the descriptions of the model-invoked skills and the agents) are capped
at 350 by `harness-check context` (347 in 0.4.0, 832 in 0.3.x); the typed skills cost nothing until
you type them.

The status line shows the session cost, the active ticket's cost so far and the context used, for
example `Opus · $1.84 · T-0042 $0.92 · ctx 23% · fix/T-0042-date-filter`; from 40% it reads
`⚠ ctx 41% consider /compact or a scout`. `harness-report show` adds cost per ticket by mode and per
agent role (each subagent's API calls at list price, a long-prompt tier included). Local unless you share.

What keeps tokens down today:
- **Cheap models for cheap jobs** (frontmatter, a turn cap per agent). **Modes**: a lean ticket runs one reviewer; the verifier, security reviewer and escalate join only when the risk calls for them.
- **Conclusions, not dumps**: scouts return `file:line` evidence; the verifier returns a fixed five-section report (a hook rejects any other shape).
- **Small always-loaded context**: `harness-check sizes` fails a `CLAUDE.md` over 200 lines or a session banner over 10,000 characters; `harness-check context` fails above 350 description words per turn; the ticket skill is a short router.
- **Terse agents, noisy reads to a scout**: every agent ends with a short output contract; big reads go to the haiku scout.
- **Lessons index-first** (below), and **cost you can see** per ticket and role. Not shipped yet: trimming long tool output.

## Lessons

`harness-learn search <words>` prints one index line per hit (id, title), best first, up to
`lessons.recallBudget` characters (default 2000); `harness-learn show <id>` reads one in full. The
ticket loop and every agent recall this way. `harness-learn triage` lists open lessons unused for
`lessons.staleDays` (default 90) and look-alike lessons (title and whole text compared, the matching
lines shown); it flags, never deletes. Before a lesson is
written, shared or queued as feedback it is scanned for secrets and personal data (a finding
refuses, naming type and line only), and `<private>...</private>` text is never written or sent.
A project whose lesson linter wants the bullets shape sets `lessons.format` to `"bullets"`:
`harness-learn add` then writes `# <id> — <title>` and one `- **Field:** value` line per
`brain.lessonRequiredFields`, and refuses a body that leaves a field empty.

## Configuration

| File | Who | What |
|---|---|---|
| `.claude/harness-profile.json` | the team, committed | Paths, mode globs, verify tiers, extra hard stops, protected paths, production hosts, secret patterns, `minVersion`. Schema in `schemas/`, examples in `examples/` |
| `.claude/harness-facts.md` | the team | The few facts agents need (where production is, how deploys run). Names, never values |
| `.claude/switches.json` | the team | Switch levels: `on`, `off`, `ask`, `deny` |
| `.claude/switches.local.json` | you, gitignored | Your overrides; read first |

Switches and their defaults: `hard_stops`, `git_destructive`, `install_guard`, `egress_guard`,
`prompt_secrets`, `self_protect`, `secret_scan_writes`, `secret_scan_commits`, `docs_location`,
`completion_gate`, `verifier_format`, `stats` and the group switches `prod_db`, `prod_remote`,
`deploys`, `sends_money`, `secret_files`, `auto_post_feedback` (all on); `autonomy`, `ask_uncertain` and
`git_write_prompts` (off). `ask_uncertain` on = the uncertain rules ask again as in 0.3.0
(installs, inline scripts, git stash, ...); off = they give no decision and Claude Code's permission
flow (in auto mode the classifier) decides.
A command or write that works in another repo (the tool's cwd, `cd X`, `git -C X`, the file a Write
targets) uses that repo's switches and profile when the repo is trusted: its
`.claude/harness-profile.json` is committed and its profile and switch files last changed before the
session started. Any other repo can only tighten a switch. Change a repo's switches before starting
the session that works in it. Details: [docs/GUARDRAILS.md](docs/GUARDRAILS.md), "Which repo's
switches and profile".
`setup.defaultAllow: false` in the profile makes harness-setup leave out its two generic routine
ticket-loop allow lines (feature-branch git work, routine `gh pr` steps).
`minVersion` in the profile makes the session banner tell anyone on an older copy to update.
A key the plugin does not know (misspelled, or at the wrong level) is ignored and named, with the
nearest known key, in the session banner, by harness-doctor and by harness-check
(`prodHosts (did you mean guards.prodHosts?)`).
In `guards.protectedPaths`, name what matters by its literal path or folder (`certs`): a literal
entry also catches recursive commands and shell globs that reach it, a wildcard (`**/*.pem`) fewer.
A relative entry also matches under any folder (`anywhere`, default true: a sibling checkout, the
main checkout seen from a worktree, `../x/.env`); `except` lists file names it leaves free (default
`*.example`, `*.sample`, `*.template`, so `.env.example` is readable; `[]` protects them);
`write: false` protects reads only; `subagentDecision: "deny"` denies from a subagent what the main
session is asked. An `envFiles.also` file not named `.env*` needs its own entry with `read: true`.
A hard stop may be `"kind": "cli"`, matching a program's subcommand instead of a regex:
`{"id": "store-cli", "kind": "cli", "program": ["storecli"], "readOnly": ["list", "status"],
"decision": "ask", "subagentDecision": "deny", "reason": "..."}` (also `only`, `flags`,
`valueOptions`). `guards.destructiveSql` (`ask`, or `deny`) sets the level for destructive SQL in a
command, a `-f` file or a heredoc; `guards.dbHostsAllow` makes psql / mysql ask on any other host;
`guards.expandPackageScripts: true` judges `npm run <name>` by the script text.

**Session start and completion gate.** Extras, all off by default: `"session": {"minClaudeCode":
"2.1.0", "warnIfSandboxOff": true, "show": ["dirty", "openLessons"], "checks": [{"name": "db", "cmd":
["scripts/pending-migrations.sh"], "timeout": 2}]}` (probes run in parallel within the 3 s banner
budget; a slow one is skipped). `completionGate.claims: "pr-ready"` checks only merge-ready claims;
`completionGate.onCrash: "block"` blocks a stop when the gate crashes. `records.handoff.maxAgeDays`
(default 3, 0 = no limit) hides an older hand-off line and shows its age; the banner also says
`(N commits behind origin/<branch>)`. Environment: `HARNESS_MERGE_BUDGET=<seconds>` sets the
merged-ticket proof's time budget (default 4).

### Turn a group off

Each built-in family has its own switch, on by default: `prod_db` (production database writes,
destructive SQL, database hosts), `prod_remote` (your profile's rules for ssh, remote docker, cloud
CLIs), `deploys` (pushes and merges to main, releases to users), `sends_money` (real sends and
payments) and `secret_files` (reading read-protected files). `prod_db` off: database writes and
host checks get no opinion; destructive SQL on a remote host asks instead of being denied (never no
opinion). Turn one off for yourself in
`.claude/switches.local.json`, for the team in `.claude/switches.json`:

```json
{"prod_db": "off"}
```

Any `guards.hardStops` or `guards.protectedPaths` entry may name a switch of its own, or a group's
(`"switch": "prod_remote"`); while that switch is `off` the entry is skipped. `hard_stops` stays the
main switch over all of them, and secret leaks (`egress_guard`), installs, destructive git and
self-protect keep their own switches. Agents cannot flip a switch: the switch files are harness
controls, so a write to one asks in the main session and is denied from a subagent. The
[Control panel](#control-panel) shows the group switches with on / off buttons.

Switches can also be set with buttons in the [Control panel](#control-panel).

## Control panel

Type `/harness-panel` to open the control panel beside the chat (it needs the `harness-panel`
plugin, and opens by itself when a session starts in a repo with `.claude/harness-profile.json`).

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="assets/panel.svg">
  <img src="assets/panel-animated.svg" width="460" alt="Illustrated harness control panel for a demo project, acme-app: a click sets git_write_prompts from off to ask; MY TICKETS gains T-42 fix date filter with verify PASS; MY STATS ticks up (tickets done 1 to 2, verify first-try pass 50% to 67%); the Reports line turns from consent stale to consent yes, last sent today.">
</picture>

<sub>An illustration with demo data, not a screenshot. Still version: [assets/panel.svg](assets/panel.svg).</sub>

| Part | What it tells you |
|---|---|
| Header | Project, plugin version against the profile's `minVersion` (red when older: update), Autonomy on or off, last refresh time. A red `⚠ safety off: ...` line when any safety switch is off |
| SAFETY | The eight guards against irreversible or secret-leaking actions, each with its buttons and a one-line meaning |
| WORKFLOW | How the loop behaves for you: autonomy, git prompts, the completion gate, the verifier's format, docs location, stats |
| MY TICKETS | Open tickets in the profile's work folder (`<work>/active`) that you own or nobody owns yet: phase, mode, verify result, next step |
| HARNESS HEALTH | The newest hook crashes from the error log; if there are any, run `/harness:report` |
| LESSONS | How many project and shared lessons there are, and the newest titles |
| MY STATS | Your last 7 days: this project beside all your projects on this machine |
| Reports | Whether you consented; `key missing` means usage stats are off in this build (crash issues and feedback post only with your consent) |
| `writes →` | The one switches file your clicks change |

**How switches work.** The lit button is the value in force; in a wide pane the label under it says
where it came from: `local` (your file), `local·main` (the main checkout's file, when you work in a
worktree), `team` (`.claude/switches.json`, committed) or `default`. A click writes only your own
`.claude/switches.local.json` (gitignored); the team file is never touched. Your file is read first,
so your value wins, for you only. Levels: `on` is the guard's normal action (some ask, some block),
`ask` makes it stop for "Needs your OK", `deny` blocks without asking, `off` turns it off. Two-level
switches have only `on` and `off`. A safety switch at `off` turns its dot red and adds the `⚠` line.
With `HARNESS_SWITCHES=defaults` set the hooks ignore your file, so the buttons turn to plain text.

**MY STATS** counts hard stops (and the rules that fired most), verify first-try pass rate, retries
and escalations, tickets done (by mode) and created, reproduce and grill steps, done-check fails,
sessions, agents, session cost, hook crashes and lessons added and reused. It is read from this
machine's stats log and sent nowhere by the panel. Reports are separate: usage stats are off in the
public build; crash issues and feedback are opt-in, sent only after your consent ([Reporting and privacy](#reporting-and-privacy)). With `stats` off nothing
is recorded.

**Refresh.** Every 15 seconds while the panel is open, after each click, and when you press Refresh.
The panel only reads files; its one write is your switches file (plus a count line in your local
stats log while `stats` is on).

**Tips.** If you see `consent stale` (an older consent, or one for another key or repo), run the
consent line from [Reporting and privacy](#reporting-and-privacy) once. If a safety switch shows `⚠`,
turn it back on unless you know why it is off. In a worktree with no switches file of its own, your
clicks go to the main checkout's file, so the other worktrees see them too.

## Troubleshooting

Start with `/harness:doctor`: it names what is off and the exact fix.

| Symptom | Fix |
|---|---|
| Install or update says the repo is not found | Check the spelling: `devbox-co/provetick`; `git ls-remote https://github.com/devbox-co/provetick` must run without a prompt |
| Auto-update never downloads | Git cannot sign in to GitHub: run `gh auth setup-git` (`/harness:setup` does it) |
| A new release does not arrive | The `version` in `plugin.json` did not change; ask for a bump, or run the update command above and restart |
| `harness-report: invalid choice` from a `.../harness/*/bin/...` path | Two cached versions made `*` expand twice; use the version-proof line above |
| The plugin is missing in your project | It was registered for a worktree you removed: run the install command again from the project root |
| The status line is blank or unchanged | Run `harness-setup --write` in a terminal (version-proof form in Quick start; it installs the shim), then restart Claude Code |
| A `! ...` line did nothing in VS Code | The VS Code chat sends it to Claude as text; run the command in a terminal (Ctrl+`) |

A guard blocked you wrongly, or a hook crashed? `/harness:report` files it, and the plugin's
maintainers fix it with a regression case.

## Docs map

| Doc | For |
|---|---|
| [PLAYBOOK.md](PLAYBOOK.md) | The working model on one page |
| [docs/SETUP.md](docs/SETUP.md) | Managed settings for a company; per-developer setup |
| [docs/ADMIN.md](docs/ADMIN.md) | Rolling out to everyone with managed settings, cost per person |
| [docs/REPORTING.md](docs/REPORTING.md) | What is reported, when, consent and privacy |
| [docs/LAYOUT.md](docs/LAYOUT.md) | The standard project layout and size budgets |
| [docs/GUARDRAILS.md](docs/GUARDRAILS.md) | The guardrail catalog, its coverage matrix and what it does not prove |
| [docs/SAFETY.md](docs/SAFETY.md) | What the guards are (a seatbelt, not a lock), changing a protected file with harness-propose, the feedback opt-out |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Tests, evals, the guardrail regression, the public-safety scan, releases |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |

## Contributing and releases

Change the harness through a PR to this repo (`dev/` at the repository root holds the tests, evals and
guardrail catalog), not through `/harness:ticket` in a project. Before the PR: the unit tests, the evals, the guardrail regression,
the public-safety scan and `claude plugin validate` ([docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)). Every release bumps
`version` in `.claude-plugin/plugin.json` and adds a `CHANGELOG.md` entry; `harness` and
`harness-panel` are versioned separately. Nothing merges by itself: a person reviews and merges.

## Credits (ideas borrowed, in our own words)

- most skills are copied and adapted from [mattpocock/skills](https://github.com/mattpocock/skills) by Matt Pocock (MIT; the licence and the list of adapted files are in [NOTICE](NOTICE)): grilling, domain-modeling, codebase-design, tdd, diagnosing-bugs, prototype, review, wizard, writing-for-agents, to-spec, to-tickets, implement, architecture, retro, wayfinder, handoff, to-questionnaire, wait-what, and the PR body shape;
- a numbered workflow with independent review between steps, and a "verify it works" check: [obra/superpowers](https://github.com/obra/superpowers);
- evidence gates at the end of each step: [addyosmani/agent-skills](https://github.com/addyosmani/agent-skills);
- a guard for destructive commands, and a demo built from a real-shaped run: [garrytan/gstack](https://github.com/garrytan/gstack);
- the "what you want to do" table and a docs map: [wshobson/agents](https://github.com/wshobson/agents);
- a status line that shows cost: [jarrodwatts/claude-hud](https://github.com/jarrodwatts/claude-hud);
- plugin layout and marketplace conventions: [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official).

MIT licensed.
