# CLAUDE.md

> Keep this file under 200 lines and 4 KB: it loads into every session. Detail goes in
> path-scoped rules (.claude/rules) or in docs/, read on demand.

PROJECT: one paragraph. What the product is, the stack, where production runs, and what an agent
must never touch without asking. Start at [docs/INDEX.md](docs/INDEX.md).

## Working agreement

- Engineering work goes through `/harness:ticket`: goal, done-when, limits, evidence.
- A question, audit or investigation gets an answer, not an edit. Change only what was asked.
- Trace, don't assume: a behaviour claim cites the code you read (file and symbol).
- Evidence before "done": never say fixed, safe or deployed without naming the command and its
  result; mark the rest "not verified".
- Merge is not deploy. Ask before anything irreversible (the harness hooks list the hard stops).
- Resume from [docs/PROJECT_STATE.md](docs/PROJECT_STATE.md#session-handoff) (`NEXT EXACT ACTION`).

## Hard rules

- TODO: one line per rule that, broken once, costs real money, data or trust. Each names the
  rule file or doc that holds the detail.

## Where things live

| Need | Go to |
|---|---|
| Docs map | [docs/INDEX.md](docs/INDEX.md) |
| What to read per task | [docs/brain/KNOWLEDGE_ROUTING.md](docs/brain/KNOWLEDGE_ROUTING.md) |
| Lessons | [docs/brain/LESSONS.md](docs/brain/LESSONS.md) (`docs-lint ids new lesson <slug>`) |
| Tickets | `docs/work/active/`, `docs/work/archive/` |
| Evidence | `docs/work/evidence/` (kept); `.harness/scratch/<ticket>/` (scratch, gitignored) |
| Playbooks, architecture | [docs/playbooks/](docs/playbooks/README.md), [docs/architecture/](docs/architecture/README.md) |
| Project facts for the harness | `.claude/harness-profile.json` |
| Doc checks | `docs-lint brain`, `docs-lint docs`, `docs-lint location`, `docs-lint instructions` |
