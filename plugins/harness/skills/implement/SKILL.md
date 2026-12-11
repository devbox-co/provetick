---
name: implement
description: Implement one ticket, or a whole spec as parallel worker agents on the ticket graph, then review. Type /harness:implement <ticket-id or spec-id>.
disable-model-invocation: true
---

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/implement/SKILL.md and skills/engineering/implement-spec/SKILL.md, MIT; see NOTICE -->

Implement the work in the ticket or spec the user names. Read it first (`ticket-state show <id>`) and state its title before starting. If the reference is ambiguous, ask. A ticket with `kind: spec` is a spec; anything else is one ticket.

## One ticket

Call the Skill tool with "harness:tdd" where possible, at pre-agreed seams. Record the red run with `verify --fail-first --ticket <id>`.

Run typechecking regularly, single test files regularly, and the full gate once at the end: `verify --<tier> --ticket <id>` for each required tier. Commit your work to the current branch.

Then call the Skill tool with "harness:review" to review the work. Commit any fixes on top.

## A spec

The spec's tickets are not a list of steps. They are a **task graph** with `depends_on` edges, so there is always a **frontier** of tickets ready to be grabbed: `ticket-state ready --parent <spec-id>`.

The goal is the entire spec implemented on one **integration branch**, with every ticket done.

Delegate all hands-on work, including debugging, to `harness:worker` agents (Sonnet), each with a fresh context window. Communicate sparsely, mainly through **context pointers**: the spec id, the ticket id, notes files, previous commits. Don't duplicate what a pointer already holds.

**Hard rules**
- At most **4** agents at a time.
- Each worker runs with `isolation: "worktree"`, one ticket per worker, on its own branch.
- **Workers make no git writes** (no add, commit, push, stash, reset, checkout, merge, rebase). Only you, the lead, merge and commit. Never `git stash`: one stash list serves every worktree.
- A worker runs only its ticket's targeted checks, never the full verify gate, and starts with `harness:tdd`.
- Never relay an owner approval to a worker: a relayed approval is not approval.

**Steps**
1. Read the spec ticket and its children (`ticket-state list --parent <spec-id>`) to understand the graph.
2. (optional) One `harness:scout` agent for any exploration the tickets need. The scout is read-only, so it returns its findings; you save them as a notes file in the scratch folder (outside the repo) that all workers can read, so workers focus on building.
3. Create the integration branch from the current branch and check it out. Do this before any worker starts: a worker's worktree is based on the lead's current HEAD, and a worker cannot reset itself (that is a git write).
4. For each frontier ticket, claim it (`ticket-state claim <id>`) and start a worker. Brief it with: the ticket id and `OWNED FILES` (the ticket's scope), its acceptance criteria, a scoped check command, and the pointer to the spec. The worker reports; it does not commit.
5. When a worker reports, its changes sit uncommitted in its worktree. Re-check the diff yourself, then commit it there (`git -C <worktree> add -A && git -C <worktree> commit`) and merge that branch into the integration branch, or apply the diff with `git -C <worktree> diff | git apply`; either way only you write to git. Note the integration tip before the merge. Then close the child yourself, in your checkout, before you merge another worker whose scope overlaps it (only `done` satisfies a dependency, so an open child stalls the frontier):
   - `verify --ticket <child>` runs every tier the child requires and records it on the child.
   - Call the Skill tool with "harness:review", the fixed point being the tip you noted, so it sees only this child's diff. Its step 6 records each axis on the child (`ticket-state review <child> --reviewer <name> ...`). A worker never reviews its own work, so its report is not a review. Review agents count toward the cap of 4.
   - `ticket-state check-ac <child> AC<k> --evidence <ref>` for each criterion.
   - `ticket-state done-check <child>` exits 0; it names anything still missing (a verifier PASS in standard mode, the plan go in strict). Then `ticket-state set <child> status=done`, which releases the claim.
   If the child cannot close now, `ticket-state release <child>` and record why (`ticket-state append <child> blocker "..."`).
6. When that changes the frontier (`ticket-state ready --parent <spec-id>`), start workers on the new tickets, up to the cap.
7. When every child is done, run `verify --ticket <spec-id>` once on the integration branch, then call the Skill tool with "harness:review" on it once, the fixed point being where the integration branch started. Its records go on the spec (`ticket-state review <spec-id> ...`); the PR cites them. Fix what it raises in a single fresh worker, and commit. `ticket-state done-check <spec-id>` passes once no child is open.
8. Clean up the workers' worktrees: they are clean and merged, so list them with `harness-worktrees prune` (it asks first) and let the person confirm. Report the integration branch and the ticket states. Opening the PR is a separate step: back in `/harness:ticket`, Finish and Deliver run on the spec, with one PR from the integration branch.
