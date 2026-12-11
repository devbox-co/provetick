---
name: ticket
description: Default route for engineering work - a bug, feature, support ticket, client issue, migration or dependency change. Use for a pasted ticket or screenshot, "fix this", "investigate", "why is X not working", "look into", "implement", a plan, or after a compaction.
argument-hint: "[T-NNNN | description]"
---

# /ticket: route one ticket

You lead and alone write the ticket, via `ticket-state` ([state](references/state.md)). `$ARGUMENTS`: a ticket id, a description, or empty (resume).

A question, audit or investigation gets an answer, not an edit, no ticket. A one-line fix: the [light path](references/light-path.md).

## 1. Resume or create

- `ticket-state summary`; for an active ticket, `show <id>` and continue at `next_action`; after compaction also `git status` and the diff.
- New work: `create <id> --title ... --objective ... --ac ... --scope <paths>` before any skill below runs. Id: `next-id` or the owner's. Each criterion is observable and names its check; add a regression one, and for a bug "fails before, passes after".
- Before every pause: `set <id> next_action=...`.

## 2. Mode

The profile picks lean, standard or strict from the scope; raise it, never lower it. **Strict:** write the plan (`append <id> plan`) and stop until the owner's go: `approve <id> plan --user-quote "<their words>"`; silence is not a go. With `AUTONOMY: on` the request is the go; quote it. Never relay an approval.

## 3. Route

- **Bug** → `harness:diagnosing-bugs`.
- **Feature** → `harness:grilling` (with `harness:domain-modeling`) → `harness:prototype` if talk cannot settle it. Then:
  - **small** (one session): build with `harness:tdd`;
  - **large**: stop; the human types `/harness:to-spec`, then `/harness:to-tickets`, then `/harness:implement`; you cannot start them. to-spec closes this ticket as SPLIT.
- **Other**: the human types `/harness:wayfinder`, `/harness:architecture` or `/harness:to-questionnaire`; `harness:wizard` scripts human-only steps.

## 4. Finish

1. Each required tier: `verify --<tier> --ticket <id>` ([verification](references/verification.md)). Exit 3 is not a pass.
2. `harness:review`; tick each criterion with evidence (`check-ac`).
3. `ticket-state done-check <id>` exits 0; then `set <id> status=done` and `ticket-state archive <id>` (never `set phase=archive`).
4. Deliver a draft PR ([deliver](references/deliver.md)). Never merge or deploy; merge is not deploy.
5. Suggest `/harness:retro`.

**A spec**, after `/harness:implement` ran 1–2 on it: run 3, then one PR from the integration branch.

## Phase boundaries

Between phases, the first fit wins: **continue** if the next phase needs this reasoning and room remains; **clear** if nothing here matters next; `/harness:handoff` only to move work to another person, directory or tool; a **subagent** for a scoped task; else **compact**, naming what to keep. Never compact mid-phase. One context for grilling, spec and tickets; clear before each `/harness:implement`.

## Limits

Never without the owner's explicit word (`paths.facts` lists them): production writes outside the test account, deploys, migration applies, merges, force-push, real sends, money, deleting data or branches, installing packages, secrets in requests. A denial or hook block is a stop: `append <id> blocker "..."`. A harness control change is a `harness-propose` proposal ([deliver](references/deliver.md#harness-controls)); never run `apply` yourself.

Never write fixed, safe or ready without evidence; say what was not verified.
