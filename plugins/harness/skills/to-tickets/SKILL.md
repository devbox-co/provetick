---
name: to-tickets
description: Break a spec or the conversation into thin tracer-bullet task tickets with depends-on links, prefactor first, then quiz the user. Type /harness:to-tickets.
disable-model-invocation: true
---

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/to-tickets/SKILL.md, MIT; see NOTICE -->

# To Tickets

Break a plan, spec, or conversation into a set of **tickets**: tracer-bullet vertical slices, each declaring the tickets that **block** it.

## Process

### 1. Gather context

Work from whatever is already in the conversation context. If the user passes a reference (a spec ticket id, a path) as an argument, read it in full: `ticket-state show <id>` (the spec lines come back in order, each as `- <timestamp> <text>`).

### 2. Explore the codebase (optional)

If you have not already explored the codebase, do so to understand the current state of the code. Ticket titles and descriptions should use the project's domain glossary vocabulary (`paths.glossary`), and respect the decision records (`paths.decisions`) in the area you're touching.

Look for opportunities to prefactor the code to make the implementation easier. "Make the change easy, then make the easy change." A prefactor ticket comes first: every other ticket depends on it.

### 3. Draft vertical slices

Break the work into **tracer bullet** tickets.

<vertical-slice-rules>

- Each slice cuts a narrow but COMPLETE path through every layer (schema, API, UI, tests): vertical, NOT a horizontal slice of one layer
- A completed slice is demoable or verifiable on its own
- Each slice is sized to fit in a single fresh context window
- Any prefactoring should be done first

</vertical-slice-rules>

Give each ticket its **blocking edges**: the other tickets that must complete before it can start. A ticket with no blockers can start immediately.

**Wide refactors are the exception to vertical slicing.** A **wide refactor** is one mechanical change (rename a column, retype a shared symbol) whose **blast radius** fans across the whole codebase, so a single edit breaks thousands of call sites at once and no vertical slice can land green. Don't force it into a tracer bullet; sequence it as **expand–contract**. First expand: add the new form beside the old so nothing breaks. Then migrate the call sites over in batches sized by blast radius (per package, per directory), each batch its own ticket blocked by the expand, keeping CI green batch to batch because the old form still exists. Finally contract: delete the old form once no caller remains, in a ticket blocked by every migrate batch. When even the batches can't stay green alone, keep the sequence but let them share an integration branch that all block a final integrate-and-verify ticket; green is promised only there.

### 4. Quiz the user

Present the proposed breakdown as a numbered list. For each ticket, show:

- **Title**: short descriptive name
- **Blocked by**: which other tickets (if any) must complete first
- **What it delivers**: the end-to-end behaviour this ticket makes work

Ask the user:

- Does the granularity feel right? (too coarse / too fine)
- Are the blocking edges correct: does each ticket only depend on tickets that genuinely gate it?
- Should any tickets be merged or split further?

Iterate until the user approves the breakdown.

### 5. Write the tickets

Write the approved tickets as ticket files, blockers first so their ids exist:

1. For each ticket: `ticket-state next-id`, then `ticket-state create <id> --title "<title>" --kind task --parent <spec-id> --objective "<what to build>" --ac "<criterion 1>" --ac "<criterion 2>" --scope "<paths the ticket may touch>"`. Without a spec, leave `--parent` out.
2. Then, in a second pass, wire the blocking edges: `ticket-state depend <id> --on <blocker-id>[,<blocker-id>]` (a cycle is refused).
3. Check the frontier: `ticket-state ready --parent <spec-id>` lists the tickets whose blockers are all done. For a purely linear chain that is the first one.

Do NOT close or modify the spec ticket.

Avoid specific file paths in ticket text; paths belong only in `--scope`. Avoid code snippets too: they go stale fast. Exception: if a prototype produced a snippet that encodes a decision more precisely than prose can (state machine, reducer, schema, type shape), inline it and note briefly that it came from a prototype. Trim to the decision-rich parts, not a working demo, just the important bits.
