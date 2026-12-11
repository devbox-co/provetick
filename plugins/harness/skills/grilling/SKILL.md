---
name: grilling
description: Grill the user relentlessly about a plan or decision until no assumption is left. Use for grill me, poke holes, stress-test this plan, or a ticket's open decisions.
---

<!-- adapted from mattpocock/skills@de544d8 skills/productivity/grilling/SKILL.md, MIT; see NOTICE -->

Interview the user relentlessly until you reach a shared understanding. Map this as a **design tree**: every decision branches into the decisions that hang off it.

Work the tree in **rounds**. The **frontier** is every decision whose prerequisites are already settled: the questions you can ask _now_ without guessing at answers you haven't heard yet. Ask the whole frontier in one round: number each question and give your recommended answer. Then wait for the user's answers before the next round.

Format a round like so:

```
❓ **Q1** - **<question title>**: <question body, might be multiple paragraphs, including multiple choices>

➡️ <your recommended answer>

---

❓ **Q2** - **<question title>**: <question body, might be multiple paragraphs, including multiple choices>

➡️ <your recommended answer>
```

Word each question so "yes" accepts your recommended answer.

Each round the user answers reshapes the tree: settled decisions push the frontier outward and unblock questions that depended on them. Recompute the frontier and ask the next round. A question whose answer depends on another question still open in this round belongs to a _later_ round, not this one.

Finding _facts_ is your job, never the user's. When a frontier question needs a fact from the environment (filesystem, tools, etc.), dispatch a sub-agent with a fresh context window to find it; don't ask the user for anything you could look up yourself. The _decisions_ are the user's: put each to them and wait.

The session is done when the frontier is empty: every branch of the design tree visited, every fact looked up, nothing left silently assumed. Do not act on it until the user confirms you have reached a shared understanding.

## Record as you go

Write files only inside a ticket, or when `.claude/harness-profile.json` sets `paths.glossary` or `paths.decisions` (then only into that path); otherwise stay stateless: the conversation is the record, and you neither write nor ask where to. When you do write, write each settled term or decision at once, not at the end. Docs files only, never code. Load the `harness:domain-modeling` skill for the formats.
- **Terms:** add or fix the glossary entry in `paths.glossary` (`.claude/harness-profile.json`). When `paths.glossary` is unset, do not ask: skip writing terms and mention once that the owner can set it with `/harness:setup`; never guess a folder.
- **Decisions:** only a decision that is hard to reverse, surprising without context and a real trade-off gets a record: `docs-lint ids new decision <slug>`, written into `paths.decisions`. The rest stay in the ticket log.
- **A delegated answer is not an answer.** "You decide" leaves the branch open: ask again with one concrete option and its trade-offs. Delegated twice: decide, record it as a decision and say so in your next message.

## Inside a ticket

The frontier starts as the list of every assumption the change rests on. Sort each into a fact (look it up, cite it) or a decision (scope, anything users notice, data shape).
- **Every mode:** an open decision is never resolved alone. Ask rounds until the frontier is empty, before the plan.
- **lean, standard:** with no decision open, write the assumption list, resolve the facts and go on without a pause.
- **strict:** full rounds with the owner until the frontier is empty, even when you think nothing is open: confirm the scope and the riskiest decision.
- Finish with scope in and out. Record `ticket-state append <id> progress "ASSUMPTIONS: none left (...)"` and `ticket-state append <id> progress "DECISIONS: <each with its record path, or ticket log only>"`. Anything still unknown is a question or a blocker, never an assumption.
- Do not enter plan mode while grilling; if it is on, ask the user to leave it.
