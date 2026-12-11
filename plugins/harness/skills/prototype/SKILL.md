---
name: prototype
description: Build a throwaway prototype to answer a design question. Use to check whether a state model feels right or to explore what a UI should look like.
---

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/prototype/SKILL.md, MIT; see NOTICE -->

# Prototype

A prototype is **throwaway code that answers a question**. The question decides the shape.

## Pick a branch

Identify which question is being answered, using the user's prompt, the surrounding code, or by asking if the user is around:

- **"Does this logic / state model feel right?"** → read [LOGIC.md](LOGIC.md).
- **"What should this look like?"** → read [UI.md](UI.md).

The two branches produce very different artifacts, so getting this wrong wastes the whole prototype. If the question is genuinely ambiguous and the user isn't reachable, default to whichever branch better matches the surrounding code (a backend module → logic; a page or component → UI) and state the assumption at the top of the prototype.

## Rules that apply to both

1. **Throwaway from day one, and clearly marked as such.** Inside a ticket, a logic prototype or any file that is not part of the page lives in the ticket's scratch folder (`paths.scratch`, default `.harness/scratch/<ticket-id>`). A UI prototype has to sit next to the page it is prototyping for, so context is obvious; name it so a casual reader can see it's a prototype, not production. For throwaway UI routes, obey whatever routing convention the project already uses; don't invent a new top-level structure.
2. **Trivial to run.** A UI prototype starts from one command in the project's task runner: `pnpm <name>`, `python <path>`, `bun <path>`, etc. A logic demo is a single HTML file the user double-clicks. Either way, no thinking required to start it.
3. **No persistence by default.** State lives in memory. Persistence is the thing the prototype is _checking_, not something it should depend on. If the question explicitly involves a database, hit a scratch DB or a local file with a clear "PROTOTYPE, wipe me" name.
4. **Skip the polish.** No tests, no error handling beyond what makes the prototype _runnable_, no abstractions. The point is to learn something fast.
5. **Surface the state.** After every action (logic) or on every variant switch (UI), print or render the full relevant state so the user can see what changed.
6. **Capture it when done.** Fold any validated decision into the real code, then capture the prototype itself as a **primary source**: only the lead commits the prototype (workers never commit): commit it to a throwaway branch named `prototype/<ticket-id>` (outside a ticket, `prototype/<slug>`), out of the main branch. `paths.scratch` is git-ignored, so a logic prototype is copied into the branch and added by name, one file at a time: `git add -f <file>` (never a folder: `-f` also adds ignored env files), and record the branch with `ticket-state append <id> evidence "PROTOTYPE: branch prototype/<ticket-id>; <verdict>"`. Never push it to the main branch or open a PR from it. Capture the answer too (the verdict and the question it settled) in the ticket or a commit. The main branch keeps only the validated decision.
