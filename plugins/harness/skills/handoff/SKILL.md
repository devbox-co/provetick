---
name: handoff
description: Compact the current conversation into a handoff file for another agent or person to pick up. Type /harness:handoff.
argument-hint: "What will the next session be used for?"
disable-model-invocation: true
---

<!-- adapted from mattpocock/skills@de544d8 skills/productivity/handoff/SKILL.md, MIT; see NOTICE -->

Write a handoff document summarising the current conversation so a fresh agent can continue the work. Save it in the session scratchpad (the ticket's scratch folder, or the Claude Code session scratchpad), never the current workspace and never a bare shared temp folder. Create the file private: run `umask 077` first (or `chmod 600` after).

Start the document with the date and time you wrote it, and tell the next agent that every claim was true then but may have moved on: check any state (branches, PRs, issues) before acting on it.

Include a "suggested skills" section in the document, naming which skills (with the `harness:` prefix) the next agent should call the Skill tool for.

Do not duplicate content already captured in other artifacts (spec and task tickets, decision records, commits, diffs). Reference them by ticket id or path instead. For work inside a ticket the ticket file already carries the state; the handoff is for work outside a ticket, or work moving to another person, so name the ticket id and add only what it lacks.

Redact any sensitive information, such as API keys, passwords, or personally identifiable information.

If the user passed arguments, treat them as a description of what the next session will focus on and tailor the doc accordingly.
