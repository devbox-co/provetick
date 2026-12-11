---
name: domain-modeling
description: Build and sharpen a project's domain model. Use when discussing codebase terminology, writing or editing the glossary, or recording or editing a decision record.
---

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/domain-modeling/SKILL.md, MIT; see NOTICE -->

# Domain Modeling

Actively build and sharpen the project's domain model as you design. This is the *active* discipline: challenging terms, inventing edge-case scenarios, and writing the glossary and decisions down the moment they crystallise. (Merely *reading* the glossary for vocabulary is not this skill: that's a one-line habit any skill can do. This skill is for when you're changing the model, not just consuming it.)

## Where things live

Both locations come from the project profile (`.claude/harness-profile.json`); never create `docs/adr/` or a root `GLOSSARY.md` on your own.

- **Glossary:** one file at `paths.glossary`. When `paths.glossary` is unset, do not ask: skip writing terms and mention once that the owner can set it with `/harness:setup`; never guess. Create the file lazily, when the first term is resolved.
- **Decision records:** a folder at `paths.decisions` (default `docs/decisions`). Create one with `docs-lint ids new decision <slug>`: it writes the dated file with the template the project's lint checks.
- A repo with several bounded contexts may keep one glossary per context; the profile points at the main one, and a context's own glossary sits beside its code. If unclear which one a topic belongs to, ask.

## During the session

### Challenge against the glossary

When the user uses a term that conflicts with the existing language in the glossary, call it out immediately. "Your glossary defines 'cancellation' as X, but you seem to mean Y. Which is it?"

### Sharpen fuzzy language

When the user uses vague or overloaded terms, propose a precise canonical term. "You're saying 'account': do you mean the Customer or the User? Those are different things."

### Discuss concrete scenarios

When domain relationships are being discussed, stress-test them with specific scenarios. Invent scenarios that probe edge cases and force the user to be precise about the boundaries between concepts.

### Cross-reference with code

When the user states how something works, check whether the code agrees. If you find a contradiction, surface it: "Your code cancels entire Orders, but you just said partial cancellation is possible. Which is right?"

### Update the glossary inline

When a term is resolved, update the glossary right there. Don't batch these up: capture them as they happen. Use the format in [GLOSSARY-FORMAT.md](./GLOSSARY-FORMAT.md).

The glossary should be totally devoid of implementation details. Do not treat the glossary as a spec, a scratch pad, or a repository for implementation decisions. It is a glossary and nothing else.

### Offer decision records sparingly

Only offer to create a decision record when all three are true:

1. **Hard to reverse**: the cost of changing your mind later is meaningful
2. **Surprising without context**: a future reader will wonder "why did they do it this way?"
3. **The result of a real trade-off**: there were genuine alternatives and you picked one for specific reasons

If any of the three is missing, skip the record. Use the format in [ADR-FORMAT.md](./ADR-FORMAT.md).
