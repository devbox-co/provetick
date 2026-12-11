---
name: to-spec
description: Turn the current conversation into a spec ticket, with no interview, just synthesis. Agree the test seams first. Type /harness:to-spec.
disable-model-invocation: true
---

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/to-spec/SKILL.md, MIT; see NOTICE -->

This skill takes the current conversation context and codebase understanding and produces a spec. Do NOT interview the user; just synthesize what you already know.

## Process

1. Explore the repo to understand the current state of the codebase, if you haven't already. Use the project's domain glossary vocabulary (`paths.glossary`) throughout the spec, and respect the decision records (`paths.decisions`) in the area you're touching.

2. Sketch out the seams at which you're going to test the feature. Existing seams should be preferred to new ones. Use the highest seam possible. If new seams are needed, propose them at the highest point you can. The fewer seams across the codebase, the better - the ideal number is one.

Check with the user that these seams match their expectations. **This is the gate: do not write the spec until the seams are agreed.**

3. Write the spec using the template below as a ticket of kind `spec`: take a free id with `ticket-state next-id`, then `ticket-state create <id> --title "<spec title>" --kind spec --objective "<the Solution section in one paragraph>"`. Write the filled template to a file in the session scratch folder and add it in one call: `ticket-state append <id> plan --file <path>` (each non-blank line becomes its own `- <timestamp> <text>` entry, in order; `ticket-state show <id>` reads it back). Report the id. The spec ticket is not built itself; `/harness:to-tickets` breaks it into task tickets.

4. If an active task ticket started this work (the one `/harness:ticket` created before it stopped on large work), close it so it does not linger: `ticket-state append <task-id> plan "SPLIT: continued as spec <spec-id>"`, then `ticket-state set <task-id> status=abandoned`. A task cannot become a spec (`kind` is set only by create), so the spec is a new ticket.

<spec-template>

## Problem Statement

The problem that the user is facing, from the user's perspective.

## Solution

The solution to the problem, from the user's perspective.

## User Stories

A LONG, numbered list of user stories. Each user story should be in the format of:

1. As an <actor>, I want a <feature>, so that <benefit>

<user-story-example>
1. As a mobile bank customer, I want to see balance on my accounts, so that I can make better informed decisions about my spending
</user-story-example>

This list of user stories should be extremely extensive and cover all aspects of the feature.

## Implementation Decisions

A list of implementation decisions that were made. This can include:

- The modules that will be built/modified
- The interfaces of those modules that will be modified
- Technical clarifications from the developer
- Architectural decisions
- Schema changes
- API contracts
- Specific interactions

Do NOT include specific file paths or code snippets. They may end up being outdated very quickly.

Exception: if a prototype produced a snippet that encodes a decision more precisely than prose can (state machine, reducer, schema, type shape), inline it within the relevant decision and note briefly that it came from a prototype. Trim to the decision-rich parts, not a working demo, just the important bits.

## Testing Decisions

A list of testing decisions that were made. Include:

- A description of what makes a good test (only test external behavior, not implementation details)
- Which modules will be tested
- Prior art for the tests (i.e. similar types of tests in the codebase)

## Out of Scope

A description of the things that are out of scope for this spec.

## Further Notes

Any further notes about the feature.

</spec-template>
