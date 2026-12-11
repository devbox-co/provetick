<!-- adapted from mattpocock/skills@de544d8 skills/engineering/domain-modeling/GLOSSARY-FORMAT.md, MIT; see NOTICE -->

# Glossary format

## Structure

```md
# {Context name}

{One or two sentence description of what this context is and why it exists.}

## Language

**Order**:
{A one or two sentence description of the term}
_Avoid_: Purchase, transaction

**Invoice**:
A request for payment for an **Order**, sent to its **Customer** after delivery.
_Avoid_: Bill, payment request

**Customer**:
A person or organization that places an **Order**.
_Avoid_: Client, buyer, account
```

## Rules

- **Be opinionated.** When multiple words exist for the same concept, pick the best one and list the others under `_Avoid_`.
- **Keep definitions tight.** One or two sentences max. Define what it IS, not what it does.
- **Bold other glossary terms inside a definition.** When a definition mentions another term, write it as `**Order**`, and let the sentence around it say how the two relate.
- **Only include terms specific to this project's context.** General programming concepts (timeouts, error types, utility patterns) don't belong even if the project uses them extensively. Before adding a term, ask: is this a concept unique to this context, or a general programming concept? Only the former belongs.
- **Group terms under subheadings** when natural clusters emerge. If all terms belong to a single cohesive area, a flat list is fine.

## Where the file lives

One glossary file, at `paths.glossary` in `.claude/harness-profile.json`. When that is empty, ask the user where it goes, once, before the first term; never guess, and never create a root `GLOSSARY.md` on your own. Create the file lazily, when the first term is resolved.

A repo with several contexts may keep one glossary per context beside its code, plus a map file that lists them and how they relate. When it is unclear which context a topic belongs to, ask.
