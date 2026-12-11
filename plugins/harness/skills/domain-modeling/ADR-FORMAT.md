<!-- adapted from mattpocock/skills@de544d8 skills/engineering/domain-modeling/ADR-FORMAT.md, MIT; see NOTICE -->

# Decision record format

Decision records live in the folder `paths.decisions` (`.claude/harness-profile.json`, default `docs/decisions`). Never create `docs/adr/`.

## Create one

Run `docs-lint ids new decision <slug>`. It writes `<paths.decisions>/YYYYMMDD-<slug>.md` with the template below and a collision-free dated name; no manual numbering. Fill what you need and delete the optional sections you do not fill:

```md
# {Short title of the decision}

> Status: proposed
> Date: {YYYY-MM-DD}
> Owner: {who owns it}
> Decided by: {who answered; for a delegated decision: lead (delegated by owner)}

## Context
## Decision
## Options considered
## Consequences
## Confirmation
```

Mandatory: `Status`, `Date`, `Decided by`, `Context` and `Decision`. A record can be a single paragraph. The value is in recording *that* a decision was made and *why*, not in filling out sections.

- **Status:** `accepted` once the owner answered; `proposed` while waiting.
- **Context** and **Decision:** one to three sentences each.

Optional, only when they add real value (most records need none):

- **Owner:** who owns it, when that is not who decided.
- **Options considered:** each credible alternative with its trade-off. Only the ones worth remembering.
- **Consequences:** only the non-obvious downstream effects.
- **Confirmation:** how anyone can check the decision still holds.

No `TODO` may be left in the file.

## When a decision changes

The code says _what_ the app does, and stays the source of truth for it. A record adds _why_. When the code moves on, write a new record for the new decision, list the old approach under its Options considered ("we did this, and dropped it, because..."), and delete the old record. Git keeps it. Also delete any record that fails the bar below.

## When to offer a record

All three of these must be true:

1. **Hard to reverse**: the cost of changing your mind later is meaningful
2. **Surprising without context**: a future reader will look at the code and wonder "why on earth did they do it this way?"
3. **The result of a real trade-off**: there were genuine alternatives and you picked one for specific reasons

If a decision is easy to reverse, skip it: you'll just reverse it. If it's not surprising, nobody will wonder why. If there was no real alternative, there's nothing to record beyond "we did the obvious thing."

### What qualifies

- **Architectural shape.** "We're using a monorepo." "The write model is event-sourced, the read model is projected into Postgres."
- **Integration patterns between contexts.** "Ordering and Billing communicate via domain events, not synchronous HTTP."
- **Technology choices that carry lock-in.** Database, message bus, auth provider, deployment target. Not every library: just the ones that would take a quarter to swap out.
- **Boundary and scope decisions.** "Customer data is owned by the Customer context; other contexts reference it by ID only." The explicit no-s are as valuable as the yes-s.
- **Deliberate deviations from the obvious path.** "We're using manual SQL instead of an ORM because X." Anything where a reasonable reader would assume the opposite. These stop the next engineer from "fixing" something that was deliberate.
- **Constraints not visible in the code.** "We can't use AWS because of compliance requirements." "Response times must be under 200ms because of the partner API contract."
- **Rejected alternatives when the rejection is non-obvious.** If you considered GraphQL and picked REST for subtle reasons, record it; otherwise someone will suggest GraphQL again in six months.
