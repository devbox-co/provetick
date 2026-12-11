# PROJECT_STATE: what is true about this system today

> Status: DRAFT
> Owner: TODO (one named person)
> Last verified: YYYY-MM-DD (replace with the date you last checked this file against the code)
> Update trigger: production, deploy, data or a hard rule changes; a session ends with work open.

Short, dated, checkable facts that an agent cannot read from the code. Each fact cites where it
was checked (a file and symbol, a command and its result). A fact you have not checked says
"not verified". Map of the docs: [INDEX.md](INDEX.md).

## Session handoff

The resume point for the next session (human or agent). Replace it; do not stack old ones here
(git history keeps them).

- Branch / ticket: none
- State: the harness layout was just created.
- Open questions: none

NEXT EXACT ACTION: fill in "Production and deploy" below, then open the first ticket with /harness:ticket.

## Production and deploy

- Where production runs: TODO
- How a change reaches production (merge is not deploy): TODO
- What an agent may touch, and the test account it writes in: TODO

## Data and integrations

- Main data stores and who writes them: TODO
- Providers that send, charge or call out: TODO

## Known traps

- TODO: one line per trap, each with where it was checked.
