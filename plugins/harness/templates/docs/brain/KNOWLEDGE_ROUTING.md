# KNOWLEDGE_ROUTING: what to read, for which task

> Status: DRAFT
> Owner: TODO
> Last verified: YYYY-MM-DD
> Update trigger: a playbook, architecture note or lesson changes which docs a task needs.

Read only the rows that match the task; read big docs by section, not whole.

| Task | Read first | Then |
|---|---|---|
| Any ticket | [../PROJECT_STATE.md](../PROJECT_STATE.md) | the `/harness:ticket` skill |
| A change in an area with past mistakes | [LESSONS.md](LESSONS.md) | the lesson files it links |
| A repeatable procedure (deploy, migration, release) | [../playbooks/README.md](../playbooks/README.md) | the one playbook |
| How a part of the system works | [../architecture/README.md](../architecture/README.md) | the one note |

## Writing to the brain

- A lesson: `docs-lint ids new lesson <slug>` (dated id; it regenerates [LESSONS.md](LESSONS.md)).
- A decision: `docs-lint ids new decision <slug>`. A brain change: `docs-lint ids new changelog <slug>`.
- Check before you call it finished: `docs-lint brain`, `docs-lint docs`, `docs-lint location`.
