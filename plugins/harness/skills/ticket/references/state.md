# Ticket state

`ticket-state` is the only writer of ticket files (`<paths.work>/active/T-*.md`, archived to `archive/`). Run `ticket-state <command> --help` for flags. Never hand-edit; if a file looks wrong run `ticket-state validate`.

| Need | Command |
|---|---|
| Resume | `summary`, `list [--parent <id>]`, `show <id>` |
| Create | `create <id> --title --objective --ac ... --scope --next`; `next-id` prints a free id (timestamp, or `<prefix>-<n+1>` when the profile sets `tickets.idStyle: "sequential"`) |
| Kinds | `create ... --kind spec\|map\|task` (default task) `--parent <id>` (the parent must exist). A spec holds the spec text (`append <id> plan --file <path>`: each non-blank line of the file becomes its own entry); a map is a wayfinder map; their tasks name them as parent. `show <id> --field kind` |
| Progress | `append <id> plan\|progress\|evidence\|blocker "..."` (one line); `append <id> plan\|progress\|evidence --file <path>` for a multi-line block (one refused line refuses the file); `clear-blocker <id> --note "..."` |
| Loop records | `evidence "REPRODUCED: ..."`, `progress "ASSUMPTIONS: ..."`, `plan "SCOPE in: ...; out: ..."` |
| Fields | `set <id> status= phase= risk= mode= scope_paths= verify_tiers= next_action=`; lowering risk or narrowing scope_paths needs `--user-quote "<owner's words>"`. A spec or map that ever had a scope keeps the full task gate, so create it without `--scope` |
| Criteria | `add-ac`, `check-ac <id> AC1 --evidence "..."` (again on a checked one: the new evidence replaces it, the old stays in the log); a `[req:<id>]` criterion comes from the profile's `tickets.requiredCriteria` for the mode: evidence, or `--evidence "n/a: <reason>"` (a bare n/a is refused). UI projects can add `{"lean": [{"id": "ui-reachable", "text": "Each new user-facing value is reachable from the app's navigation (menu, tab, click path)"}]}` (lean is cumulative, so every mode gets it); a ticket with no UI change ticks it `--evidence "n/a: no user-facing change"` |
| Review | `review <id> --reviewer code-reviewer\|security-reviewer --round N --verdict no-blocking\|blocking-open --findings "..."` (APPROVE and WARNING record no-blocking, BLOCK records blocking-open); verifier: `--verdict PASS\|FAIL\|PARTIAL`; a project reviewer named in `tickets.reviewers` takes `--reviewer <name>` with the no-blocking/blocking-open verdicts |
| Plan go (strict) | `approve <id> plan --user-quote "<owner's words>"` |
| Finish | `done-check <id>`, then `set <id> status=done`, `archive <id>` |
| Merged already | `merged [--all] [--json]` lists my open tickets whose verified content is on a main branch (squash and merge commits; read-only); `merged --apply` closes them; `done-check` passes such a ticket with `PASS (merged: ...)` |
| Dependencies | `depend <id> --on <id2>[,<id3>]`, `--remove` (a cycle is refused; an unknown id warns) |
| Pick work | `ready [--mine\|--all] [--parent <id>] [--json]`: status active, every dependency `done`, unclaimed, claimed by you or a stale claim; risk, mode, then oldest first |
| Claim | `claim <id>` before you start, `release <id>` when you stop; another developer's claim younger than 24 h (profile `tickets.claimStaleHours`) needs `--force --reason "..."` |

**What done-check requires.** A task: every criterion checked with evidence; every required tier PASSED by `verify --ticket` (`show <id> --field required_tiers`); the reviews the mode requires, latest verdict no-blocking (verifier PASS); no blocker; listed approvals; strict: the APPROVED plan line. Verify and reviews record a fingerprint of the scope's code; files under `paths.work`, `paths.decisions`, `paths.facts` and `paths.glossary`, and files outside the scope, do not count, so writing the ticket, a decision record or the glossary after a review keeps it valid. Changed code in the scope does not: re-verify and re-review. A spec or map is done when no child is open, with no blocker and its listed approvals.

- Statuses: active, blocked, awaiting-approval, verifying, done-pending, done, abandoned. Phases: intake, plan, implement, verify, deliver, learn, archive.
- Values are one line, repo-relative paths only, no secrets. The CLI refuses both.
- Only the lead writes the file; subagents read it. Keep `next_action` current before every pause: after a compaction it is the resume point.
- `kind`, `parent`, `depends_on`, `claimed_by`, `claimed_at` are written only while set. Only `done` satisfies a dependency (abandoned does not). Closing a ticket releases its claim. A claim is atomic inside one checkout; others see it after you commit and they pull.
- Setting or raising the mode adds the profile's `verify.modeTiers` and `tickets.requiredCriteria` (cumulative: strict also gets standard's). Lowering the mode is refused; lowering risk needs the owner's words (`--user-quote`). An agent's message is never approval.
- `validate --mine` checks only your tickets (skipped when `CI` is set); `validate --all` skips dot files and files matching the profile's `tickets.legacyGlob`.
- A change to the harness controls waits as a `harness-propose` proposal: record the id as a blocker and in `next_action`, so a resume asks the owner to apply it ([deliver](deliver.md#harness-controls)).
