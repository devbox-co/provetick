# Delivery

<!-- adapted from mattpocock/skills@de544d8 skills/engineering/pr/SKILL.md (PR body shape), MIT; see NOTICE. Its Summary menu of visuals comes from Dex Horthy's show-me skill (github.com/humanlayer/humanlayer), credited upstream in pr/CREDITS.md -->

Preconditions: `ticket-state done-check <id>` exits 0, and the mode's reviews are recorded on the current code.

## Free
Branch `fix/<id>-<topic>` or `feat/<id>-<topic>`; commit; push the feature branch; open a **draft** PR. A human merges on green CI.

## Gather
1. `git fetch`; `git status --short`; `git diff --stat` against the merge base with `origin/<main>`.
2. Sort the files: **production** (code, migrations, config), **tests**, **scratch** (notes, helper scripts, `.env*`, screenshots, exports). Stage only this ticket's production and test paths, never `git add -A`, never scratch or env files. `secret-scan --staged` exits 0 before the commit.
3. Anything a fresh environment needs (tables, grants, policies, functions) is in a migration file, not a bare query. If one migration depends on another, or a function on a migration, say what breaks if it ships alone.
4. Behaviour changes: anything that now refuses or hides what it used to accept or show, with proof it used to.
5. Stale evidence: the committed ticket's `verify_head` against the PR head. Only paperwork may change after it: `git diff --name-only <verify_head> HEAD -- ':(exclude)<paths.work>' ':(exclude)<paths.decisions>' ':(exclude)<paths.facts>' ':(exclude)<paths.glossary>' <scope paths>` lists nothing (excludes first: some git versions print nothing when an exclude follows a single path; leave out the exclude of a path the profile does not set). Otherwise re-run `verify --ticket <id>` (commit the record), or record why not (`append <id> evidence "verify not re-run after <sha>: <reason>"`) and put it under Not verified. `harness-gh pr create|edit` prints its own form of this check as a warning; it never blocks.

Commit message: one line, imperative, under 72 characters, with the ticket id.

## PR body
If the repo has a PR template (`.github/pull_request_template.md` or `.github/PULL_REQUEST_TEMPLATE/`), keep its headings and fill them with the sections below. Skip preambles; keep prose brief; use the glossary's words.

```markdown
## Summary

<the smallest visual that makes the change clear>

## Evidence

- **Before:** <failing test run, output or screenshot>
  **After:** <passing test run, output or screenshot>

## Merge Danger

**Door:** <one-way or two-way>
**Blast Radius:** <one word>, <what could break if it is wrong>

## Deploy and rollback

- **Deploy:** <what publishes, in order, from the facts file's deploy tooling; "order matters" when it does>
- **Rollback:** <revert the commit, or the steps; what it cannot restore (data written after deploy)>
- **Check after deploy:** <one action under a minute, or SELECT-only SQL on confirmed columns>

## Review

<each round: reviewer, verdict, how each finding was fixed or answered>

<evidence footer>
```

**Summary.** Pick the smallest view that makes the key point: pseudocode for logic, a call tree for control flow, a component tree for UI, a shallow file tree for a refactor, Mermaid for interaction or data flow, or a `diff` block shaped like the topic (a tree, a call stack, a state change) when the point is what changed in an existing shape. Usually one, rarely more. Keep only the calls, files and boundaries the point needs.

**Evidence.** A screenshot when the change is visual and the environment allows it; otherwise the exact test that fails before and passes after, or command output. The ticket's REPRODUCED and FAIL-FIRST lines are the before.

**Merge Danger.** A two-way door is cheap to walk back (a revert restores everything); a one-way door is not (a migration that drops or rewrites data, a send, a deleted resource, a published contract). Blast radius: everything the change can touch, such as consumers, other tenants, layout, mobile.

**Behaviour changes to announce** go under Summary, one line each.

## Evidence footer
The last block of every PR body. A reviewer sees the proof at a glance and a script can parse it. Fill every line from `ticket-state show <id>` and `git rev-parse HEAD`; one `Key: value` per line, keys exactly as here, in this order; repeat `AC` and `Reviewer` once per item; a field with nothing is `none`, never left out.
```
<!-- harness-evidence v1 -->
Ticket: T-<n>
Mode: lean | standard | strict (risk <level>)
Commit: <full SHA the checks ran on>
AC: AC1 PASS - <evidence: command + exit code, path:symbol, query + rows>
Verify: <tier> PASS - verify --<tier> --ticket T-<n> exit 0
Reviewer: <code-reviewer | verifier | security-reviewer> <verdict> round <n>
Risks: <one line, or none>
Rollback: <revert the commit, or the steps; what it cannot restore>
Not verified: <list, or none>
<!-- /harness-evidence -->
```
Work with no ticket: `Ticket: none (issues #N)`, `Mode: none`, and the AC and Verify lines from the PR's own test evidence. No AC without evidence, no tier that did not run marked PASS (it is NOT AVAILABLE), no secret or customer data; never invent a line the ticket does not hold.

## Open the PR
Write the body to a file; `secret-scan --paths <body file>` exits 0; then `harness-gh pr create --draft --base <main> --title <title> --body-file <body file>`. Later changes: `harness-gh pr edit <n> --title <title> --body-file <body file>`; `harness-gh pr view <n>` prints the state, URL and head. Outside a sandbox plain `gh pr create` / `gh pr edit` with the same flags is the same call. Inside the sandbox, harness-gh sends that same call once through the GitHub REST API (token never shown) when gh was blocked before it sent anything. It never retries after a timeout or any other failure, so a PR is never opened twice: check `harness-gh pr view` first.

## Never without the owner's explicit word
Merge to a main branch (`profile.mainBranches`; no `--auto`, no `--admin`), force-push or history rewrite, deploy, apply a migration, delete branches, change remote services. Merge is not deploy: report "deployed" or "live" only after the owner confirms. Review comments become new acceptance criteria and re-enter the loop.

## Harness controls
Agents cannot write the project's `.claude/settings*.json`, `.claude/switches*.json`, `.claude/harness-profile.json` or `.claude/skills/**` (the sandbox and the self_protect guard). When the ticket needs such a change, do not ask the owner to edit the file by hand:
1. Write the whole new file to the scratch folder (or a unified diff), then `harness-propose propose <file> --new <scratch file> --reason "<one line: why>"` (or `--diff <patch>`). It never touches the target and prints the diff and an id.
2. Tell the owner the id and the reason, and record it: `ticket-state append <id> blocker "proposal P-... waits for the owner's apply"`.
3. The owner runs `harness-propose apply <P-id>` in their own terminal. Never run `apply` yourself and never call `harness_lib.proposals` to apply: the guards deny both to every agent, and it refuses without a real terminal.
4. A stale proposal (the file changed first) is proposed again. `harness-propose list` shows what is pending; `drop <P-id>` cancels one.

## Git hooks
`git commit --no-verify` is allowed in one case only: harness-doctor's `git-hooks` line reports that a repo hook runs a command this project blocks. Record the doctor line, the hook and the check the hook would have run (run it yourself through verify). Any other failing hook is a failure to fix, not to skip.

## After the merge
Once the owner has merged the PR, `harness-worktrees prune` removes the ticket's finished worktrees (merged or pushed, clean; it asks first, `--yes` in an agent; branches are kept). Leave a worktree that has uncommitted work and say so.
