# Verification

## Required checks
The profile maps changed paths to tiers (`verify.tierRules`). `verify --harness|--app|--db --ticket <id>` (or `verify --tiers <t> --ticket <id>` for a tier the profile adds) runs one tier and records it in the ticket; `verify --ticket <id>` with no tier flag runs every required tier. done-check requires the declared tiers, the tier floor of the scope and the profile's `verify.modeTiers` for the mode (cumulative); `ticket-state show <id> --field required_tiers` prints them. Results merge while the code is unchanged; a code edit replaces them. `verify --list` shows the checks.

| Result | Meaning |
|---|---|
| PASS | It ran and the output shows success: cite command and output |
| FAIL | It ran and failed, or the evidence contradicts the claim |
| PARTIAL | Part proven; name the missing part |
| NOT AVAILABLE | It could not run (missing tool, needs a deploy). Exit 3. Never a pass |
| NOT APPLICABLE | One-line reason |

A check that did not run is unknown, never a pass. Prove the changed path actually ran (a log line, a row, a replay); reading code is not proof.

**Fail first.** For a defect or new behaviour, once its failing-first test exists, `verify --fail-first --ticket <id>` records that it fails on the base (`FAIL-FIRST:` evidence; exit 1 means it passes there and proves nothing). `--tests <paths>` when its pick of test files is wrong.

**A tier with no checks** is INCOMPLETE (exit 3), not a pass: never drop the tier or tick a criterion on it. Configure it in the profile (`verify.tiers.<tier>`: a list of `{name, cmd, timeout}`), which is a harness control file and needs the owner's OK; if the owner chooses not to, record that as a blocker in their words.

**Red on the main branch.** If a required tier fails only because it already fails on the main branch: `verify --baseline --<tier>` once, then `verify --ticket <id>` again. `BASELINE <tier>: matches` lets done-check accept it while the base ref stays there; `new` or `scope` means the change caused or touches the failure: fix it. A waiver is the owner's alone: `ticket-state approve <id> waive-<tier> --user-quote "<owner's words>" --reason "<why>"`, for that verify run only; never waive for yourself.

**The diff base.** `{changed}` in a check means the files changed since the merge-base with `verify.baseRef` (else `origin/<main>`; a stacked branch can name its parent through `verify.branchBaseKey`). Checks get `HARNESS_VERIFY_BASE` and `HARNESS_VERIFY_BASE_REF` in their environment. A base that does not resolve makes the run INCOMPLETE with the fix on the `verify/base` line.

**Scoped fallback.** A slow whole-project check may carry `scopedCommand` (over `{changed}`); its run is recorded SCOPED, and done-check refuses it as not a full pass unless every scoped check of the tier sets `scopedAcceptable: true`. Say a scoped pass covers the changed files only.

**Ticket state during a run.** `verify --ticket` fingerprints the scope before and after the run (`ticket-state fingerprint`). The fingerprint excludes `<paths.work>/**` (ticket files) and the profile's `paths.decisions`, `paths.facts` and `paths.glossary`, so `ticket-state append` or a decision record written during a long run does not invalidate it. A project check that takes its own whole-tree hash before and after must exclude the ticket folder too, or every ticket write turns it INCOMPLETE.

**Checks in containers.** A check that runs docker names its container `<verify.containerPrefix><check>-<pid>` and runs `docker stop <name>` on SIGTERM, SIGINT or SIGHUP. If a verify run is killed, tell the owner its containers may still be running and give them `harness-doctor`'s docker line, or `docker ps --filter "name=^<prefix>"` and `docker stop <name>`.

## Test runs
Run only the tests that cover the files you changed: once on the old code (it must fail) and once after the fix (it must pass). Don't re-run a test that passed unless a later change touches what it covers; after a real failure, re-run only that test once after fixing. A timing-flaky test is made deterministic, never retried; a `FLAKY` line from verify names a test to fix, not a pass to rely on. Workers never run the full suite or the full verify gate; the lead runs the final verify once, on the finished tree. A tier whose check takes `{changed}` already scopes itself to the changed files: use it rather than a whole-repo run.

## Regression
The unit passing is not the workflow working. Before review, run or inspect every caller and sibling surface the change can reach, walk the end-to-end path the user takes (from the app's navigation, never a typed URL) in the test account or locally, and re-run the reproduction. `rg` every removed or renamed symbol. Record one line, which ticks the regression criterion: `append <id> evidence "REGRESSION: <flows run> PASS; <flows inspected> statically; not checked: <flow, why>"`.
