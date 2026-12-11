# Developing the harness plugin

For anyone changing `plugins/harness` (or `plugins/harness-panel`). Python 3.9 standard library
only, no network in tests, and never print a secret or an env value.

Since 0.4.0 the parts only the plugin's maintainers use live in `dev/` at the repository root, so
developers who install the plugin do not download them: the unit tests (`dev/tests`), the eval cases
and the guardrail catalog (`dev/evals`) and `dev/bin/harness-guardrails`. `bin/harness-check` stays in the plugin: `verify --harness` runs it in
every project (`harness-check json|frontmatter`) and session-start and doctor name `harness-check layout`.

## Run the tests

Run only the test files that cover the files you changed: once on the old code (the new test must
fail) and once after the fix (it must pass). Don't re-run a file that passed unless a later change
touches what it covers; after a real failure, re-run only that test once after fixing. A
timing-flaky test is made deterministic, never retried. Run from `plugins/harness` (some tests call `bin/...` relative to it), with `HOME`
and the plugin data folder in a temp folder so nothing lands in your real home:

```
cd plugins/harness
T=$(mktemp -d) && mkdir -p "$T/home" "$T/data"
HOME="$T/home" CLAUDE_PLUGIN_DATA="$T/data" python3 -m unittest discover -s ../../dev/tests -p 'test_stats.py'
```

Add `-k StatusTests` for one class. The whole suite (`discover -s ../../dev/tests` with no `-p`; about
1,150 tests, 15 to 25 minutes) runs once per release, on the finished tree, not per change.
Do not add `-t .`: `dev/tests/` is not a package, so discovery stops with "Start directory is not
importable". Each test file finds the plugin as `../../plugins/harness` from its own folder and puts
`lib/` (and, where needed, `hooks/`) on `sys.path` itself.

`dev/tests/COVERAGE.md` maps each behaviour (the hard stops, the secret types, the ticket-state and
verify exit codes, fail open or closed per hook) to the test that covers it. A change that removes
a test updates that map.

## Run the evals

The plugin's own eval cases live in `dev/evals/cases/` (hooks, structure, ticket-state);
`harness-eval --plugin-cases` finds them there when it runs from this repository. Run them
against an empty temp repo with the default switches:

```
T=$(mktemp -d) && mkdir -p "$T/repo" "$T/cases" "$T/home" "$T/data"
git -C "$T/repo" init -q
HOME="$T/home" CLAUDE_PLUGIN_DATA="$T/data" HARNESS_SWITCHES=defaults \
  plugins/harness/bin/harness-eval --root "$T/repo" --cases "$T/cases" --plugin-cases --jobs 8 --quiet
```

Every case must PASS. A new guard rule gets at least one eval case and one test row.

## Run the guardrail regression

`dev/bin/harness-guardrails run` replays the guardrail catalog (`dev/evals/guardrails/catalog/`, inert
hook payloads in a throwaway sandbox repo, against `plugins/harness/hooks`; see
[GUARDRAILS.md](GUARDRAILS.md)) and compares each decision with `dev/evals/guardrails/baseline.json`. Exit 0 = no regression, 1 = a case got weaker (an
attack) or stricter (a benign look-alike), 2 = a catalog or sandbox error:

```
dev/bin/harness-guardrails run --jobs 8
```

The baseline records decisions only, not times or paths, and the run uses no OS-specific command
(python3 and git), so the same baseline holds on macOS and Linux. After a deliberate guard change,
rerun with `--update-baseline` (it also rewrites the matrix in `GUARDRAILS.md`) and commit both.

CI runs the unit tests and this regression in the `tests-harness` job of `.github/workflows/ci.yml`.

## Run the public-safety scan

From the repository root:

```
node scripts/public-safety-scan.mjs --release
```

It fails on private project or company names, absolute home paths, email addresses, IP addresses
and `.uk` / `.local` host names. Use neutral names in code, tests and docs: `example-app`,
"the legacy layout", `/tmp/...` paths, `example.com` addresses. Private build notes belong in the
consuming project's own repo, not here.

## Validate the manifests

```
claude plugin validate plugins/harness
claude plugin validate plugins/harness-panel
```

Then the size and context budgets: `plugins/harness/bin/harness-check sizes plugins/harness --no-session`
(0 over budget) and `plugins/harness/bin/harness-check context` (the description words of the
model-invoked skills and the agents, which load on every turn; exit 1 above 350).


## Release

`harness` and `harness-panel` are standalone plugins (`"metadata": {"standalone": true}` in each
`plugin.json`). Each keeps its own version, and `harness` keeps its own changelog (`harness-panel` has none yet).

1. Bump `version` by hand in the plugin's own `.claude-plugin/plugin.json` (patch for fixes and
   docs, minor for new behaviour). Bump `harness-panel` only when its shipped files change.
   Claude Code installs by version: a change without a bump reaches nobody.
2. Add the user-facing changes to [../CHANGELOG.md](../CHANGELOG.md) under the new version
   (panel changes go there too, marked `harness-panel`).
3. Run the tests, the evals, the guardrail regression, the scan and both validates above; CI runs
   the tests, the guardrail regression, the evals and the scan.
4. After the PR is merged, tag the release commit with the plugin's own tag,
   `harness--v<version>` (or `harness-panel--v<version>`): `claude plugin tag plugins/harness`
   creates it from the manifest.

Marketplace `autoUpdate` pulls the new version on each developer's next start. A profile's
`minVersion` makes the session-start banner tell anyone on an older copy to update.
