# Contributing

Thanks for helping. This repository holds two Claude Code plugins:

- `plugins/harness`: the harness (skills, agents, hooks, command-line tools). Python 3.9 standard library only.
- `plugins/harness-panel`: the control panel beside the chat (TypeScript).

The tests, the eval cases and the guardrail catalog live in `dev/`, so people who install the plugin do not download them.

## Before you start

- Open an issue first for anything bigger than a small fix, so we can agree on the shape.
- Bugs in the harness: `/harness:report` in Claude Code drafts a scrubbed `harness-bug` issue for you.
- Security problems: never in a public issue. See [SECURITY.md](SECURITY.md).

## Make a change

1. Fork the repository and create a branch.
2. Write the test first. It must fail on the old code and pass after your change. Tests live in `dev/tests` (unit tests) and `dev/evals` (eval cases and the guardrail catalog).
3. Keep the plugin dependency-free: the Python standard library only, no network in tests, and never print a secret or an env value.
4. Bump `version` in the plugin's `.claude-plugin/plugin.json` and add an entry to [plugins/harness/CHANGELOG.md](plugins/harness/CHANGELOG.md). Claude Code installs by version: a change without a bump reaches nobody.

## Run the checks

From `plugins/harness`, with `HOME` and the plugin data folder in a temp folder, so nothing lands in your real home:

```
T="$(mktemp -d)"; mkdir -p "$T/home" "$T/data"
HOME="$T/home" CLAUDE_PLUGIN_DATA="$T/data" python3 -m unittest discover -s ../../dev/tests
```

Run only the test files that cover what you changed while you work (`-p 'test_stats.py'`); CI runs them all.

From the repository root:

```
dev/bin/harness-guardrails run --jobs 4          # the guardrail catalog: 0 missed, 0 over-blocked
plugins/harness/bin/harness-eval --plugin-cases  # the eval cases
node scripts/public-safety-scan.mjs --release     # no home paths, emails, private names or IPs
claude plugin validate plugins/harness            # needs the claude CLI
claude plugin validate plugins/harness-panel
```

More detail, including the size and context budgets: [plugins/harness/docs/DEVELOPMENT.md](plugins/harness/docs/DEVELOPMENT.md).

## Pull requests

- One change per pull request, with a short description of what and why.
- Say which tests you added and paste the result of the checks above.
- Use neutral names in code, tests and docs: `example-app`, `example.com` addresses, `/tmp/...` paths. Never real people, companies, hosts or secrets.
- A maintainer reviews every pull request; CI must be green before it is merged.

## License

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE). Parts adapted from other projects keep their own notices: see [plugins/harness/NOTICE](plugins/harness/NOTICE).
