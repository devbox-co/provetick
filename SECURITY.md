# Security policy

## Report a vulnerability

Please report security problems **privately**. Do not open a public issue, pull request or discussion.

1. Go to the repository's **Security** tab and choose **Report a vulnerability**. This opens a private GitHub security advisory that only the maintainers can see.
2. Include:
   - what an attacker can do, in one or two sentences;
   - the harness version (`/harness:doctor` prints it) or the commit;
   - exact steps or a small proof of concept (a repo layout, a profile, a command);
   - what you expected the guard, gate or check to do.
3. Do not include real secrets or personal data. Use fake values.

We will acknowledge your report, keep you informed while we work on a fix, and credit you in the advisory unless you ask us not to. Please give us a reasonable time to fix the problem before you disclose it.

## Supported versions

| Version | Supported |
|---|---|
| harness 0.4.x, harness-panel 0.1.x (latest) | yes |
| anything older | no |

The harness is pre-1.0. Fixes land on the latest release only.

## In scope

- A way for an agent or a repo to get past a harness guard hook (`guard-bash`, `guard-files`, `egress-guard`, `detect-secrets`, `prompt-secrets`, `completion-gate`) in a case the hook is meant to cover. The cases are listed in [plugins/harness/docs/GUARDRAILS.md](plugins/harness/docs/GUARDRAILS.md).
- A way to close a ticket through the completion gate without the evidence it requires.
- A way for a repo or an agent to change the harness's own controls (switches, profile guards, hooks) without the person's approval.
- A secret or personal data leaving the machine through `harness-report` or `harness-learn` despite the scan, or any report, issue or lesson posted without the consent the docs describe.
- A regex in the harness that a crafted input can make slow enough to time out a hook.

## Out of scope

- The known limits listed in [plugins/harness/docs/SAFETY.md](plugins/harness/docs/SAFETY.md), such as hooks failing open when they crash or time out. A cheap way to widen one of these is still welcome as a report.
- Attacks that need the person to approve a permission prompt after reading what it shows.
- Problems in Claude Code itself: report those to Anthropic.

## How the harness handles security

What the guards are (a seatbelt, not a lock) and what they do not catch: [plugins/harness/docs/SAFETY.md](plugins/harness/docs/SAFETY.md). The guardrail catalog and its regression run: [plugins/harness/docs/GUARDRAILS.md](plugins/harness/docs/GUARDRAILS.md).
