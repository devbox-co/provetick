# Reporting: problems, feedback and lessons

Who this is for: everyone using the harness. You run one thing, `/harness:report`, and Claude does the rest. Nothing leaves your machine until you agree.

## In this build: usage stats are off

The harness can send an encrypted daily stats report to a maintainer who holds the private key. This public build ships no such key, so **the stats report is off**: nothing is encrypted or sent, and `harness-report send` only prints what it would contain (a dry run). Your counts stay in the plugin data folder on your machine; `harness-report show` shows them to you.

What can still leave your machine, only after you agree: crash issues, feedback and problem reports, as public issues on [devbox-co/provetick](https://github.com/devbox-co/provetick/issues).

## At a glance

| What | When | Where it lands | What is in it | Never in it |
|---|---|---|---|---|
| **Crash issues** | At the next session start after a new harness crash (at most once an hour), only with consent | A public `harness-bug` issue (or a "+1 seen again" comment on an existing one) | Component, error class, plugin, python, Claude Code and OS versions, hook event and tool, rule and the decision the hook took, how long the hook ran, the plugin's own traceback lines | Paths outside the plugin, prompts, code, command text, project data |
| **Feedback** | Queued by Claude at the end of a ticket or through `/harness:report`; posted at the next daily run (at most 5 a run), only with consent | A public `harness-feedback` issue labelled `kind:<kind>` (or "+1 seen again") | A short, generic write-up: a lesson true in any repo, a gap in a harness skill or doc, a guard that blocked wrongly, a confusing message, an idea | Project, product, client or person names, paths, customer data, secrets |
| **Problem report** (a bug with a repro) | On request (`/harness:report`); posted only after your yes to the draft | A public `harness-bug` issue: What happened / Steps to reproduce / Expected / Actual | What Claude wrote from the session, scrubbed, shown to you first | Secrets, paths, emails, names, customer data |
| **Shared lessons** | When you choose `harness-learn add --scope shared` | Queued as feedback (`kind:lesson`), posted like feedback, only with consent. `harness-learn` also prints a `gh issue create` line: it posts only if you run it yourself | The lesson's cleaned text | `<private>...</private>` blocks, secrets, paths |
| **Project-only** lessons, docs and scripts | At ticket close | Your project's own repo | Whatever the project keeps | Nothing about them leaves the repo |

Every issue is public: anyone can read it, and GitHub shows your account as the poster.

## Consent: one yes

One consent covers crash issues and queued feedback (and the stats report, in a build that ships a key). Claude cannot agree for you: run this in a terminal (VS Code: Ctrl+` opens one); in the terminal version of Claude Code you can also type `! harness-report consent --yes` at the prompt:

```
H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-report" consent --yes
```

It needs a real terminal and shows a random 4-character code that you type back. Claude is instructed never to give consent; the terminal check and the code are a speed bump against consent given by accident, not a hard lock.

Withdraw at any time: `harness-report consent --revoke`. `harness-report status` prints one line (consent, last sent, key; `key missing` means the stats report is off). To stop even the local recording and the queue posting, set the switch `stats` to `off` in `.claude/switches.local.json`.

## Feedback Claude files for you

At the end of a ticket, `/harness:retro` asks what is worth keeping. If something is useful beyond your project, Claude writes it generically and queues it. You see one line:

> queued harness feedback: <title> - say "don't send" to drop it

Say "don't send" and Claude drops it (`harness-report feedback --drop <id>`). `harness-report feedback --list` shows the queue, and any item the privacy check refused just before posting (kept, never posted or retried). The queue posts only with consent, after the privacy check runs again. A draft that contains a word from your project's `feedback.denyWords` (company, product, client names) is refused.

## Reporting a problem

1. Run `/harness:report` and describe it in your own words.
2. Claude writes the repro from the session: title, numbered steps, expected, actual. It scrubs it and shows you the draft.
3. The tool adds an "Environment" block: plugin, python, OS and Claude Code versions and the fingerprints of recent crashes (versions and hex ids only).
4. Only after you say yes to that draft is a `harness-bug` issue filed. Duplicates are merged by title fingerprint. A problem report needs your yes to that one draft.

## What happens next

The maintainers read the open `harness-bug` and `harness-feedback` issues, reproduce the top ones, fix the plugin with a regression test and release a new version. With auto-update on, the fix reaches you at your next session.

## Privacy notes

- Crash issues, feedback and problem reports are public, with you shown as the poster. Claude writes them generically, and the tool refuses a secret or a `feedback.denyWords` word and removes paths, emails, IP addresses and URL credentials.
- Never sent: prompts, code, command text, file paths, customer data, secret values.
