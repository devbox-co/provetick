<p align="center">
  <img src="docs/img/hero.svg" width="880" alt="provetick: a ticket goes in, and a failing test, a verified fix, an independent review and a draft pull request come out, while a guard stops a force-push on the way.">
</p>

# provetick

**A harness for Claude Code that makes the agent ask first, test first, prove its work, and stop before anything it cannot undo.**

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Claude Code plugin](https://img.shields.io/badge/Claude%20Code-plugin-d97757.svg)](#install-baby-steps)
[![Version](https://img.shields.io/badge/harness-0.4.0-blue.svg)](plugins/harness/CHANGELOG.md)

provetick is a plugin called `harness`. You paste a ticket. A short router sends it to the right skill: a bug gets diagnosed, a feature gets grilled and built test-first. Then the work is verified, reviewed by agents that did not write it, and handed over as a draft pull request with evidence.

Guards only stop what cannot be undone. Everything routine runs without a prompt.

## Contents

- [What is it, in plain words?](#what-is-it-in-plain-words)
- [See it working](#see-it-working)
- [Install, baby steps](#install-baby-steps)
- [Why it exists](#why-it-exists)
- [Value and cost](#value-and-cost)
- [Safety](#safety)
- [Skills and agents](#skills-and-agents)
- [Troubleshooting](#troubleshooting)
- [Limits](#limits)
- [Contributing](#contributing)
- [Credits](#credits)
- [License](#license)

## What is it, in plain words?

Picture a senior engineer sitting next to the agent.

- Before it writes code, they ask: "What exactly do you want? What happens when the list is empty?"
- For a bug they say: "Show me it failing first."
- When the agent says "done", they say: "Show me the proof." Then they look at the diff with fresh eyes.
- When the agent reaches for `git push --force`, a deploy or a refund, they put a hand on its arm.
- For everything else they stay quiet and let it work.

provetick is that person, written down as skills, agents and hooks.

**What you get**

- One entry point, `/harness:ticket`, that picks the right method for the job.
- Failing test first, then the fix, then proof the test passes.
- A "done" gate: the ticket cannot close until each acceptance criterion has evidence.
- Two read-only reviewers that check the diff cold (Standards and Spec), plus a security reviewer on risky paths.
- Guards that deny or ask only for irreversible actions.
- Secret scanning on prompts, writes, commits and outgoing requests. It names the kind of secret, never the value.
- Ticket state in plain files, so work survives a restart or a compaction.

**What you don't get**

- A lock. The guards are a seatbelt that reads commands as text. Keep branch protection on. See [Safety](#safety).
- A replacement for your judgment. A human merges.
- Magic. It adds steps, and steps cost tokens. See [Value and cost](#value-and-cost).

## See it working

<p align="center">
  <img src="docs/img/terminal.svg" width="880" alt="Animated terminal replay of a real run: /harness:ticket reproduces a rounding bug with a failing command and a failing test, fixes it, verify passes, review passes, done-check passes and the fix is committed; then the guard allows routine commands and stops a force push and a secret read.">
</p>

An illustration of a typical session, not a recording of one.

A real ticket, start to draft PR:

<p align="center">
  <img src="docs/img/ticket.gif" width="760" alt="Animated terminal replay of a real run: a rounding bug becomes a failing test, a one-line fix, a passing verify run, a passing review and done-check, and a commit.">
</p>

A guard doing its one job. The routine command runs. The force-push is denied:

<p align="center">
  <img src="docs/img/guard.gif" width="760" alt="Animated terminal with real guard decisions: a force push to main is denied, a feature-branch push is allowed, reading .env is denied, rm -rf node_modules is allowed, and a DELETE without WHERE asks you first.">
</p>

The flow behind `/harness:ticket`:

```mermaid
flowchart LR
  T["/harness:ticket<br/>resume or create"] -->|"bug"| DB["diagnosing-bugs<br/>red command first"]
  T -->|"feature"| G["grilling<br/>+ domain-modeling"]
  G -->|"small"| TD["tdd<br/>red, then green"]
  G -->|"large: you type"| SP["/to-spec, /to-tickets,<br/>/implement"]
  DB --> V["verify"]
  TD --> V
  SP --> V
  V --> RV["review<br/>Standards + Spec"] --> DC["done-check"] --> D["draft PR"] -.-> RE["/retro<br/>(optional)"]
```

The skills say how to do each step. The hooks, `verify` and `done-check` prove it was done.

<p align="center">
  <img src="docs/img/flow.svg" width="820" alt="The same flow as a picture: router, then diagnose or grill, then test-first build, then verify, review, done-check, draft pull request and retro.">
</p>

## Install, baby steps

Works in the Claude Code CLI and in the VS Code extension. Both share the same plugins.

**What you need**

| Need | Check with | You should see |
|---|---|---|
| Claude Code, recent version | `claude --version` | a version number. Update with `claude update` if the next step fails |
| git | `git --version` | a version number |
| GitHub CLI, logged in | `gh auth status` | "Logged in to github.com" |
| python3 | `python3 --version` | 3.9 or newer |

No `gh` login yet? Run `gh auth login` and follow the browser prompt. Then run `gh auth setup-git` once.

### Step 1. Add the marketplace

In a terminal (VS Code: Ctrl+` opens one):

```bash
claude plugin marketplace add devbox-co/provetick
```

You should see: `Successfully added marketplace: provetick-marketplace`.

### Step 2. Install the plugin

```bash
claude plugin install harness@provetick-marketplace --scope project
```

You should see: `Successfully installed plugin: harness@provetick-marketplace (scope: project)`. `--scope project` turns it on for the current repo only. Run it from inside that repo.

Optional side pane: `claude plugin install harness-panel@provetick-marketplace --scope project`.

### Step 3. Reload

- Terminal: type `/reload-plugins`, or restart Claude Code.
- VS Code: Command Palette (Cmd+Shift+P, or Ctrl+Shift+P), then **Developer: Reload Window**.

You should see: typing `/harness:` in the prompt lists the skills. Until you reload, they do not show up, and that looks like a broken install.

### Step 4. Set up (once per developer)

Type this in Claude Code:

```
/harness:setup
```

It shows a checklist. With your OK it does every step that needs no human. It hands you only the steps that must be yours, such as turning on auto mode in your own settings. It never writes your settings for you and never gives consent for you.

You should see: a checklist where each step is marked DONE, ALREADY, WILL DO, NEEDS YOU or SKIPPED. Only the NEEDS YOU lines are yours.

### Step 5. Check it

```
/harness:doctor
```

Read-only, and quick. You should see: each check marked ✓ (fine), ⚠ (works, worth fixing) or ✗ (the harness is not protecting you), with the exact fix to type under every ⚠ and ✗. It also shows the installed version.

A new repo also wants `harness-init` once. It writes a small profile the whole team can commit. Dry run first, then `--write`. Details: [plugins/harness/docs/SETUP.md](plugins/harness/docs/SETUP.md).

### First ticket

```
/harness:ticket the export button downloads an empty file
```

<details>
<summary><strong>For a whole team</strong></summary>

Commit this to the repo's `.claude/settings.json`. Every teammate is offered the plugin and stays current.

```json
{
  "extraKnownMarketplaces": {
    "provetick-marketplace": {
      "source": { "source": "github", "repo": "devbox-co/provetick" },
      "autoUpdate": true
    }
  },
  "enabledPlugins": { "harness@provetick-marketplace": true }
}
```

A company admin can force it on every laptop with managed settings: [plugins/harness/docs/ADMIN.md](plugins/harness/docs/ADMIN.md).

</details>

<details>
<summary><strong>Update</strong></summary>

```bash
claude plugin marketplace update provetick-marketplace
claude plugin update harness@provetick-marketplace --scope project
```

Then reload as in step 3. An update applies only after a restart. With `"autoUpdate": true` above, the new version arrives on its own at the next start.

</details>

<details>
<summary><strong>Uninstall</strong></summary>

```bash
claude plugin uninstall harness@provetick-marketplace --scope project
```

Add `--keep-data` to keep the plugin's data folder (your local logs and stats).

</details>

## Why it exists

These are the ways coding agents fail in practice. Each skill below is a fix for one.

### 1. "The agent didn't do what I wanted"

> "The hardest single part of building a software system is deciding precisely what to build." — Fred Brooks, *No Silver Bullet*

**The problem.** You gave one sentence. The agent filled every gap with a guess and built the wrong thing, fast.

**The fix.** [`grilling`](plugins/harness/skills/grilling/SKILL.md) interviews you, one decision at a time, until no assumption is left. [`domain-modeling`](plugins/harness/skills/domain-modeling/SKILL.md) writes the settled terms down, so the agent and you use the same words. When talk cannot settle a question, [`prototype`](plugins/harness/skills/prototype/SKILL.md) builds a throwaway.

### 2. "The code doesn't work" and the agent guesses

> "Don't assume it. Prove it." — Hunt and Thomas, *The Pragmatic Programmer*

**The problem.** The agent reads a stack trace, invents a theory, edits three files and says it is fixed. Nothing ever failed on purpose, so nothing proves the fix.

**The fix.** [`diagnosing-bugs`](plugins/harness/skills/diagnosing-bugs/SKILL.md): no theory until a command fails on the bug. Then hypotheses, one at a time. [`tdd`](plugins/harness/skills/tdd/SKILL.md): a test goes red first, then green. Every ticket carries a regression criterion: failing before, passing after.

### 3. "Done" that isn't

> "Program testing can be used to show the presence of bugs, but never to show their absence." — Edsger Dijkstra

**The problem.** The author grades their own work. "Done" means "I stopped".

**The fix.** Three gates. `verify` runs the project's checks. [`review`](plugins/harness/skills/review/SKILL.md) sends two read-only agents at the diff cold: Standards and Spec (security too on risky paths). `done-check` refuses to close the ticket until every acceptance criterion has evidence, and a Stop hook holds the session until it does. Reports are kept apart, never merged or re-ranked.

### 4. Prompt fatigue, and one dangerous command

> "...users routinely and automatically apply the protection mechanisms correctly." — Saltzer and Schroeder, *The Protection of Information in Computer Systems* (on psychological acceptability)

**The problem.** Ask for everything and you click "yes" without reading. Ask for nothing and one command ends the week.

**The fix.** The guards stay silent on routine work. They ask or deny only for the irreversible: force-push, push to main, deploy, production write, real send, money, deleting data, a leaked secret, the harness's own controls. A prompt then means something. More in [Safety](#safety).

### 5. The ball of mud

> "A BIG BALL OF MUD is a haphazardly structured, sprawling, sloppy, duct-tape-and-baling-wire, spaghetti-code jungle." — Foote and Yoder, *Big Ball of Mud*

**The problem.** Each agent change is locally fine. Ten of them later nobody can find where anything lives, and the agent cannot either.

**The fix.** [`codebase-design`](plugins/harness/skills/codebase-design/SKILL.md) gives a shared vocabulary for deep modules and where the seams go. [`/harness:architecture`](plugins/harness/skills/architecture/SKILL.md) scans the codebase for deepening opportunities and shows them as a visual report. It never edits code.

## Value and cost

**Plain Claude Code against Claude Code with provetick**

| | Plain | With provetick |
|---|---|---|
| Unclear request | Agent guesses | Grilled until clear |
| Bug fix | Theory, then edit | Red command first, then fix, then the same test green |
| "Done" | The agent's word | Evidence per criterion, checked by `done-check` |
| Review | Author reviews self | Two cold read-only reviewers |
| Dangerous command | Your attention | Hook asks or denies |
| Secrets | Your attention | Scanned in prompts, writes, commits and outgoing requests |
| Work across a restart | Lost with the context | Ticket file resumes it |
| Cost per ticket | Lowest | Higher: extra verify and review runs |

**The numbers we measured**

| Claim | Number | Source |
|---|---|---|
| Context loaded on every turn | 832 words (0.3) down to 347 (0.4) | `harness-check context`, [CHANGELOG](plugins/harness/CHANGELOG.md) 0.4.0 |
| Guard test suite | 1114 cases: 806 attacks (795 caught, 0 missed, 11 documented gaps), 308 benign (0 over-blocked) | [GUARDRAILS.md](plugins/harness/docs/GUARDRAILS.md) |
| Prompt fatigue | Measured on our own team's machines: 336 hook asks over 3 days, about 95% routine. The 0.3.1 decision policy cut them | our own logs, not published |
| Opus supervisor | Removed after 26 runs on its first day, with 0 send-backs. Its job moved into the Spec review | CHANGELOG 0.4.0 |
| Models | Sonnet for the worker and the reviewers, Haiku for the scout, Opus for a second opinion on the hardest problems | `agents/*.md` |

**The A/B trial, honestly.** On our own team's machines, we ran one bug fix on 0.3.1 and on 0.4.0. Cost: $1.25 against $1.49. Both scored 10 of 10 on a hidden grader, both with 0 permission prompts, and 0.4.0 wrote stronger tests. These are single runs, within noise. Read them as "nothing broke and nothing got much worse", not as a benchmark.

**The cost, plainly.** The harness adds work: a verify run, two review agents, a done-check. That costs tokens and minutes on every ticket. What it buys is fewer wrong "done"s and fewer surprises in review. If a task is a one-line typo, the light path keeps the overhead small. We did not measure the saving in your team's review time, so we do not claim one.

## Safety

| Class | Examples | What happens |
|---|---|---|
| Free | read files, edit in the repo, run tests, commit, push a feature branch, open a draft PR | no prompt |
| Asked | push or merge to a main branch, deploy, production write, real send, moving money, destructive SQL, force-push, history rewrite, edits to the harness's own controls, approving your own plan | you are asked. A subagent is denied |
| Denied | reading or leaking a secret, `harness-propose apply` (applying a change to the harness's own files is your step, in your own terminal) | always blocked, main session and subagent |

- **Secrets.** Scanned in prompts, file writes, commits and outgoing requests. The message names the kind, never the value.
- **Reporting is opt-in.** In this public build, usage stats are off. Crash and feedback issues and queued shared lessons are sent only after you consent, to [devbox-co/provetick issues](https://github.com/devbox-co/provetick/issues). (`harness-learn` also prints a `gh issue create` line for a shared lesson; it posts only if you run it yourself.) `/harness:report` files a problem report only after you say yes to the scrubbed draft it shows you.
- **Sandbox.** Claude Code's own sandbox is a good second layer. `harness-setup` prints recommended settings and the trade-offs.
- **Seatbelt, not a lock.** A guard reads text. A program the agent writes itself can get past a text check. Protect your main branch on the server, require reviews, and keep production credentials out of reach. Full detail: [plugins/harness/docs/SAFETY.md](plugins/harness/docs/SAFETY.md) and [GUARDRAILS.md](plugins/harness/docs/GUARDRAILS.md).

Report a vulnerability: [SECURITY.md](SECURITY.md).

## Skills and agents

Model-invoked skills load a short description every turn, and Claude uses them when your request fits. User-invoked skills cost nothing per turn. You type them.

**Model-invoked**

| Skill | One line |
|---|---|
| [`ticket`](plugins/harness/skills/ticket/SKILL.md) | The default route for a bug, feature or support ticket |
| [`grilling`](plugins/harness/skills/grilling/SKILL.md) | Interview until no assumption is left |
| [`diagnosing-bugs`](plugins/harness/skills/diagnosing-bugs/SKILL.md) | Red command first, then hypotheses |
| [`tdd`](plugins/harness/skills/tdd/SKILL.md) | Red, green, refactor |
| [`review`](plugins/harness/skills/review/SKILL.md) | Two-axis cold review of a branch |
| [`domain-modeling`](plugins/harness/skills/domain-modeling/SKILL.md) | Glossary and decision records |
| [`codebase-design`](plugins/harness/skills/codebase-design/SKILL.md) | Deep-module vocabulary |
| [`prototype`](plugins/harness/skills/prototype/SKILL.md) | A throwaway to answer a design question |
| [`wizard`](plugins/harness/skills/wizard/SKILL.md) | A bash wizard for steps only a human can do |
| [`writing-for-agents`](plugins/harness/skills/writing-for-agents/SKILL.md) | Writing skills, AGENTS.md and CLAUDE.md |

**User-invoked** (type them)

| Command | One line |
|---|---|
| [`/harness:setup`](plugins/harness/skills/setup/SKILL.md) | First-time setup |
| [`/harness:doctor`](plugins/harness/skills/doctor/SKILL.md) | Read-only health check |
| [`/harness:report`](plugins/harness/skills/report/SKILL.md) | Stats, problems and feedback, with consent |
| [`/harness:to-spec`](plugins/harness/skills/to-spec/SKILL.md) | Turn the conversation into a spec ticket |
| [`/harness:to-tickets`](plugins/harness/skills/to-tickets/SKILL.md) | Break a spec into thin tickets with dependencies |
| [`/harness:implement`](plugins/harness/skills/implement/SKILL.md) | Build one ticket, or a spec as parallel workers |
| [`/harness:architecture`](plugins/harness/skills/architecture/SKILL.md) | Find deepening opportunities. Edits nothing |
| [`/harness:retro`](plugins/harness/skills/retro/SKILL.md) | Turn a session's lessons into saved lessons and checks |
| [`/harness:wayfinder`](plugins/harness/skills/wayfinder/SKILL.md) | Plan multi-week work as a map of decisions |
| [`/harness:handoff`](plugins/harness/skills/handoff/SKILL.md) | Compact a conversation for the next agent |
| [`/harness:to-questionnaire`](plugins/harness/skills/to-questionnaire/SKILL.md) | Turn an open decision into a questionnaire |
| [`/harness:wait-what`](plugins/harness/skills/wait-what/SKILL.md) | "That did not land: re-pitch it" |

**Agents** (read-only except the worker)

| Agent | Model | Job |
|---|---|---|
| [`code-reviewer`](plugins/harness/agents/code-reviewer.md) | Sonnet | Standards axis: provable bugs, security, repo standards |
| [`verifier`](plugins/harness/agents/verifier.md) | Sonnet | Spec axis: tests the acceptance criteria cold |
| [`security-reviewer`](plugins/harness/agents/security-reviewer.md) | Sonnet | Auth, input, secrets, payments, sends |
| [`worker`](plugins/harness/agents/worker.md) | Sonnet | One bounded step on owned files, test first. Never commits |
| [`scout`](plugins/harness/agents/scout.md) | Haiku | "Where is X?" with file and line evidence |
| [`escalate`](plugins/harness/agents/escalate.md) | Opus | Second opinion on the hardest problems and strict plans |

## Troubleshooting

| Symptom | Fix |
|---|---|
| Plugin not found, or the marketplace is missing | Run step 1 again. Check the spelling: `devbox-co/provetick`, then `harness@provetick-marketplace`. `claude plugin marketplace list` shows what is registered |
| `/harness:` shows nothing | Reload (step 3). Then run `/harness:doctor` |
| `gh` is not logged in, or an update cannot download | `gh auth login`, then `gh auth setup-git` |
| `gh` fails inside Claude Code on macOS | Its sandbox cannot read the keychain. `/harness:doctor` says so and the harness falls back to the GitHub REST API where it can. Plugin docs: [SETUP.md](plugins/harness/docs/SETUP.md#sandboxed-sessions-on-macos) |
| A guard blocked something it should not have | Run `/harness:report`. It drafts a scrubbed issue and sends nothing until you say yes. To turn a guard down for yourself only, use `.claude/switches.local.json` |
| Which version do I have? Is the setup right? | `/harness:doctor` prints the version and each check. After an update, reload first |

## Limits

- Claude Code only. Not a stand-alone tool.
- The guards are text matching. They catch common accidents and common tricks, not every one. 11 attack cases are documented gaps in the test suite.
- It assumes git and, for pull requests, GitHub.
- It adds tokens and time per ticket.
- The A/B trial is a single run. The numbers above are ours, from our own projects.
- A project profile (small JSON file) holds repo-specific facts. A new repo needs `harness-init` once.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. The harness tests and the guardrail suite run in CI.

## Credits

- Most of the skills (`grilling`, `domain-modeling`, `codebase-design`, `tdd`, `diagnosing-bugs`, `prototype`, `review`, `wizard`, `writing-for-agents` and the spec and ticket flow) are adapted from [mattpocock/skills](https://github.com/mattpocock/skills) by Matt Pocock, MIT. See [NOTICE](plugins/harness/NOTICE).
- The pull-request summary visuals follow the "show-me" skill by Dex Horthy ([humanlayer](https://github.com/humanlayer/humanlayer)). See [NOTICE](plugins/harness/NOTICE).

## License

MIT. See [LICENSE](LICENSE). Third-party notices: [plugins/harness/NOTICE](plugins/harness/NOTICE).
