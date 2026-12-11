# Safety: what the harness guards are, and are not

## A seatbelt, not a lock

The harness guards read each command and each edit as text, before it runs, and answer deny, ask
or nothing. Several thousand lines of pattern matching catch the common accidents and the common
tricks: a push to main, a force-push, a production write, a real send, a secret read, an edit to
the harness's own controls. That makes them a seatbelt. They are not a lock. A command the guard
cannot read the way the shell will run it (a program the agent writes itself, a name built at run
time, a pseudo-terminal) can get past a text check, and the terminal checks below can be faked by
a program. So the guards do not replace branch protection with required reviews, server-side
permissions, least-privilege credentials or Claude Code's own sandbox. Anything that must never
happen needs a control the agent cannot reach: protect the main branch on the server, review
every pull request, and keep production credentials out of reach where you can.
[GUARDRAILS.md](GUARDRAILS.md) lists what the guards check and how they are tested.

## Changing a protected file: `harness-propose`

Agents cannot write the project's `.claude/settings*.json`, `.claude/switches*.json`,
`.claude/harness-profile.json` or `.claude/skills/**` (Claude Code's sandbox and the
`self_protect` guard stop them). When a change there is needed, the agent proposes it and you
apply it:

1. The agent runs `harness-propose propose <file> --new <new file> --reason "<one line>"` (or
   `--diff <unified diff>`). The target is never touched. The new text, the sha256 of the current
   file and the reason go to `<main checkout>/.harness/proposals/<id>.json` (git-ignored, 0600;
   when the sandbox denies that folder, the agent's own checkout's `.harness/proposals/`), and the
   agent tells you the id.
2. You run `harness-propose apply <id>` in your own terminal, outside Claude Code (VS Code:
   Ctrl+\` opens one). `harness-propose list` shows what is waiting, `show <id>` the diff,
   `drop <id>` cancels one.

What the typed code is for, plainly: it stops accidents and casual misuse, such as an agent
running `apply` or calling the library because a page told it to. It is not a lock. The real
protection for these files is the same as for every harness control: the `self_protect` guard and
Claude Code's sandbox `denyWrite` list. The sandbox holds every process a sandboxed command
starts, a `python3 -c` one-liner included. A command that runs outside the sandbox (no sandbox,
an excluded command, or one you let run unsandboxed) has only the text-level `self_protect` guard
in its way. Keep the sandbox on.

What `apply` checks, every time, on its own (it treats the proposal file as untrusted, since the
agent wrote it):

| Check | What happens |
|---|---|
| stdin is a real terminal, and no Claude Code session above it (`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, or a `claude` executable among the parent processes, by name or by a path folder such as `.../claude/versions/<version>`) | otherwise it refuses; there is no `--yes` flag |
| the target is one of the four kinds above, in the checkout you run it from, with no symbolic link on the way | otherwise it refuses: hooks, `.mcp.json`, consent and the git config stay hand edits |
| the file is byte-identical to what the proposal was made against (line endings included) | otherwise it refuses; ask for a new proposal |
| a JSON target still parses | otherwise it refuses |
| the diff is computed again from the file and the proposed text, with invisible and control characters shown as `<U+XXXX>` | what you read is what is written |
| the change touches settings keys that run commands or grant access (`hooks`, `apiKeyHelper`, `statusLine`, `env`, `permissions.allow`, `permissions.defaultMode`, `enabledPlugins`, `extraKnownMarketplaces`) or a skill's frontmatter | a `WARNING:` line above the diff names them |
| you type back a random 4-character code shown on your terminal | anything else cancels; nothing changes |
| the file did not change while you read | otherwise it refuses |

It then writes the backup in full to `.harness/proposals/applied/<id>.bak`, then the new text in
one step (the file keeps its mode); the line it prints says how to undo it. The backup and the
temporary files are created new: a file or symbolic link already at that name is refused, never
followed. Only the code you type mints the one-time approval the write needs, inside the same
`apply` run; the library has no public function that writes the target without it. The guards deny
`harness-propose apply` to every agent, in the main session and in subagents, also inside
`bash -c`, `script`, `expect` or `tmux`. They also deny Python code that loads the library behind
it, `harness_lib.proposals` (an import, `import_module`, `__import__`, `runpy`, its folder on
`sys.path`; inline, in a heredoc or piped in), and its file run as a script or with `-m`. Like the rest of the guards, all of this is a seatbelt: a program built to fake a terminal
or to patch the library gets past it, and only the sandbox stops that program writing the file.

## Automatic posting of feedback and lessons

With your consent, the daily run (`harness-report auto`, started at session start) posts queued
harness feedback and shared lessons as issues on the plugin repository, after the privacy check,
at most five a day. To keep the stats report and crash issues but stop the automatic posting, set
the switch `auto_post_feedback` to `off` in `.claude/switches.local.json` (yours) or
`.claude/switches.json` (the team's). Queued items then stay in the queue:
`harness-report feedback --list` shows them and `--drop <id>` removes one. Set the switch back to
`on` (the default) and the next daily run posts them. [REPORTING.md](REPORTING.md) covers consent
and what each report holds.
