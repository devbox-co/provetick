# Setup: get every developer on the harness

Two ways. Pick A if you are the company admin; B is the fallback for one person.

## A. Admin managed settings (zero-touch)
Copy `examples/managed-settings.example.json` to the system folder as `managed-settings.json`:

| OS | Path |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux and WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

VS Code, the terminal and the desktop app all read it. Check on one laptop: `/status` shows
`Enterprise managed settings (file)`. More on delivery (MDM, server-managed): [ADMIN.md](ADMIN.md).

What each key does:
- `extraKnownMarketplaces`: registers the marketplace; `autoUpdate` pulls each release.
- `enabledPlugins`: force-enables `harness` and `harness-panel`. Employees cannot disable them.
- `permissions.defaultMode: auto`: fewer prompts. Auto mode works only from user or managed settings, never from a project file. The hooks still stop irreversible actions.
- `autoMode`: `environment`, `allow`, `soft_deny` lines that tell auto mode what is routine and what to refuse. Keep `"$defaults"` so built-in rules stay. These lines are generic: edit them to match your projects, and read `allow` carefully because it widens what Claude may do. `harness-setup` writes them into your user settings, which apply in every repo, so it puts "In <repo folder> [harness]: " in front of every line. The label is the repo's folder name (the main checkout's folder in a linked worktree), never the profile's `project` value; a leading "In <name>:" the profile wrote is replaced, "Trusted repo: <folder>" is shortened to "Trusted repo", and an `allow` or `environment` line that reads as global ("any repo", "every project", "globally", "everywhere", ...) is skipped (a `soft_deny` line is kept: it can only restrict). The 300-character limit applies to the profile's text, before the prefix. `allow` lines are listed under a WARNING and written only with `harness-setup --write --accept-allow`, a confirmation given per run after you have read them. The marked lines are the repo's harness block: each run removes that repo's marked lines and writes the profile's current ones in their place, so running it twice adds nothing and a reworded profile line leaves no stale copy (a plain `--write` keeps the allow lines you accepted before, drops the ones the profile no longer has, and holds new ones back). It never touches a line it did not mark: your own lines, another repo's block, and the unmarked "In <repo folder>: " lines of harness 0.3.0 and older (it counts those in a note; delete them from `~/.claude/settings.json` by hand). When the repo has a sibling worktree folder `../<repo folder>-wt`, it also offers that folder's absolute path for `permissions.additionalDirectories`, like an allow line: under the WARNING, written only with `--write --accept-allow`, never removed.
- `viewMode: focus`: a calmer view.
- `statusLine`: points at the shim `harness-setup` installs at `~/.claude/bin/harness-statusline`. The shim must exist on each laptop (run `harness-setup --write` once); until then the status line shows nothing useful.

A plugin cannot ship settings, so none of this comes with the plugin itself. No secrets in this file.

## B. Per developer: `/harness:setup`
The short flow:
1. **Once:** `gh auth login` in your terminal (your own GitHub account; approve in the browser).
2. **Paste the setup prompt or type `/harness:setup`.** Claude runs `harness-bootstrap` (a dry
   run), shows you a checklist and, with your ok, runs `harness-bootstrap --yes`. That does every
   step that needs no human: it checks that you can read `devbox-co/provetick` (a public
   repo: no invite needed), runs `gh auth setup-git` so updates can download, pulls your repo (`git pull --ff-only`, only when it is clean and on the main branch)
   and updates the plugin through the `claude` CLI.
3. **Accept the plugin, then reload right away.** Accept it when Claude Code asks (first
   install). Then reload: in VS Code open the Command Palette (Cmd+Shift+P on macOS,
   Ctrl+Shift+P elsewhere) and run **Developer: Reload Window**; in the terminal version, type
   `/reload-plugins` or restart Claude Code. Until you reload, the plugin's skills and the status
   line do not show up, and that looks like a broken install. Reload again after a plugin update:
   an update applies only after a restart, and a running session keeps the copy it started with.
   Session start, the status line and `harness-doctor` say `restart Claude Code (VS Code: Reload
   Window) to use X.Y.Z` when this project has a newer copy installed.
4. **Run one line yourself** (auto mode and the status line; your model and effort stay your own choice; a `.bak` copy is kept):
   run it in a terminal (VS Code: Ctrl+` opens one):
   `H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-setup" --write`.
   In the terminal version of Claude Code you can also type `! harness-setup --write` at the
   prompt (in the VS Code chat a line starting with `!` is sent to Claude as text, not run). Add
   `--accept-allow` only if you agree to the allow lines it shows. Then reload VS Code once more
   (**Developer: Reload Window**) so the status line and auto mode take effect.

Claude hands you only the NEEDS YOU lines of the checklist; it never writes your settings and
never gives consent. If the admin used way A, most of it is already done.

`harness-bootstrap` never switches branches, stashes, touches uncommitted work, accepts any other
invitation, runs `harness-setup --write` or gives consent. If the `claude` CLI rewrites the repo's
`.claude/settings.json` during the plugin update, it puts the file back.

Optional: share stats, crash issues and feedback (one consent covers all three; a consent given before 0.1.5 reads `stale` once and must be given again). Run it in a terminal (VS Code: Ctrl+` opens one): `H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-report" consent --yes`; in the terminal version of Claude Code you can also type `! harness-report consent --yes` at the prompt. See [REPORTING.md](REPORTING.md).

## Auto mode facts
`harness-setup` prints these in short ("Auto mode, in short") on every run:
- **Auto mode is read only from user or managed settings.** `permissions.defaultMode: "auto"` and
  the `autoMode` lines work from your user settings or managed settings, never from a repo's
  `.claude/settings.json`. That is why `harness-setup` writes your user settings and marks each
  line with the repo's folder.
- **A hook "ask" always prompts, even in auto mode**; the classifier never decides it. So the
  harness guards ask (main session) or deny (subagent) only for destructive or irreversible
  actions and the harness's own controls ([GUARDRAILS.md](GUARDRAILS.md) lists them). A case the
  guard is unsure about gets no decision: the call goes on to auto mode's classifier, which can
  still block it. The switch `ask_uncertain` set to `on` brings the old asks back.
- **Agents in a sibling worktree folder.** Worktrees under `.claude/worktrees/` are inside the repo
  and need nothing. `../<repo folder>-wt` is outside it: until that folder is in
  `permissions.additionalDirectories`, an agent working there can stop on a permission prompt that
  the lead only sees as "waiting for permission". `harness-setup` offers the folder (see
  `autoMode` above) and each run says whether it is listed.

## Start the harness in a repo: `harness-init`
One person runs it once per repo and commits the result; everyone else only runs B. Dry run first,
then `--write`:

```
harness-init            # prints what it detected, the files it would write and the profile
harness-init --write    # writes them; an existing profile is kept unless --force
```

The profile is checked in, so it holds nothing that is true for one laptop only. It is the same
whether you run it in the main checkout or in a linked worktree:
- `project` is the origin remote's repo name, else the main checkout's folder name; never the
  worktree's folder.
- The trusted-repo line in `setup.autoMode.environment` has no path. `harness-setup` puts each
  developer's own "In <repo folder> [harness]: " in front.
- The env file (`"envFiles": {"local": ...}`, and the `.worktreeinclude` line) is `.env.local` or `.env`: the file that
  exists (this checkout, else the main checkout), else the one an example file names
  (`.env.example`, `.env.local.example`, ...), else the one the README, AGENTS.md, CLAUDE.md or
  CONTRIBUTING.md mention. Only names are checked; no env file is opened.

Repos with their own conventions:
- **AGENTS.md repos.** With AGENTS.md and no CLAUDE.md, init writes a one-line CLAUDE.md,
  `@AGENTS.md`, that imports it, instead of the CLAUDE.md template.
- **Your own docs layout.** `--no-templates` copies none of the starter docs. The harness tier
  (`verify --harness`) then gets only the docs-lint brain checks that already pass: `required-files`
  needs the docs layout (paths.systemTruth with its hand-off line, paths.index, the routing file),
  and `ids` needs lesson and decision names the profile accepts. Init prints each check it left
  out with its first problem. Older decision names (`X-0001-...`) go in
  `brain.decisionNamePattern`; other old findings go in a baseline (`brain.baselineFile`, then
  `docs-lint brain --update-baseline`; see [LAYOUT.md](LAYOUT.md#legacy-docs)). Add the check back to
  `verify.tiers.harness` after that.

## Sandboxed sessions on macOS
With Claude Code's sandbox on, three things fail in ways that look like something else.

**gh says your token is invalid, or fails with `x509: OSStatus -26276`.** Your login is fine; do
not log in again. gh is a Go program: inside the sandbox it cannot read its token from the macOS
keychain ("A Module Directory Service error has occurred", then "The token in default is
invalid"), and it cannot check GitHub's certificate through the system trust service (x509
OSStatus -26276; `SSL_CERT_FILE` does not help on macOS). git push and curl still work, because
they read certificates from a file. `harness-doctor` (gh-login), `harness-bootstrap` and
`harness-report` say this in plain words instead of telling you to log in. What to do, best first:
1. Let gh run outside the sandbox: add `"gh *"` to `sandbox.excludedCommands` in your user
   settings (`~/.claude/settings.json`; `"gh"` alone matches only a bare `gh`), or approve
   Claude's unsandboxed retry when it asks, or run the gh command in your own terminal. The
   exclusion matches the command Claude runs, so gh started by a harness tool (harness-doctor,
   harness-bootstrap, harness-report) stays sandboxed: confirm with `gh auth status` run directly.
2. `gh auth login --insecure-storage` moves the token from the keychain to gh's config file.
   That fixes the keychain read only: gh's API calls still fail the certificate check.
3. For API calls inside the sandbox, pipe the token from `gh auth token` (it works after step 2)
   into curl's config on stdin, so it is never printed and never on a command line (where `ps`
   and the transcript would show it):

   ```
   gh auth token | sed 's/.*/header = "Authorization: Bearer &"/' | curl -sS -K - https://api.github.com/repos/OWNER/REPO/pulls
   ```

   `harness-report` does this by itself: when the
   sandbox blocks gh, it sends the same request to the GitHub REST API (token from `GH_TOKEN`,
   `GITHUB_TOKEN` or `gh auth token`; never printed, logged or put on a command line) and says
   once why. For pull requests and issues, the ticket's deliver step uses `harness-gh` (`pr create`,
   `pr edit`, `pr view`, `issue create`, `issue comment`): it runs gh and, only when the sandbox
   blocked that same call before gh sent anything, sends it once through the REST API the same
   way. It never retries after a timeout or another failure, so a PR is never opened twice.

**harness-report cannot write its data folder.** The message names the folder (the plugin data
folder, under `~/.claude/plugins/data/`). Add it to `sandbox.filesystem.allowWrite` in your user
settings, or run the command in your own terminal. `harness-learn add --scope shared` does not
crash there: it queues the lesson in the project's `.harness/lesson-outbox/` (git-ignored), says so,
and prints the `harness-report feedback` line that sends it from that copy. Queued feedback (`harness-report feedback
--yes`) needs neither: inside the sandbox the scrubbed item waits in the project's
`.harness/feedback-outbox/` (git-ignored, readable only by you), `feedback --list` and `--drop`
show and cancel it, and the next session start moves it into the data folder. It posts as before:
only with your consent, after the privacy check runs again.

**Agent worktrees cannot write.** Agents that edit in parallel are launched with
`isolation: "worktree"`, and Claude Code puts their worktrees under `.claude/worktrees/`. A
subagent's write into another checkout (a worktree of the repo such as `.claude/worktrees/*` or a
sibling `../<repo>-wt/*`, or a checkout of a different repo) gets no decision from the guards (auto
mode's classifier judges it); that checkout's harness controls, protected paths and ticket approval
lines are denied to a subagent, as in the project.
A `sandbox.filesystem.denyWrite` entry of `./.claude` (or the repo, or any folder above it) makes
every Bash write there fail ("Operation not permitted"), and an `allowWrite` in
`settings.local.json` cannot override a deny from the project settings. Deny the harness controls
one by one instead (`harness-doctor` checks this as worktree-writable):

```json
"denyWrite": ["./.claude/settings.json", "./.claude/settings.local.json", "./.claude/switches.json", "./.claude/switches.local.json", "./.claude/consent.json", "./.claude/skills", "./.claude/rules", "./.claude/agents", "./.claude/hooks", "./.claude/harness-profile.json", "./.claude/harness-facts.md", "./.mcp.json", "./.git/hooks", "./.git/config"]
```

## Sandbox defaults
`harness-setup` prints the recommended sandbox settings on every run and never writes them (put
them in your user settings, or the repo's committed `.claude/settings.json`, by hand):

<!-- sandbox-recommended -->
```json
{
  "sandbox": {
    "autoAllowBashIfSandboxed": true,
    "allowUnsandboxedCommands": true,
    "excludedCommands": [
      "git *",
      "gh *"
    ],
    "filesystem": {
      "denyWrite": [
        "./.claude/settings.json",
        "./.claude/settings.local.json",
        "./.claude/switches.json",
        "./.claude/switches.local.json",
        "./.claude/consent.json",
        "./.claude/skills",
        "./.claude/rules",
        "./.claude/agents",
        "./.claude/hooks",
        "./.claude/harness-profile.json",
        "./.claude/harness-facts.md",
        "./.mcp.json",
        "./.git/hooks",
        "./.git/config"
      ]
    }
  }
}
```

- **`autoAllowBashIfSandboxed: true`.** A command that runs inside the sandbox needs no prompt:
  the sandbox is the boundary, so an allow list only matters for what leaves it. With `false`,
  every Bash command not on an allow list prompts even though it would have run sandboxed.
- **`allowUnsandboxedCommands: true`.** A command that cannot run inside the sandbox may be retried
  outside it, and that retry still goes through your permission rules, auto mode's classifier and
  the harness guards. The trade-off: it is a way out of the sandbox for any command that fails
  inside it, so the sandbox is no longer a hard wall. Set it to `false` for a hard wall: such a
  command then fails (add it to `excludedCommands` when it must run).
- **`excludedCommands: ["git *", "gh *"]`.** git must run outside the sandbox: it rewrites
  `.git/config` (`git config branch.*`, `checkout -b` and `push -u` with tracking), creates
  `.git/worktrees/<id>/index.lock` when a worktree subagent commits (outside the worktree's write
  area), and unlinks tracked `.claude/**` files when a branch switch changes them (a `denyWrite` on
  the controls blocks that, 30 + 6 + about 60 failures in one measured session). `gh` is the
  keychain / certificate workaround above. Excluded commands are still judged by your permission
  rules and the harness guards: a commit, switch or push is not made safer or riskier by this.
  The recommended `denyWrite` holds only `./.git/hooks` and `./.git/config` (so a sandboxed command cannot plant a hook or config line that git then runs unsandboxed); never put one on `.git` itself or the worktree git folders.
- **The trade-off.** git's hooks, aliases and `core.sshCommand` then run unsandboxed too. The guards
  ask (deny from a subagent) when a command sets one (`git config`, `-c`, `--config-env`, `GIT_CONFIG*`,
  `GIT_SSH_COMMAND`, a git config file or hook); one stored before the session is not read.
- **`denyWrite`** is the one-by-one controls list from "Agent worktrees cannot write" above.

**Project settings and `ask`.** Do not put `ask` rules on `git commit`, `git push` of a feature
branch or `gh pr create` in `.claude/settings.json`: a content-scoped `permissions.ask` always
prompts, even in auto mode and over an allow rule. The harness generates and recommends no such
rule; `harness-doctor` (`ask-rules`) warns when a project has one. Pushes to main or production
and force pushes stay `ask` (the guards ask for them).

**Auto mode and routine PR steps.** Besides the profile's lines, `harness-setup` offers two
generic allow lines for the ticket loop's routine steps (create and switch branches, stage,
commit, push a feature branch to the origin remote; `gh pr create`, `ready`, `edit`, `comment`, `view`, `checks`;
`gh issue comment`). They never cover main or production pushes, force pushes, merges or deploys.
Like every allow line they are listed under the WARNING and written only with `--write
--accept-allow`.
