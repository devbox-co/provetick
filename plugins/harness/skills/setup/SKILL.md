---
name: setup
description: First-time developer setup: runs harness-bootstrap, then lists what the person must do themselves. Type /harness:setup.
disable-model-invocation: true
argument-hint: "[nothing]"
---

# Setup

`harness-bootstrap` does the setup steps that need no human. You show its checklist, run it with
the person's ok, then hand over only the NEEDS YOU lines. You never write their settings and never
give consent.
If the company admin set managed settings (see `docs/SETUP.md`, way A), most of this is already done.

## Steps
1. **Check**: run `harness-bootstrap` (dry run: read-only checks, nothing changes). It prints one
   line per step, each DONE / ALREADY / WILL DO / NEEDS YOU / SKIPPED:
   a. GitHub login; b. read access to the plugin repo (public: nothing to accept; for a private fork it accepts only that repo's pending invite);
   c. `gh auth setup-git`; d. `git pull --ff-only` of the repo (only when clean and on the main
   branch); e. plugin update through the `claude` CLI; f. settings (`harness-setup` dry run);
   g. consent to share stats, crash issues and feedback (optional).
2. **Explain in plain words**, one line per step: what is fine, what it will do, what is theirs.
   Examples: "you are not logged in to GitHub, so nothing can download"; "you can read the
   plugin repo"; "your repo has uncommitted work, so I will not pull".
3. **Ask, then act**: if any line says WILL DO, ask whether to do them and, only after a yes in
   this conversation, run `harness-bootstrap --yes`. Show the new checklist.
4. **Reload right away** after a first install or a plugin update (step e DONE), before anything
   else: tell them to accept the plugin if asked, then in VS Code open the Command Palette
   (Cmd+Shift+P on macOS, Ctrl+Shift+P elsewhere) and run **Developer: Reload Window** (terminal
   version: `/reload-plugins` or restart Claude Code). Say why: until then the skills and the
   status line do not show up, which looks like a broken install.
5. **Hand over only the NEEDS YOU lines**, each as the exact thing to type:
   - not logged in: `gh auth login` in their terminal (their own GitHub account, browser
     approval), then `/harness:setup` again;
   - the line says the sandbox blocks gh (keychain read or certificate check): their login is
     fine, never suggest `gh auth login`; give the fallback the line names (`"gh *"` in
     `sandbox.excludedCommands`, or the gh command in their own terminal; see `docs/SETUP.md`,
     "Sandboxed sessions on macOS");
   - no access (a private fork only): ask the fork's owner to invite their GitHub login (the checklist names it);
   - settings: run `harness-setup` (dry run) and show its diff; say what each key does
     (`permissions.defaultMode: auto`: fewer prompts, the hooks still stop irreversible actions;
     `statusLine`: the shim at `~/.claude/bin/harness-statusline`); show the
     WARNING block word for word (`autoMode.allow` lines, each written as "In <repo folder>
     [harness]: ...", because user settings apply in every repo, and the sibling `../<repo>-wt`
     folder offered for `permissions.additionalDirectories`); then tell them to run it in a terminal
     (VS Code: Ctrl+` opens one): `H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-setup" --write`
     (a `.bak` copy is kept); in the terminal version of Claude Code they can also type
     `! harness-setup --write` at the prompt (the VS Code chat sends a `!` line to Claude as text),
     then reload VS Code again (**Developer: Reload Window**) so the status line and mode apply.
     Only if the dry run listed allow lines AND the person said yes to those lines in this
     conversation, add `--accept-allow`; never suggest it before that yes, and never as a default.
     Then give its "Auto mode, in short" lines in plain words, one each (`docs/SETUP.md`, "Auto
     mode facts"): auto mode is read only from user or managed settings; a hook "ask" always
     prompts, so uncertain cases go to the classifier; whether `../<repo>-wt` is allowed;
   - optional sharing: one consent covers the encrypted daily stats, crash issues and queued
     harness feedback (a consent given before 0.1.5 reads `stale` once, because the scope
     widened, and must be given again): run it in a terminal (VS Code: Ctrl+` opens one):
     `H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); "${H}bin/harness-report" consent --yes`
     (version-proof; a `*` path fails once two versions are cached); in the terminal version of
     Claude Code they can also type `! harness-report consent --yes` at the prompt. See `/harness:report`.
   `viewMode: focus` is a repo setting; if the repo lacks it, say so and suggest adding it to
   `.claude/settings.json`.
6. **Confirm**: after they type, run `harness-bootstrap` again (dry run) and report what is now
   done and what is still open. If the status line or mode does not change, reload the window
   (or restart Claude Code).

## Project profile: glossary and decisions
After the person-level steps, once per project, read the project profile (read-only) and check:
- `paths.glossary` empty or missing: `grilling` and `domain-modeling` write each settled term to
  the project glossary and ask where, every time it is unset. Offer to set it: propose the file
  the repo already has (a `GLOSSARY.md`, `CONTEXT.md` or a docs glossary) or `docs/GLOSSARY.md`.
- `paths.decisions`: confirm the folder holds the project's decision records (default
  `docs/decisions`). Never create `docs/adr/` or a root `GLOSSARY.md` on your own.
You never write the profile; it is a protected control file. Make a proposal with
`harness-propose propose <the profile file> --diff <file> --reason "set paths.glossary"` (or
`--new <file>`), then tell the person the id and the one command to type in their own terminal:
`harness-propose apply <id>`. If they decline, leave both paths as they are.

## Rules
- Run `harness-bootstrap --yes` only after the person's ok in this conversation.
- Never run `harness-setup --write` (with or without `--accept-allow`), `harness-report consent --yes`
  or `--revoke`, or `gh auth login` yourself; never edit `~/.claude/settings.json`.
- Accept GitHub invitations only through `harness-bootstrap --yes` (it accepts the plugin repo's
  invitation and no other).
- Never print tokens; the checklist carries none.
- Use `--settings <copy>` for any test dry run of `harness-setup`, never the real file.
- If a step fails because of access, say who to ask; do not work around it.
