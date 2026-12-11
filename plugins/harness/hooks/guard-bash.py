#!/usr/bin/env python3
"""harness PreToolUse hook (Bash): guard the irreversible, not the routine.

What it decides (each rule belongs to one switch; see "Switches")
    deny  (git_destructive)
        1. `git stash` with no subcommand or any subcommand except `list` / `show`: the stash
           stack is shared by every worktree of a repo, so stashing loses or swaps work.
        2. `git push` with `-f`, `--force`, a short-flag group containing `f` or a `+refspec`
           (`--force-with-lease` and `--force-if-includes` are allowed).
        3. `git reset --hard`.
        4. `git clean -f` (any group with `f`) unless it is also a dry run (`-n`).
    deny  (no switch)
        5. A command that RUNS `ticket-state record-verify` (only `verify --ticket` records
           verification): the tool by any path or spelling (`ticket-state`, `./bin/ticket-state`,
           `python3 .../ticket-state`, `ticket-state.py`), behind any wrapper (`env`, `sudo`,
           `timeout`, `VAR=`, `env -S`), as a runner's command (`xargs`, `find -exec`, `uv run`,
           `watch`), inside `bash -c` / `eval` / `$(...)`, with a quoted or run-time subcommand
           (or none, when a runner appends it); an interpreter's inline code (-c / -e) naming it;
           a script fed on stdin (heredoc, here-string or pipe into python, node, ... or a shell)
           while the command names it; the run forms of text tools (`git -c alias`, `rebase -x`,
           `bisect run`, `submodule foreach`, `git config alias.*`, `gh alias set`, awk
           `system()`, GNU sed `e`). A mention is not a run: grep, rg, sed and awk patterns,
           echo/printf, git/gh messages, comments, a heredoc written to a file, file names and
           test filters stay free.
    deny / ask (autonomy)
        5b. `ticket-state approve <id> plan` (any path or spelling of the tool: `ticket-state`,
            `bin/ticket-state`, `python3 .../ticket-state[.py]`): the plan approval is the
            owner's go. From a subagent (hook input carries `agent_id`, which Claude Code sets
            only inside a subagent) -> deny. From the main session -> ask, unless the switch
            `autonomy` is "on" (then no opinion). With no `agent_id` field the call is treated
            as the main session's, so it is asked, never silently allowed (autonomy off).
    ask   (hard_stops)
        6. `git push` to a profile `mainBranches` branch (named refspec, `HEAD:main`,
           `x:refs/heads/main`, or a bare push while on main), `--all`, `--mirror`,
           `--delete` / `-d` and `:branch` refspecs; `git merge` while on a main branch;
           `gh pr merge`; `git branch -D` (or `--delete --force`). A `git checkout|switch`
           earlier in the same command changes the branch the later segments are judged on.
           From a subagent (owner decision, 0.3.0) a push that writes or deletes a main branch
           (named, `HEAD:main`, `--delete origin main`, `origin :main`, a bare push while on main)
           is DENIED; a feature-branch delete, `--all` / `--mirror` and run-time refspecs still ask.
        7. Destructive SQL in the command text (DROP TABLE|SCHEMA|..., TRUNCATE, DELETE or UPDATE
           with no WHERE, or an always-true one such as `WHERE 1=1`, in the same statement;
           comments dropped first; string literals do not count as a WHERE) when the command runs
           anything but a text tool (echo, grep, git, cat, ...): ask, deny when a postgres:// /
           mysql:// URL in the command names a host that is not local, where any other write asks
           too (rule 31's levels).
        8. Profile `guards.hardStops`: [{id, pattern, decision ask|deny, reason, match}]. With
           match "command" (the default) the regex is searched in every simple command, as its
           words joined by single spaces after redirects, env assignments and wrappers are
           stripped (so anchor with `^` to match the program:
           `^(?:npx\\s+)?supabase\\s+db\\s+push\\b`); nested `bash -c` / `eval` scripts too. With
           match "raw" it is searched once in the FULL command exactly as written, before any
           stripping: it sees redirects, `VAR=` prefixes, `env`, `export`, heredoc bodies and
           every chained statement (`A=x; tool $A`). Both modes share the pattern length cap and
           the time budget. A deny among the matches wins over an ask.
    ask   (install_guard)
        9. Adding packages: npm/pnpm/yarn/bun add|install <pkg>, pip/pip3/`python -m pip`/
           `uv pip` install <pkg>, uv/poetry add, pipx/brew/gem/cargo/go install,
           `claude plugin install`, `claude plugin marketplace add`, `npx -y|--yes <pkg>`,
           `npm exec --yes`, `pnpm dlx`, `yarn dlx`; unless every package matches a glob in
           `guards.installAllow`. Bare `npm install` / `npm ci` / `yarn` / `pip install -r f`
           (project-declared dependencies) are allowed.
    deny / ask (egress_guard)
       10. curl / wget whose arguments hold a secret-shaped value (bin/secret-scan types, or
           the built-in set) or the literal value of a secret-named key from the env file
           (harness_lib.envfile) -> deny. The value is never printed.
       11. A write-shaped curl (-X POST|PUT|PATCH|DELETE, -d/--data*/--json/-F/-T; -d with
           -G/--get is a GET and stays free) or wget
           (--post-data, --method=...) to a host in `guards.prodHosts` (an entry matches that
           host and its subdomains; `*` globs allowed) -> ask. `$VAR` in the URL is resolved
           from the environment, then the env file, to find the host.
    ask   (git_write_prompts, plugin default off)
       12. `git add|commit|push|merge`, `git checkout -b|-B`, `git switch -c|-C`, `gh pr create`.
           Off by default: routine git runs freely.
    ask   (self_protect; deny from a subagent for 13b)
       13. A shell write to a harness control file (.claude/settings*.json, .claude/switches*.json,
           .claude/harness-profile.json, .claude/hooks/**, ~/.claude/settings*.json): an output
           redirect (`>`, `>>`, `>|`, `&>`), tee, `sed -i` / `perl -i`, cp/install (destination),
           mv/ln (destination; mv sources too), rm/truncate/chmod/chown/unlink/rmdir (any argument,
           or .claude / .claude/hooks; the project root itself only for rm/rmdir/shred),
           `dd of=`; or an inline interpreter script (python/node/perl/ruby -c|-e, or a heredoc
           fed to one) that names such a file and writes (open(..., 'w'), write_text, unlink ...).
           Reads (cat, grep, cp FROM it) stay free. `harness-setup --write` asks too (it rewrites
           ~/.claude/settings.json). Also touch / rsync / mkdir / curl -o / find -delete (rule 18's
           writer list), and ANY other program given a control as an operand or `--opt=value` unless
           it only reads (OPERAND_READERS: cat, grep, jq, ls, diff, git, the harness tools ...; an
           interpreter's script file is run, not written): `ed f`, `vim f`, `yq -i`, `sort -o`.
           `patch` and `git apply|am` are judged by the patch file's `---` / `+++` / `diff --git`
           headers (any strip level); a patch the guard cannot read (stdin, missing, over 1 MB, a
           run-time name, or a file this same command writes first) asks, deny from a subagent.
           `git rm|mv` of a control (not `rm --cached`). Names compare after NFKC + casefold on
           every system (on macOS `.CLAUDE/switches.json` and `.claude/\u017fwitches.json`, long s,
           are the switches file), and an existing target that IS a control (os.path.samefile)
           counts. A glob target that could expand to a control (`.claude/sw*`, `s?itches.json`,
           `rm -rf .cl*`) counts, and so does a target with a variable whose literal tail is
           `.claude/<control>` (`"$HOME/../$PWD/.claude/switches.json"`).
      13b. The same writes to a ticket file under the profile's paths.work when the command text
           holds `APPROVED` (a hand-written plan approval): ask, deny from a subagent.
      13c. Controls outside that list (security F5): a write found by rule 18's writer detection
           (redirects, tee, cp/mv/ln/install/rsync, sed -i, rm, chmod, touch, curl -o, ...) to
           ~/.claude/settings*.json, ~/.claude/plugins/** (installed plugin code and keys), the
           repo's git hooks folder (`git rev-parse --git-path hooks`: .git/hooks, a worktree's
           common hooks, core.hooksPath), $CLAUDE_PLUGIN_DATA/stats/consent.json and
           $CLAUDE_PLUGIN_DATA/**/switches*.json, or a worktree's main checkout
           .claude/settings*.json / switches*.json; a folder that holds one counts for a remove,
           move or permission change (not the project root itself, see rule 13). An inline script
           that writes and names .claude/plugins, .git/hooks, stats/consent.json or
           ~/.claude/settings*.json as a path too (the quoted string or line around the name holds
           no whitespace; a glob counts). The same name inside prose or a shell line written into
           a doc as text (the version-proof consent line) is not a target and gets no opinion.
           Ask; deny from a subagent. A target decided at run time gets no opinion here.
    deny  (egress_guard)
       14. Uploading the env file (the profile's envFiles key `local`, or any `.env*` except .example/.sample/
           .template): curl `-d/--data*/--json/-F/--form @file`, `-T/--upload-file file`; wget
           `--post-file/--body-file`; httpie `@file`/`field@file`; any of them or nc with
           `< file`; and a curl/wget/httpie/nc whose stdin (`@-`, `-T -`, implicit) or `$(...)`
           argument is fed by a command that reads the env file (`cat .env.local | curl -d @- ...`,
           `curl -d "$(cat .env.local)" ...`).
    ask   (hard_stops)
       15. `gh api` with a write method (-X PUT|POST|PATCH|DELETE, or -f/-F/--field/--raw-field/
           --input, which imply POST) to a path holding /merge, /merges, /git/refs or
           branches/<main branch>; `gh api graphql` with a merge or ref mutation. `git push` whose
           refspec is a variable (`$B`, `${B:-main}`) or a `$(...)` other than a current-branch
           query (`git branch --show-current`, `git rev-parse --abbrev-ref HEAD`, `git symbolic-ref
           --short HEAD`; those are judged on the current branch); `--repo=<remote>` makes every
           positional a refspec.
    ask   (hard_stops)
       16. Money: the `stripe` CLI changing state (`stripe <resource> <verb>` for any verb that is not a
           read: list, retrieve, search, get, upcoming, preview, resend, list_*/retrieve_*; namespaced
           resources such as `stripe checkout sessions create` too; raw `stripe post|delete`). Free:
           `stripe get`, `listen`, `logs tail`, `trigger`, `fixtures`, login/config/help/version and
           any `--help`. And a write-shaped request (curl / wget as in rule 11; httpie `http|https|xh|xhs`
           with a POST/PUT/PATCH/DELETE method or a body item `k=v`, `k:=v`, `@file`, `--raw`) to a
           host in MONEY_HOSTS (that host or a subdomain). `curl -G -d ...` is a GET. For curl and
           wget a secret in the request is still denied first (rule 10); httpie has no rule-10
           check here (detect-secrets on the Bash matcher scans the command).
    ask   (hard_stops)
       17. Real sends: `twilio ... messages:create|calls:create`, `sendmail`, `mail|mailx -s`; a
           write-shaped curl / wget / httpie request (as in rule 16) to an email, SMS, call or chat
           API in SEND_HOSTS (Twilio, SendGrid, Resend, Mailgun, Postmark, Vonage/Nexmo,
           MessageBird, hooks.slack.com) or Amazon SES (`email[-smtp].<region>.amazonaws.com`); any
           request to Slack's `/api/chat.postMessage|postEphemeral|scheduleMessage`; the AWS CLI
           `aws ses send-email|send-raw-email|send-templated-email|send-bulk-templated-email`,
           `aws sesv2 send-email|send-bulk-email`, `aws sns publish|publish-batch` and the Pinpoint
           sends (global options such as `--region` before the service are skipped; `help` is
           free). Reason "real send: ask the owner". The secret and env-value denies (rule 10)
           still come first.
    deny / ask (hard_stops)
       18. Profile `guards.protectedPaths`: [{id, glob, decision deny|ask, reason}]. A glob starts
           with `~`, `$HOME` or `${HOME}`, is absolute, or is relative to the project root; `**`
           spans folders; a glob without a wildcard protects that path and everything under it.
           A command that WRITES there gets the entry's decision: an output redirect (`>`, `>>`,
           `>|`, `&>`, `2>`, a bare `> f`, a heredoc into a redirect), tee, cp / mv / install /
           ln / rsync (destination, and destination/basename(source); mv and ln sources too, so
           a symlink or hard link that aliases the folder counts), `dd of=`, truncate, touch,
           mkdir, chmod / chown / chgrp, rm / rmdir / shred / unlink, `sed -i`, `perl -i`,
           `curl -o`, `wget -O`. A remove, move-away, link or permission change of a folder
           that holds the protected one counts too (`rm -rf ~/.config/app`). Targets are
           compared as written and through realpath (symlinks), case-insensitively on macOS and
           Windows. `~`, `$HOME`, `${HOME}`, `$TMPDIR` and variables the same command assigns
           (`D=~/.x; echo > $D/f`; `f=$(mktemp)` is a temp file) are put in; `cd` is followed.
           A write target that stays unknown (another `$VAR`, `$(...)`, a relative path after
           `cd "$D"`) ASKS, unless its known head already lies in a protected folder (then the
           entry's decision). An inline interpreter script (python/node/perl/ruby -c|-e, or a
           heredoc fed to one) or a shell reading its script from stdin that writes and names a
           protected folder (any spelling, or all of its folder names) gets the decision too. A
           name counts only as a whole path or name (profile.mentioned): `~/.config/tool.creds` or
           `~/.config/other/tool.creds` does not name the folder `~/.config/tool` (issue #30).
           Reads (cat, ls, grep, cp FROM it) stay free, unless the entry has "read": true: then
           a command that names the path is denied too (any argument, an option's `=value`,
           `if=f`, curl `@f`, `< f`, `source f` / `. f`, a shell glob that could expand to it,
           a folder holding it given to a recursive reader: grep -r, rg, ag, cp -r/-a, scp -r,
           rsync, tar, zip, find -exec), and any inline interpreter script or stdin shell
           script that names it, whether or not it writes. Words are brace-expanded first
           (`cat key.{pem,pub}`); `$PWD` / `$(pwd)` are the cwd at that point and `$OLDPWD` the
           folder before the command's last `cd`; `read -r f <<< path` and `mapfile -t a <<<
           path` assign the path; `git show <rev>:<path>` / `git cat-file -p <rev>:<path>` read
           it (root-relative, `./` cwd-relative); `find <folder>` with no -name test (or one that
           matches) and `ls <folder>` (dot files only with -a) listed into `| xargs`, `| while`
           or `$(...)` read what they list, when it exists. A wildcard entry (`.env*`) is matched
           against globs through a sample path and the files on disk, and against inline scripts
           through every path-like word. ls, stat, du, test, realpath and the like only look
           at names: not readers. A malformed list marks the profile broken, and so does a glob
           over 1,024 characters or with more than 3 `*` in one name (a backtracking matcher could
           take minutes on it); runs of `*` and repeated `**` collapse (hookio.glob_to_regex).
           An entry whose glob is relative to the project root also matches that glob under
           ANY folder (`anywhere`, default true for a relative glob, false for `~` / absolute
           ones, where true matches the last part): `cat ../../other/.env`, a sibling checkout,
           the main checkout seen from a linked worktree. File names in the entry's `except`
           list (default `*.example`, `*.sample`, `*.template`) stay free. A search program's
           PATTERN is text, not a path: `grep -rn ".env.local" docs` reads docs only (the
           first non-option word of grep / rg / ag / ack / `git grep`, or every `-e` value;
           `-f FILE` is a read). A recursive search with NO path operand reads the folder it runs in:
           `grep -r PATTERN` always, rg / ag / ack unless a pipe feeds them (then stdin), `git grep
           --no-index|--untracked` (ignored files count for --no-index without --exclude-standard);
           the include / exclude filters still apply. `rg --files` lists names. A `--help` call skips the match "command" hard stops.
    deny  (git_destructive)
       19. Discarding uncommitted work in the whole tree: `git checkout .` / `-- .` / `HEAD -- .`,
           `git checkout -f`, `git restore .` / `:/` (unless only `--staged`), `git switch -f` /
           `--discard-changes`. Named files (`git restore src/a.ts`) stay free.
    ask   (git_destructive)
           `git reflog expire|delete`, `git update-ref`, `git filter-branch`, `git filter-repo`
           (and `git-filter-repo`): history and the reflog that could undo it.
    deny from a subagent (owner decision, 0.3.0; the main session keeps the decisions above)
           `git gc --prune=now|all`, `git prune` with no --expire (not -n), `git reflog expire
           --expire[-unreachable]=now|all` (git_destructive, rule prune-now); `git branch -f|--force
           <main>`, `-M|-C <x> <main>`, `-D|--delete --force <main>` (hard_stops, rule branch-main).
           Also `git checkout -B <main>`, `git switch -C <main>`, `git update-ref [-d]
           refs/heads/<main>`, and a push whose refspec is a variable this command assigns a main
           branch to (`B=main; git push origin "$B"`). Rebase, `commit --amend` and `reset --soft`
           stay free.
    ask   (self_protect; deny from a subagent)
           `git config core.hooksPath <dir>` (set, unset; a read is free) and `git -c
           core.hooksPath=...`.
    ask   (hard_stops)
           `git pull <remote> <branch>` while on a main branch when <branch> is not a main
           branch (it merges into main); a plain `git pull` stays free.
    deny / ask (hard_stops, egress_guard)
       20. Commands hidden from the guard. An interpreter's inline code (python -c, node -e/-p,
           ruby -e, perl -e, php -r, deno eval) or a heredoc / pipe fed to one: each command it
           runs with literal arguments (`subprocess.run([...])`, `os.system('...')`,
           `execSync('...')`, `system('...')`, backticks) is judged like a shell command; a run
           built at run time (a variable, exec / eval, `__import__`, a dynamic require) asks
           (hard_stops); a network call (urllib, requests, socket, smtplib, fetch, http(s)
           modules, Net::HTTP, LWP, ...) asks (egress_guard). A script fed on stdin to a shell
           (`echo '...' | sh`, `sh <<'EOF'`, a here-string, a heredoc'd `cat` piped in) is
           judged as commands when it is literal; one built at run time (`curl ... | sh`,
           `base64 -d | bash`, a heredoc with `$VAR`) asks.
       21. A program name that is a variable set in the same command (`N=npm; $N i`): each
           value is judged as the program, and with no finding it still asks. A variable set
           elsewhere (`"$EDITOR" f`) gets no opinion. Variables a command sets are also used for
           request hosts (`URL=...; curl -X DELETE "$URL"`) and self_protect writes
           (`D=.claude; echo > $D/settings.json`). Package runners (`npx`, `bunx`, `npm exec|x`,
           `pnpm dlx|exec`, `yarn dlx|exec`, `bun x`) are judged by the command they start
           (`npx stripe refunds create`, `bunx eas-cli build`); `expo install <pkg>` is an install;
           httpie writes to a prodHosts host ask like curl (rule 11).
    ask   (hard_stops)
       22. Release to users: `eas build|submit|update` (and update:republish|rollback,
           channel:rollout|edit, deploy), `fastlane deliver|pilot|supply|upload_to_*` (also via
           `fastlane run`), `xcrun altool --upload-app|--upload-package`. `--help` and read
           commands (`eas build:list`, `fastlane pilot list`) stay free.
    ask   (hard_stops)
       23. `chmod` to a world-writable mode (`777`, `0666`, `a+w`, `o+w`); killing processes found by
           a lookup: `pkill`, `killall`, `fuser -k`, `kill $(pgrep|pidof|lsof|ps ...)` or backticks,
           `pgrep ... | xargs kill`. `kill <pid>` stays free.
    deny / ask (wave 2: per-rule subagent decisions, other checkouts, hidden runs)
       25. A hard stop or protected-path entry with `subagentDecision: "deny"` denies from a subagent
           what it asks in the main session. A subagent's write into another checkout of the same
           repo (the main checkout or another linked worktree; `git worktree list`) is denied, and
           so is its write to the project's harness controls (rule 13; self_protect off = no
           opinion). A `"kind": "cli"` hard stop ({program, only | readOnly, flags, valueOptions};
           hooks/_release.py) matches a program's subcommand the way the release family does.
           Real sends also cover api.telnyx.com and the Gmail messages|drafts send paths; store APIs
           (App Store Connect, Google Play publisher) count as releases.
       26. An unquoted heredoc's `$(...)` / backticks are judged as commands (one holding another
           heredoc asks). A script written from a heredoc (`cat > f <<EOF`, `tee f <<EOF`) and run
           later in the same command (`sh f`, `./f`, `source f`, `python3 f`) is judged as that
           script, and asks when the shell expands it. `git -c` / `git config` keys that run a
           command (an `!` alias, core.pager / sshCommand / editor / askPass, credential helpers,
           diff / filter / merge drivers) and `gh alias set --shell` ask; `cat`, `less`, `true` and
           plain aliases stay free. Brace words are expanded with ranges (`{1..5}`, `{a..e}`,
           `{1..9..2}`); a path-like word with more than 32 alternatives asks when the profile
           protects paths. Quoting that shlex cannot read asks unless the program is read-only.
           Files named by docs.baselineFile / brain.baselineFile are harness controls (rule 13).
       27. find: its -name / -path tests are patterns, not paths; `-not -path ...` leaves a file out;
           `-exec ls|stat|wc|...` and `| xargs ls|wc|...` look at names, not contents; a listing
           with no reader is not a read; `-exec` of a program that never writes is not a write. A
           recursive reader of a folder outside the project walks it (at most 4,000 names; .git,
           node_modules and build folders skipped) for an `anywhere` entry's name. An entry with
           `write: false` protects reads only; a `**/x` entry gives tree hits to readers, not to
           removes (`rm -rf build/` is not a hit on `**/*.pem`). envFiles.also files count as env
           files for rule 14.
    deny / ask (wave 2b)
       28. Runners: the command `xargs`, `parallel`, `find -exec`, `watch`, `flock`, `uv|poetry|
           pipenv|pdm|hatch|rye run`, `bundle exec`, `mise|asdf|direnv exec` start is judged like
           any command; the words xargs / parallel append (and find's `{}`) count as `$(...)`.
           `git -c alias.x='push --force' x` is judged as the alias. A script written by `echo` /
           `printf` into a file and run in the same command is judged (rule 26). `git checkout|
           restore` of a harness control asks (self_protect).
       29. Recursive searches honour their filters: grep `--include` / `--exclude`, rg / ag `-g` /
           `--glob` (`!` excludes) and find's positive -name / -path tests leave out the files they
           cannot match (for an entry that protects names, not a whole folder).
       30. Package scripts (profile `guards.expandPackageScripts: true`): `npm|pnpm|bun run <name>`,
           `yarn [run] <name>`, `npm test|start|stop|restart` are judged by the package.json script
           text with its pre and post scripts, one level (a script's own `npm run` is not expanded).
       31. Database clients (psql, pg_dump, pg_restore, pgcli, mysql, mariadb, mycli): SQL from `-c` /
           `-e`, a `-f` file (up to 512 KB), `< file` or a heredoc is judged by the host (owner
           decision, 0.3.0). Not local (a `-h` / `host=` / URL host, or PGHOST / MYSQL_HOST /
           PGSERVICE / DATABASE_URL set in this same command): destructive SQL (rule 7's list)
           DENIES (prod_db off -> ask, never no opinion) and any other write (INSERT, UPDATE or
           DELETE with a WHERE, MERGE, ALTER, CREATE, GRANT, COPY FROM, CALL) asks (prod_db off ->
           no opinion). Local (no host, localhost, 127.x, ::1, a unix socket folder, the docker
           host) or a host the command does not show: destructive SQL asks, other writes are free.
           The shell's own inherited PGHOST / DATABASE_URL are not visible to the guard. A
           `guards.destructiveSql` set in the profile file (ask or deny) decides destructive SQL on
           any host (rule 7 uses the same levels). With
           `guards.dbHostsAllow` set, a host from `-h`, `--host`, `host=`, a postgres:// / mysql://
           URL or PGHOST / MYSQL_HOST that is not in the list (globs allowed; local hosts always
           are) asks.
    ask   (egress_guard)
       24. An archive of the project (`tar`/`zip`/`7z` of the root or a folder above it, `git
           archive`) in a command whose curl / wget / httpie / nc sends a body or reads stdin.

Decision policy (owner decision R1, 0.3.1; hookio.RULE_POLICY, hookio.policy_decision)
    Only the destructive and control rules above keep ask (main session) / deny (subagent); secret
    reads and leaks stay denied; a profile hard stop or protected path keeps its own decision. An
    uncertain rule gives NO decision (no output: Claude Code's permission flow decides, in auto mode
    the classifier): install, inline-run, inline-network, stdin-script, heredoc-script,
    variable-command, git-run-config, kill-lookup, chmod-world-writable, patch-unread,
    archive-upload, protected-path-unresolved, push-delete / branch-force-delete of a
    feature branch (a main branch or a run-time name is push-main / push-variable-ref /
    branch-main); in the main session only also unparsed, too-deep, too-big, time-budget and
    git-stash. A subagent's deny is never relaxed. Each finding is judged before the first ask is
    chosen, so an uncertain finding never hides a destructive one in the same command. The switch
    `ask_uncertain` (default off) brings the 0.3.0 asks back.

Messages and stats
    An ask's reason starts with "Needs your OK: " (a deny reason that a switch level turned into
    an ask drops its "Blocked by"). evaluate() returns (decision, reason, rule token); main()
    records hook_decision(hook guard-bash, rule, decision) in the stats log (harness_lib.stats,
    switch `stats`). The token is the rule's short name (git-stash, force-push, push-main,
    money, real-send, ...) or the profile hard stop's id, made safe; never the command. An uncertain
    rule that gave no decision is recorded with decision "none-uncertain".

Fail closed
    A broken profile (unreadable JSON; a wrong type under guards.* or mainBranches, see
    profile.guard_errors, the key then uses its default; or a hardStops pattern that is invalid,
    longer than MAX_PATTERN chars or slower than PATTERN_SECONDS on this command) records an
    error and asks on every command except a short read-only list (ls, cat, grep, rg, head, tail,
    wc, pwd, cd, `git status|diff|log|show`, ticket-state read commands; no output redirect).
    The list does not cover a read of a `.env*` file (or a glob like `.e*`, or `git show
    <rev>:.env*`) or of a path under ~/.config, ~/.ssh, ~/.aws or ~/.gnupg, or a recursive reader
    given a folder that holds one: a broken profile could be hiding the read-protected entry for
    them. A command that names an env file itself (`.env`, `.env.local`; not .example / .sample /
    .template; not as a write target) is DENIED while the profile is broken. A wrong type
    in another key (modes, verify, paths, ...) only falls back to the default and shows in the
    session banner. A command on which a pattern ran out of time is asked even when it is
    read-only. A command nested deeper than MAX_DEPTH asks. A crash asks (errors.guarded
    fail="closed"). Time: a hook killed by its timeout (15 s) gives no decision, so a command over
    MAX_COMMAND_BYTES (64 KB) or MAX_SEGMENTS (4,000 simple commands) asks before it is read, and
    the whole evaluation runs under EVAL_SECONDS (8 s: checks between simple commands plus a
    SIGALRM backstop, which _timed_search hands back; the alarm is caught around the whole
    evaluation); out of time -> ask (rule time-budget). From a subagent both DENY, so padding a
    command cannot turn a deny into an ask.

How a command is read
    Split into simple commands on `&&`, `||`, `;`, `|`, `&`, newlines and subshell parentheses,
    outside quotes; heredoc bodies and comments skipped; `$( ... )`, backticks, `bash -c`,
    `eval` and runner `-c` scripts read the same way. Leading env assignments, sudo, time,
    command, exec, env, nohup, nice, timeout and shell keywords are stripped. So
    `echo "git stash"` and `grep -rn "git reset --hard" docs` are allowed. Best effort, not a
    shell parser: aliases, functions, `xargs git stash` and scripts on disk are not seen.
    Scripts fed on stdin and inline interpreter code are read as described in rule 20.

Switches (<project>/.claude/switches.json, then switches.local.json, then plugin defaults)
    on = the decision above, ask/deny = that decision instead, off = no opinion. Each reason
    names its switch. A deny anywhere in the command wins over an ask.
    Group switches (hookio.GROUP_SWITCHES, default on; "off" = no opinion for that family only, on
    top of its main switch): prod_db (prodHosts writes, database writes and hosts; for destructive SQL
    "off" turns a deny back into an ask, never no opinion), deploys
    (pushes and merges to main, gh pr merge and merge API calls, run-time refspecs, releases),
    sends_money (real sends and payment calls), secret_files (reads of read-protected files),
    prod_remote (profile rules only: ssh, remote docker, cloud CLIs). A profile hardStops or
    protectedPaths entry with "switch": "<name>" ([a-z0-9_]+) is skipped while that switch is off;
    an unknown name is on. git_destructive, self_protect and egress_guard (secrets leaving) keep
    their own switches; the switch files are harness controls (rule 13: ask, deny from a subagent).

Failure: errors.guarded(fail="closed") records a crash in CLAUDE_PLUGIN_DATA/errors.jsonl and
asks. Bad stdin or a missing command: no opinion.
Output: PreToolUse deny/ask JSON (hookio.pretool_decision); no opinion = no output.
Code: the rules are in hooks/_guard_bash.py, run in this module's namespace from Python's bytecode
cache (a script run as __main__ is compiled from source on every call: ~60 ms here). Lazy
imports: harness_lib.stats (only to record a decision) and _secrets (only for curl / wget).
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_guard_decisions.py' -v
"""

import importlib.machinery
import os
import sys

# The rules live in _guard_bash.py and run in THIS module's namespace (tests and the crash handler
# patch names here), from the bytecode cache: a script run as __main__ is compiled from source on
# every call, ~60 ms for this hook, a loaded module's code is not.
_IMPL = os.path.join(os.path.dirname(os.path.realpath(__file__)), "_guard_bash.py")
try:
    exec(importlib.machinery.SourceFileLoader("_guard_bash", _IMPL).get_code("_guard_bash"), globals())
except Exception as _exc:           # the rules did not load: ask (fail closed), never a silent pass
    if __name__ != "__main__":
        raise
    import json
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "ask",
        "permissionDecisionReason": "Needs your OK: harness guard-bash could not load its rules (%s); "
                                    "reinstall or update the harness plugin." % _exc.__class__.__name__}}))
    sys.exit(0)


def entry():
    """The hook's entry point: a crash is logged and ASKS (fail closed)."""
    errors.guarded("guard-bash", main, fail="closed")
    sys.exit(0)


if __name__ == "__main__":
    entry()
