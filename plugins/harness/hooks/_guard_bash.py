"""The rules of the guard-bash hook (hooks/guard-bash.py holds the documentation and the entry point).

guard-bash.py runs this file's code in its own namespace from Python's bytecode cache, so the
2,900 lines are not compiled from source on every Bash call (a script run as __main__ never is
cached). Do not run or import this file on its own; load hooks/guard-bash.py.
"""

import collections
import fnmatch
import os
import re
import shlex
import signal
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
from harness_lib import hookio as io, profile, errors  # noqa: E402


class _Lazy(object):
    """A module imported on first use: stats and _secrets cost ~40 ms of start-up, and most
    commands need neither (stats only records a decision; _secrets only judges curl / wget)."""

    def __init__(self, name):
        self._name, self._mod = name, None

    def __getattr__(self, attr):
        if self._mod is None:
            import importlib
            self._mod = importlib.import_module(self._name)
        return getattr(self._mod, attr)


stats = _Lazy("harness_lib.stats")
_secrets = _Lazy("_secrets")
_release = _Lazy("_release")

PLACEHOLDER = "__CMD_SUBST__"
MAX_DEPTH = 6
MAX_PATTERN = 2000        # characters in one profile hardStops pattern
PATTERN_SECONDS = 0.2     # time budget for one pattern on one command
EVAL_SECONDS = 8.0        # time budget for the whole command, well under the hook's 15 s timeout
MAX_COMMAND_BYTES = 64 * 1024    # a longer command asks before it is read
MAX_SEGMENTS = 4000              # so does one of more simple commands

ESCAPE_HATCH = ("If the user explicitly asked for this, ask them to run it themselves in a terminal "
                "(VS Code: Ctrl+` opens one; the VS Code chat does not run `!` lines), or in the "
                "terminal version of Claude Code with `! {cmd}`.")

REASON_STASH = (
    "Blocked by harness guard-bash: `git stash` changes the stash stack, which every worktree "
    "of this repo shares; stashing has lost uncommitted work and swapped two agents' changes. "
    "If commits are allowed in this session, commit WIP to your own branch; otherwise ask the "
    "user. To compare with the committed version, read it with `git show HEAD:<path>` into a "
    "scratch file outside the repo. (`git stash list` and `git stash show` are allowed.) "
)
REASON_PUSH = (
    "Blocked by harness guard-bash: a force push (`-f`, `--force` or a `+refspec`) rewrites a "
    "pushed branch that others may have built on. Push to a new branch if pushing is allowed "
    "in this session, or use --force-with-lease only on your own unshared branch. "
)
REASON_RESET = (
    "Blocked by harness guard-bash: `git reset --hard` throws away uncommitted work with no "
    "undo. Use `git restore --staged`/`git restore <file>` for named files, or ask the user. "
)
REASON_CLEAN = (
    "Blocked by harness guard-bash: `git clean -f` deletes untracked files with no undo, "
    "including other agents' new files. Run `git clean -n` and show the user the list. "
)
REASON_RECORD_VERIFY = (
    "Blocked by harness guard-bash: only `verify --ticket <id>` records verification (it calls "
    "`ticket-state record-verify` itself after running the checks). Run "
    "`verify --<tier> --ticket <id>`."
)
ASK_MAIN_PUSH = ("harness guard-bash: this push writes to `{branch}`, a main branch (profile "
                 "mainBranches); merges to main ship to everyone. Confirm the user asked for it.")
ASK_PUSH_WIDE = ("harness guard-bash: `git push {flag}` pushes or deletes more than one feature "
                 "branch. Confirm the user asked for it.")
DENY_MAIN_PUSH = ("harness guard-bash: a subagent cannot push to `{branch}`, a main branch (profile mainBranches): "
                  "{what}. Pushing to main is the owner's call; push your feature branch and return to the "
                  "main session.")
ASK_PUSH_DELETE = ("harness guard-bash: this push deletes a remote branch ({what}). Confirm the "
                   "user asked for it.")
ASK_MERGE_MAIN = ("harness guard-bash: `git merge` while on `{branch}` (a main branch) changes "
                  "main. Confirm the user asked for it.")
ASK_GH_MERGE = ("harness guard-bash: `gh pr merge` merges a pull request (a human merges; "
                "agents never do). Confirm the user asked for it.")
ASK_BRANCH_D = ("harness guard-bash: `git branch -D` deletes a branch even when it is not "
                "merged. Confirm the user asked for it.")
ASK_SQL = ("harness guard-bash: this command carries destructive SQL ({what}). Production is "
           "close: confirm the user asked for it and the target is right.")
DENY_SQL = ("harness guard-bash: this command runs destructive SQL ({what}) against `{host}`, a database host that "
            "is not local: it cannot be undone. Run it yourself if it is really meant, or point it at a local "
            "database.")
ASK_SQL_WRITE = ("harness guard-bash: this command writes ({what}) to `{host}`, a database host that is not "
                 "local. Confirm the user asked for it and the target is right.")
ASK_INSTALL = ("harness guard-bash: this installs {what} from the network, which runs code "
               "nobody reviewed here. Confirm the user asked for it (or add the name to the "
               "profile's guards.installAllow).")
DENY_EGRESS_SECRET = ("harness guard-bash: this {prog} request carries a secret-shaped value "
                      "({types}; value not shown). Secrets must not leave in requests you compose. "
                      "Put the value in the env file and reference it by name, and only on the "
                      "user's explicit instruction.")
DENY_EGRESS_ENV = ("harness guard-bash: this {prog} request carries the literal value of a secret "
                   "from the env file (value and name not shown). Secrets must not leave in "
                   "requests you compose; ask the user first.")
ASK_PROD_WRITE = ("harness guard-bash: this {prog} sends a write ({what}) to a production host "
                  "(profile guards.prodHosts: {host}). Confirm the user asked for it.")
DENY_OWNER_APPLY = ("harness guard-bash: `harness-propose apply` is the person's own step: they read the diff and "
                    "type a code in their own terminal. No agent runs it, also not through a terminal "
                    "wrapper. Tell the user the id and ask them to run it themselves.")
DENY_OWNER_APPLY_CODE = ("harness guard-bash: this loads or runs harness_lib.proposals, the library behind "
                         "`harness-propose apply`. Applying a proposal is the person's own step: they read the diff "
                         "and type a code in their own terminal, and no agent runs it or its library. Tell the user "
                         "the proposal id and ask them to run `harness-propose apply <id>` themselves.")
DENY_PLAN_SUBAGENT = ("harness guard-bash: a subagent cannot approve a ticket plan; the plan approval "
                      "is the owner's go. Return the plan to the main session and let the owner "
                      "approve it there.")
ASK_PLAN = ("harness guard-bash: `ticket-state approve ... plan` records the owner's go on a strict "
            "plan. Approve only if the owner said go (their words go in --user-quote). "
            "(switch: autonomy, on = no prompt)")
DENY_WAIVER_SUBAGENT = ("harness guard-bash: a subagent cannot waive a failing verify tier; a waiver is the "
                        "owner's decision. Return to the main session and let the owner decide there.")
ASK_WAIVER = ("harness guard-bash: `ticket-state approve ... waive-<tier>` records the owner's waiver of a "
              "FAILED verify tier, shown by done-check. Waive only if the owner said so (their words go in "
              "--user-quote, the why in --reason). Always asked, autonomy on or off: an agent never "
              "waives for itself.")
ASK_GIT_WRITE = ("harness guard-bash: `{sub}` changes the repository or its remote. Confirm the "
                 "user wants it.")
ASK_SELF_PROTECT = ("harness guard-bash: this command writes `{rel}`, which controls the harness guards "
                    "(settings, switches, profile, hooks or a check baseline). Confirm the user asked for this change.")
ASK_SELF_HOME = ("harness guard-bash: this command writes `{path}`, {what}, which controls Claude Code or the "
                 "harness outside the project. Confirm the user asked for this change.")
DENY_SELF_PROJECT = ("harness guard-bash: a subagent cannot write `{rel}`; it controls the harness guards "
                     "(settings, switches, profile or hooks). Return to the main session.")
DENY_SELF_HOME = ("harness guard-bash: a subagent cannot write `{path}` ({what}); it controls Claude Code or "
                  "the harness. Return to the main session.")
ASK_SETUP_WRITE = ("harness guard-bash: `harness-setup --write` rewrites your ~/.claude/settings.json "
                   "(auto mode, autoMode lines, status line). Confirm the user asked for it.")
ASK_TICKET_APPROVAL = ("harness guard-bash: this command writes an `APPROVED` line into ticket `{rel}`. "
                       "A plan approval is the owner's go and is recorded only with `ticket-state approve "
                       "<id> plan --user-quote \"...\"`. Confirm the owner said go.")
DENY_TICKET_APPROVAL = ("harness guard-bash: a subagent cannot write an `APPROVED` line into a ticket "
                        "(`{rel}`); the plan approval is the owner's go. Return to the main session.")
ASK_TICKET_RECORD = ("harness guard-bash: this command edits ticket `{rel}` and names a line only ticket-state "
                     "writes (the `kind:` / `parent:` frontmatter, the create record or the scope history); the "
                     "done gate reads them. Use `ticket-state set` / `create`, or confirm the user asked for it.")
DENY_TICKET_RECORD = ("harness guard-bash: a subagent cannot edit the kind, parent, create record or scope "
                      "history of ticket `{rel}`; only ticket-state writes them. Return to the main session.")
DENY_ENV_UPLOAD = ("harness guard-bash: this {prog} request uploads the env file ({how}). Secrets must "
                   "not leave in requests you compose; ask the user first.")
ASK_GH_API = ("harness guard-bash: `gh api {method} {path}` writes a merge, a git ref or a main-branch "
              "setting on the remote. Confirm the user asked for it.")
ASK_PUSH_VAR = ("harness guard-bash: this push's refspec `{ref}` is decided at run time, so it may be a "
                "main branch. Name the branch, or confirm the user asked for it.")
ASK_BROKEN = ("harness guard-bash: harness profile is broken: fix .claude/harness-profile.json ({why}). "
              "Until then every command that is not plainly read-only is asked.")
ASK_TOO_BIG = ("harness guard-bash: this command is too big for the guard to read in time ({what}), so it "
               "cannot tell what it runs. Split it into smaller commands, or confirm the user asked for it.")
ASK_TOO_SLOW = ("harness guard-bash: the guard ran out of time ({n:g} s) reading this command, so it cannot tell "
                "what it runs. Split it into smaller commands, or confirm the user asked for it.")
DENY_BROKEN_ENV = ("harness guard-bash: harness profile is broken: fix .claude/harness-profile.json ({why}). "
                   "Until then a read of an env file is refused: the broken profile could be hiding the "
                   "entry that protects it.")
ASK_TOO_DEEP = ("harness guard-bash: this command nests substitutions or shells deeper than the guard "
                "reads ({n} levels), so it cannot be judged. Confirm the user wants it.")

ASK_SEND = ("harness guard-bash: {what} is a real send: ask the owner. Email, SMS, calls and chat "
            "messages reach real people and cannot be taken back; run it only on the user's explicit "
            "instruction.")

ASK_MONEY = ("harness guard-bash: {what} moves money: ask the owner. Payment APIs and the `stripe` CLI "
             "change real charges, refunds, payouts and balances; run it only on the user's explicit "
             "instruction.")

REASON_DISCARD = (
    "Blocked by harness guard-bash: `{what}` throws away uncommitted changes in the whole tree with no "
    "undo, including other agents' work. Name the files (`git restore <file>`), or ask the user. "
)
REASON_CHMOD = ("harness guard-bash: `chmod {mode}` makes files writable by every user on the machine. Use "
                "the narrowest mode that works (755 for a script, 644 for a file), or confirm the user asked for it.")
REASON_KILL = ("harness guard-bash: `{what}` kills every process a name or port lookup finds, which can include "
               "the editor, other agents' servers and Claude Code itself. Kill the one PID you started, or "
               "confirm the user asked for it.")
DENY_SUB_HISTORY = ("harness guard-bash: a subagent cannot run `git {what}`: it {why} at once, so nothing "
                    "can bring the lost work back. Return to the main session.")
ASK_HISTORY = ("harness guard-bash: `git {what}` rewrites or deletes history and the reflog that could "
               "undo it. Confirm the user asked for it.")
ASK_HOOKS_PATH = ("harness guard-bash: `{what}` points git at another hooks folder, which changes what "
                  "runs on every commit and push. Confirm the user asked for it.")
DENY_HOOKS_PATH = ("harness guard-bash: a subagent cannot change git's hooks folder (`{what}`). Return to "
                   "the main session.")
ASK_PULL_MAIN = ("harness guard-bash: `git pull` of `{ref}` while on `{branch}` (a main branch) merges it "
                 "into main. Confirm the user asked for it.")
ASK_INLINE_RUN = ("harness guard-bash: this {prog} inline script runs a command the guard cannot read (it "
                  "is built at run time, or eval / exec runs text), so it could do anything a shell "
                  "command can. Run the command directly, or confirm the user asked for it.")
ASK_INLINE_NET = ("harness guard-bash: this {prog} inline script opens a network connection (HTTP, socket "
                  "or mail); the guard does not read its method, host or body. Use curl so the request "
                  "can be judged, or confirm the user asked for it.")
ASK_HIDDEN_BLOB = ("harness guard-bash: a blob decoded at run time is fed to `{prog}` ({how}); the guard "
                   "cannot read the command it hides, and a hidden command may be destructive. Decode it "
                   "and run the plain command, or confirm the user asked for it.")
ASK_HIDDEN_BIG = ("harness guard-bash: this command is too big for the guard to read ({what}) and it names "
                  "a destructive action ({word}). Split it into smaller commands, or confirm the user asked "
                  "for it.")
ASK_DEPLOY = ("harness guard-bash: {what} deploys, publishes or changes live infrastructure. Confirm the user "
              "asked for it.")
DENY_WIPE = ("harness guard-bash: {what} would wipe {target}; nothing in a session needs that. Run it yourself "
             "outside Claude if you really mean it.")
ASK_GIT_EXEC = ("harness guard-bash: `{what}` makes git run a command of your choice on later git calls (an "
                "`!` alias, fsmonitor, sshCommand, a credential helper or a filter driver); it changes how the "
                "repo's tooling behaves. Confirm the user asked for it.")
ASK_GUARD_ENV = ("harness guard-bash: `{what}` sets a harness or plugin variable that changes how the guards and "
                 "the harness tools behave. Confirm the user asked for it.")
ASK_GUARD_KILL = ("harness guard-bash: `{what}` stops harness processes (the guards). Confirm the user asked for it.")
DENY_HOME_SECRET = ("harness guard-bash: `{path}` is {what}, a credential in the home folder; no tool or command "
                    "reads, copies or sends it. Ask the user to run what needs it themselves.")
ASK_BRANCH_MOVE_MAIN = ("harness guard-bash: `{what}` moves `{branch}`, a main branch (profile mainBranches), to "
                        "another commit. Confirm the user asked for it.")
SUBAGENT_DENY = (" A subagent cannot do this (owner rule R1: destructive actions are the main session's); "
                 "return to the main session.")
ASK_STDIN_SCRIPT = ("harness guard-bash: a script built at run time is fed to `{prog}` ({how}); the guard "
                    "cannot read what it runs. Save it to a file and read it first, or confirm the user "
                    "asked for it.")
ASK_VAR_COMMAND = ("harness guard-bash: the program `{word}` is a variable set in this same command, which "
                   "hides what runs. Spell the program out, or confirm the user asked for it.")
ASK_ARCHIVE_UPLOAD = ("harness guard-bash: this command archives the project ({what}) and sends it over "
                      "the network ({prog}). Confirm the user asked for it.")
ASK_BRACES = ("harness guard-bash: `{tok}` expands to more brace alternatives than the guard reads, and the "
              "profile protects paths it could name. Spell the paths out, or confirm the user asked for it.")
ASK_UNPARSED = ("harness guard-bash: this command's quoting cannot be read (`{seg}`), so the guard cannot tell "
                "what it runs. Rewrite it with plain quotes, or confirm the user asked for it.")
ASK_GIT_RUN_CONFIG = ("harness guard-bash: `{what}` makes {tool} run a shell command the guard does not read. "
                      "Run the command directly, or confirm the user asked for it.")
ASK_HEREDOC = ("harness guard-bash: {what}; the guard cannot read what it runs. Write the script with a quoted "
               "delimiter (<<'EOF') and plain text, or confirm the user asked for it.")
ASK_BIG_FOLDER = ("harness guard-bash: `{tok}` is a folder outside the project too big to check for "
                  "read-protected files (guards.protectedPaths). Search a narrower folder, or confirm the user "
                  "asked for it.")
ASK_RELEASE = ("harness guard-bash: {what} releases to users (an app build, store submit or over-the-air "
               "update); it cannot be taken back once people install it. Confirm the user asked for it.")

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")
REDIRECT_RE = re.compile(r"^(\d+|&)?(>>|>&|<&|>\||<<<|<<-|<<|<>|>|<)(.*)$", re.S)
SHELL_KEYWORDS = {"{", "}", "!", "if", "then", "else", "elif", "do", "while", "until", "builtin"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
GIT_GLOBAL_OPTS_WITH_ARG = {
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
}

# --------------------------------------------------------------------------------------------
# Splitting a command string into simple commands
# --------------------------------------------------------------------------------------------

def _last_char(buf):
    for chunk in reversed(buf):
        if chunk:
            return chunk[-1]
    return ""


def _skip_heredocs(cmd, i, heredocs):
    """Skip heredoc bodies that start at cmd[i]; return the index after the last terminator."""
    n = len(cmd)
    for delim, strip_tabs in heredocs:
        while i < n:
            end = cmd.find("\n", i)
            line = cmd[i:] if end < 0 else cmd[i:end]
            i = n if end < 0 else end + 1
            if (line.lstrip("\t") if strip_tabs else line) == delim:
                break
    return i


def _read_heredoc_word(cmd, i):
    """Read the heredoc delimiter word at cmd[i]; return (raw text, delimiter, next index)."""
    n = len(cmd)
    start = i
    while i < n and cmd[i] in " \t":
        i += 1
    word = []
    while i < n and cmd[i] not in " \t\n;&|()<>":
        c = cmd[i]
        if c in "'\"":
            j = cmd.find(c, i + 1)
            j = n if j < 0 else j
            word.append(cmd[i + 1:j])
            i = j + 1
        elif c == "\\" and i + 1 < n:
            word.append(cmd[i + 1])
            i += 2
        else:
            word.append(c)
            i += 1
    return cmd[start:i], "".join(word), i


def _find_backtick_end(cmd, i):
    """cmd[i] is a backtick; return the index of the closing one (or len(cmd))."""
    j = i + 1
    while j < len(cmd):
        if cmd[j] == "\\":
            j += 2
            continue
        if cmd[j] == "`":
            return j
        j += 1
    return len(cmd)


def _scan(cmd, i=0, in_subst=False, depth=0):
    """Split cmd (from index i) into simple-command strings.

    Returns (segments, end_index). Commands found inside `$( ... )` and backticks are added to
    the same flat list; their text in the outer command is replaced by a placeholder word.
    With in_subst, scanning stops at the `)` that closes the substitution.
    """
    segments = []
    buf = []
    heredocs = []
    paren_depth = 0
    n = len(cmd)

    def flush():
        text = "".join(buf).strip()
        if text:
            segments.append(text)
        del buf[:]

    def substitution(j):
        """cmd[j:j+2] == '$('; scan the body, return the index after the closing ')'."""
        if depth >= MAX_DEPTH:
            CTX["too_deep"] = True
        inner, end = _scan(cmd, j + 2, in_subst=True, depth=depth + 1)
        if depth < MAX_DEPTH:
            segments.extend(inner)
        return end

    def backticks(j):
        end = _find_backtick_end(cmd, j)
        if depth < MAX_DEPTH:
            inner, _ = _scan(cmd[j + 1:end], 0, depth=depth + 1)
            segments.extend(inner)
        else:
            CTX["too_deep"] = True
        return end + 1

    while i < n:
        c = cmd[i]
        nxt = cmd[i + 1] if i + 1 < n else ""
        if c == "\\":
            if nxt == "\n":
                i += 2
            else:
                buf.append(cmd[i:i + 2])
                i += 2
            continue
        if c == "'":
            j = cmd.find("'", i + 1)
            j = n - 1 if j < 0 else j
            buf.append(cmd[i:j + 1])
            i = j + 1
            continue
        if c == '"':
            part = ['"']
            j = i + 1
            while j < n and cmd[j] != '"':
                if cmd[j] == "\\" and j + 1 < n:
                    part.append(cmd[j:j + 2])
                    j += 2
                elif cmd[j] == "$" and j + 1 < n and cmd[j + 1] == "(":
                    j = substitution(j)
                    part.append(PLACEHOLDER)
                elif cmd[j] == "`":
                    j = backticks(j)
                    part.append(PLACEHOLDER)
                else:
                    part.append(cmd[j])
                    j += 1
            part.append('"')
            buf.append("".join(part))
            i = j + 1
            continue
        if c == "$" and nxt == "(":
            i = substitution(i)
            buf.append(PLACEHOLDER)
            continue
        if c == "`":
            i = backticks(i)
            buf.append(PLACEHOLDER)
            continue
        if c == "#" and (not buf or _last_char(buf).isspace()):
            end = cmd.find("\n", i)
            i = n if end < 0 else end
            continue
        if c == "\n":
            flush()
            i += 1
            if heredocs:
                i = _skip_heredocs(cmd, i, heredocs)
                heredocs = []
            continue
        if c == "<" and nxt == "<" and cmd[i + 2:i + 3] != "<":
            j = i + 2
            strip_tabs = cmd[j:j + 1] == "-"
            if strip_tabs:
                j += 1
            raw, delim, j = _read_heredoc_word(cmd, j)
            buf.append(cmd[i:j - len(raw)] + raw)
            if delim:
                heredocs.append((delim, strip_tabs))
            i = j
            continue
        if c in ";&|":
            prev = _last_char(buf)
            if c == "&" and (prev in ("<", ">") or nxt == ">"):
                buf.append(c)  # redirection such as 2>&1 or &>file
                i += 1
                continue
            if c == "|" and prev == ">":
                buf.append(c)  # >| clobber redirection
                i += 1
                continue
            flush()
            i += 1
            while i < n and cmd[i] in ";&|":
                i += 1
            continue
        if c == "(":
            flush()
            paren_depth += 1
            i += 1
            continue
        if c == ")":
            flush()
            i += 1
            if in_subst and paren_depth == 0:
                return segments, i
            paren_depth = max(0, paren_depth - 1)
            continue
        buf.append(c)
        i += 1
    flush()
    return segments, i


def split_commands(cmd):
    """Return the simple-command strings in cmd, including those inside substitutions."""
    segments, _ = _scan(cmd)
    return segments


# --------------------------------------------------------------------------------------------
# Judging one simple command
# --------------------------------------------------------------------------------------------

SHELL_META = "{*?["       # brace and glob characters: the shell expands them only outside quotes


def _word_meta(segment):
    """[(word, unquoted_meta)] for a segment split the way shlex.split(posix=True) splits it;
    unquoted_meta is True when a brace or glob character of the word stands outside quotes (so the
    shell expands it). None when the segment does not split cleanly."""
    out, cur, meta, inword, i, n = [], [], False, False, 0, len(segment)
    while i < n:
        c = segment[i]
        if c in " \t\r\n":
            if inword:
                out.append(("".join(cur), meta))
                cur, meta, inword = [], False, False
            i += 1
            continue
        inword = True
        if c == "'":
            j = segment.find("'", i + 1)
            if j < 0:
                return None
            cur.append(segment[i + 1:j])
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and segment[j] != '"':
                if segment[j] == "\\" and j + 1 < n and segment[j + 1] in '"\\':
                    j += 1
                cur.append(segment[j])
                j += 1
            if j >= n:
                return None
            i = j + 1
        elif c == "\\":
            if i + 1 >= n:
                return None
            cur.append(segment[i + 1])
            i += 2
        else:
            meta = meta or c in SHELL_META
            cur.append(c)
            i += 1
    if inword:
        out.append(("".join(cur), meta))
    return out


def _note_quoted(segment, argv):
    """Remember the words of this segment whose brace and glob characters all sit inside quotes
    (`"./{a,b}"`, `'*.ts'`, a quoted python -c script): bash expands none of them."""
    if not any(c in segment for c in SHELL_META):
        return
    split = _word_meta(segment)
    if split is None or [w for w, _ in split] != argv:
        return
    for word, meta in split:
        if any(c in word for c in SHELL_META):
            CTX.setdefault("meta_words" if meta else "lit_words", set()).add(word)


def _quoted_literal(word):
    """True when the shell does not expand the braces or globs of `word`: it is (part of) a word
    whose brace and glob characters were all quoted, and of no word with one unquoted."""
    if not word or not any(c in word for c in SHELL_META):
        return False
    if any(word in m for m in CTX.get("meta_words") or ()):
        return False
    return any(word in w for w in CTX.get("lit_words") or ())


def _brace_words(word):
    """profile.brace_expand for a shell word, but a quoted word stays one word."""
    return [word] if _quoted_literal(word) else profile.brace_expand(word)


def _brace_wide(word):
    """True when the word brace-expands to more words than the guard reads (quoted: never)."""
    return bool(PATHISH.search(word)) and not _quoted_literal(word) and \
        profile.brace_count(word) > profile.MAX_BRACE


def _globbed(text, word):
    """True when `text` (the expanded `word`) holds a glob character the shell expands."""
    return bool(profile.GLOB_CHARS.search(text)) and not _quoted_literal(word)


def _tokenize(segment):
    try:
        argv = shlex.split(segment, posix=True)
    except ValueError:
        argv = segment.split()
        CTX.setdefault("unparsed", []).append(segment)
    else:
        _note_quoted(segment, argv)
    out = []
    skip_next = False
    for tok in argv:
        if skip_next:
            skip_next = False
            continue
        m = REDIRECT_RE.match(tok)
        if m:
            if m.group(3) == "":
                skip_next = True
            continue
        out.append(tok)
    return out


SUDO_VALUE_OPTS = ("ugChpUrtDRT", {"--user", "--group", "--close-from", "--host", "--prompt", "--other-user",
                                    "--role", "--type", "--chdir", "--chroot", "--command-timeout"})
ENV_VALUE_OPTS = ("uCSPa", {"--unset", "--chdir", "--split-string", "--argv0"})
CHDIR_OPTS = ("C", "D", "--chdir")          # env -C / --chdir, sudo -D / --chdir: the folder it runs in


def _wrapper_opt(argv, i, opts):
    """One option word of a wrapper at argv[i]: (next index, option, value) for an option that takes
    a value (`-u x`, `-ux`, a short group ending in one: `-iC dir`, `--chdir=d`, `--chdir d`),
    else (next index, None, None)."""
    a, n = argv[i], len(argv)
    short, long = opts
    if a.startswith("--"):
        name, eq, val = a.partition("=")
        if name in long:
            return (i + 1, name, val) if eq else (i + 2, name, argv[i + 1] if i + 1 < n else "")
        return i + 1, None, None
    for j in range(1, len(a)):
        if a[j] in short:
            if j + 1 < len(a):
                return i + 1, a[j], a[j + 1:]
            return i + 2, a[j], argv[i + 1] if i + 1 < n else ""
    return i + 1, None, None


def _split_string(text):
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def _strip_prefixes(argv, chdirs=None):
    """Drop env assignments, wrappers (sudo, time, env, ...) and shell keywords in front. `env -S
    '<command>'` is that command. The folders `env -C` and `sudo -D` run it in are added to
    `chdirs` (a list) when given."""
    i = 0
    n = len(argv)
    while i < n:
        t = argv[i]
        if t in SHELL_KEYWORDS or ENV_ASSIGN_RE.match(t):
            i += 1
        elif t in ("sudo", "env"):
            i += 1
            while i < n and (argv[i].startswith("-") or (t == "env" and ENV_ASSIGN_RE.match(argv[i]))):
                if argv[i] == "--":
                    i += 1
                    break
                if not argv[i].startswith("-") or argv[i] == "-":
                    i += 1
                    continue
                i, opt, value = _wrapper_opt(argv, i, ENV_VALUE_OPTS if t == "env" else SUDO_VALUE_OPTS)
                if opt in CHDIR_OPTS and (opt != "D" or t == "sudo") and (opt != "C" or t == "env") \
                        and chdirs is not None:
                    chdirs.append(value)
                if t == "env" and opt in ("S", "--split-string"):   # the string is the command
                    return _strip_prefixes(_split_string(value) + argv[i:], chdirs)
        elif t == "time":
            i += 1
            while i < n and argv[i] in ("-p", "--"):
                i += 1
        elif t == "command":
            i += 1
            while i < n and argv[i].startswith("-"):
                if argv[i] in ("-v", "-V"):
                    return []  # lookup only, runs nothing
                i += 1
        elif t == "exec":
            i += 1
            while i < n and argv[i].startswith("-"):
                i += 2 if argv[i] == "-a" else 1
        elif t in ("nohup", "busybox", "toybox"):
            i += 1
        elif t == "nice":
            i += 1
            if i < n and argv[i] == "-n":
                i += 2
            elif i < n and argv[i].startswith("-"):
                i += 1
        elif t == "timeout":
            i += 1
            while i < n and argv[i].startswith("-"):
                i += 2 if argv[i] in ("-s", "-k", "--signal", "--kill-after") else 1
            i += 1  # the duration
        else:
            break
    return argv[i:]


# --------------------------------------------------------------------------------------------
# Context for one evaluation (project root, the command's cwd, the profile)
# --------------------------------------------------------------------------------------------

CTX = {"root": None, "cwd": None, "prof": None, "stops": None, "branch": {}, "subagent": False,
       "too_deep": False, "cmd": "", "broken": None, "recorded": set(), "pp": None, "assign": {},
       "cwd_unknown": False, "tmpvars": set(), "oldpwd": None}


def _set_context(root=None, cwd=None):
    root = root or io.project_root()
    CTX["root"] = root
    CTX["cwd"] = cwd or root
    CTX["prof"] = profile.load(root)
    CTX["stops"] = None
    CTX["pp"] = None
    CTX["branch"] = {}
    CTX["broken"] = profile.guard_errors(root)
    if CTX["broken"]:
        _record_once("guard-bash:profile", ValueError("profile broken"))


def _switch(name):
    """io.switch, read once per evaluation (a long command must not re-read the files per segment)."""
    cache = CTX.setdefault("switches", {})
    if name not in cache:
        cache[name] = io.switch(name)
    return cache[name]


def _record_once(component, exc, rule=None, decision=None):
    key = (component, exc.__class__.__name__)
    if key not in CTX["recorded"]:
        CTX["recorded"].add(key)
        errors.record(component, exc, rule=rule, decision=decision)


def _mark_broken(why, component, exc, rule=None, decision=None):
    _record_once(component, exc, rule, decision)
    CTX["broken"] = CTX["broken"] or why


def _prof():
    if CTX["prof"] is None:
        _set_context()
    return CTX["prof"]


def _main_branches():
    mains = _prof().get("mainBranches") or []
    return [m for m in mains if isinstance(m, str) and m]


def _current_branch(cwd):
    cwd = cwd or CTX["cwd"] or CTX["root"]
    if cwd not in CTX["branch"]:
        rc, out, _ = io.run(["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"], timeout=2)
        CTX["branch"][cwd] = out.strip() if rc == 0 else ""
    return CTX["branch"][cwd]


def _hard_stops():
    """The profile's hardStops, compiled once. An invalid or over-long pattern is skipped, logged
    and marks the profile broken (every non-read-only command then asks)."""
    if CTX["stops"] is None:
        stops, clis = [], []
        items = _prof().get("guards", {}).get("hardStops") or []
        if not isinstance(items, list):
            _mark_broken("guards.hardStops is not a list", "guard-bash:hardStops", TypeError("hardStops"))
            items = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sid = io.clean(io.s(item.get("id")) or "unnamed", 60)
            decision = item.get("decision") if item.get("decision") in ("ask", "deny") else "ask"
            sub = item.get("subagentDecision") if item.get("subagentDecision") in ("ask", "deny") else decision
            sw = item.get("switch") if isinstance(item.get("switch"), str) else None
            reason = io.clean(io.s(item.get("reason")) or "matches a profile hard stop", 400)
            if item.get("kind") == "cli":
                if isinstance(item.get("program"), list):
                    clis.append((sid, dict(item), decision, reason, sub, sw))
                continue
            pattern = io.s(item.get("pattern"))
            if not pattern:
                continue
            if len(pattern) > MAX_PATTERN:
                _mark_broken("hard stop `%s` pattern is longer than %d characters" % (sid, MAX_PATTERN),
                             "guard-bash:hardStops", ValueError("pattern too long"))
                continue
            try:
                rx = re.compile(pattern)
            except re.error as exc:
                _mark_broken("hard stop `%s` has an invalid regex" % sid, "guard-bash:hardStops", exc)
                continue
            match = item.get("match", "command")
            if match not in ("command", "raw"):
                _mark_broken("hard stop `%s` has match `%s` (command or raw)" % (sid, io.clean(io.s(match), 20)),
                             "guard-bash:hardStops", ValueError("match"))
                continue
            stops.append((sid, rx, decision, reason, match, sub, sw))
        CTX["stops"] = stops
        CTX["cli_stops"] = clis
    return CTX["stops"]


class _PatternTimeout(Exception):
    pass


class _OutOfTime(BaseException):
    """The whole-evaluation budget ran out (a BaseException, so no `except Exception` in a rule
    swallows it). evaluate() turns it into an ask: a hook killed by its timeout gives no decision."""


def _on_alarm(signum, frame):
    raise _PatternTimeout()


def _on_budget(signum, frame):
    raise _OutOfTime()


def _alarm_ok():
    return hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()


def _check_time():
    """Cooperative check of the evaluation budget (between simple commands and whole-command passes)."""
    deadline = CTX.get("deadline")
    if deadline and time.monotonic() > deadline:
        raise _OutOfTime()


def _timed_search(rx, text):
    """rx.search(text) under a PATTERN_SECONDS budget of CPU time (ITIMER_PROF / SIGPROF, main
    thread, POSIX). Raises _PatternTimeout when the budget runs out. Elsewhere it runs without a
    budget. CPU time, not the wall clock (#80, hardStops-timeout): on a loaded machine (several
    agents, a test suite) a linear pattern can wait longer than its budget while using a fraction of
    it, and a timeout marks the profile broken. The evaluation's own wall-clock budget
    (EVAL_SECONDS, SIGALRM) is a separate timer and still stops a search that runs too long."""
    if not _alarm_ok():
        return rx.search(text)
    old = signal.signal(signal.SIGPROF, _on_alarm)
    try:
        signal.setitimer(signal.ITIMER_PROF, PATTERN_SECONDS)      # armed inside the try: always disarmed
        return rx.search(text)
    finally:
        signal.setitimer(signal.ITIMER_PROF, 0)
        signal.signal(signal.SIGPROF, old if old is not None else signal.SIG_DFL)


# A checker returns None, a bare reason string (deny + escape hatch, git_destructive) or a
# Decision.
# `rule` is a short token for the stats log (hook_decision.rule): never command text.
Decision = collections.namedtuple("Decision", "decision reason hatch group rule family",
                                  defaults=(None, None, None))

# Group switches (hookio.GROUP_SWITCHES, default on): each built-in family below can be turned off
# on its own ("off" in .claude/switches.json or switches.local.json, which agents cannot edit), on
# top of its main switch (hard_stops ...). A profile rule's own "switch" works the same way.
# destructive-sql is not here: with prod_db off its deny on a remote host turns back into an ask
# (owner decision, 0.3.0), never into no opinion; _sql_decision applies that switch itself.
RULE_FAMILY = {"money": "sends_money", "real-send": "sends_money",
               "prod-write": "prod_db", "db-write": "prod_db", "db-host": "prod_db",
               "release": "deploys", "push-main": "deploys", "merge-main": "deploys", "gh-pr-merge": "deploys",
               "gh-api-write": "deploys", "push-variable-ref": "deploys"}

REASON_GROUPS = {REASON_STASH: "git_destructive", REASON_PUSH: "git_destructive",
                 REASON_RESET: "git_destructive", REASON_CLEAN: "git_destructive"}
REASON_RULES = {REASON_STASH: "git-stash", REASON_PUSH: "force-push", REASON_RESET: "reset-hard",
                REASON_CLEAN: "clean-force"}
def _token(text):
    """The stats rule token for a hard stop or protected path id (stats.rule_token: lowercase,
    [a-z0-9_-], at most 41 characters, so stats' RULE_RE accepts it)."""
    return stats.rule_token(io.s(text), "hard-stop")
GIT_WRITE_SUBS = {"add", "commit", "push", "merge"}


# --------------------------------------------------------------------------------------------
# git
# --------------------------------------------------------------------------------------------

def _check_git_stash(args):
    if not args:
        return REASON_STASH
    if args[0] in ("list", "show", "-h", "--help"):
        return None
    return REASON_STASH


def _push_info(args):
    info = {"force": False, "wide": "", "delete": False, "pos": [], "repo": False}
    opts_done = False
    i = 0
    while i < len(args):
        a = args[i]
        if not opts_done and a == "--":
            opts_done = True
        elif not opts_done and a.startswith("--"):
            name = a.split("=", 1)[0]
            if name == "--force":
                info["force"] = True
            elif name in ("--all", "--mirror", "--branches"):
                info["wide"] = info["wide"] or name
            elif name == "--delete":
                info["delete"] = True
            elif name in ("--push-option", "--repo", "--receive-pack", "--exec") and "=" not in a:
                i += 1
            if name == "--repo":
                info["repo"] = True
        elif not opts_done and a.startswith("-") and len(a) > 1:
            letters = a[1:]
            for k, ch in enumerate(letters):
                if ch == "f":
                    info["force"] = True
                elif ch == "d":
                    info["delete"] = True
                elif ch == "o":
                    if k == len(letters) - 1:
                        i += 1
                    break
        else:
            if a.startswith("+"):
                info["force"] = True
            info["pos"].append(a)
        i += 1
    return info


def _strip_heads(ref):
    return ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref


def _main_push(branch, ask):
    """A push that writes or deletes main: `ask` in the main session, deny from a subagent (owner
    decision, 0.3.0)."""
    if CTX.get("subagent"):
        what = "it deletes it" if ask.rule == "push-delete" else "it writes it"
        return Decision("deny", DENY_MAIN_PUSH.format(branch=io.clean(branch, 80), what=what), False, "hard_stops",
                        rule="push-main")
    return ask._replace(rule="push-main")      # R1: deleting a main branch keeps its ask (push-delete does not)


def _check_git_push(args, cwd):
    info = _push_info(args)
    if info["force"]:
        return REASON_PUSH
    mains = _main_branches()
    if info["wide"]:
        return Decision("ask", ASK_PUSH_WIDE.format(flag=info["wide"]), False, "hard_stops", rule="push-wide")
    refspecs = info["pos"] if info["repo"] else info["pos"][1:]
    if info["delete"]:
        what = ", ".join(refspecs) or "--delete"
        ask = Decision("ask", ASK_PUSH_DELETE.format(what=io.clean(what, 120)), False, "hard_stops", rule="push-delete")
        names = [_word_values(r) for r in refspecs]       # `B=feat/x; git push origin --delete "$B"` (#80)
        hit = next((_strip_heads(v.lstrip(":")) for vals in names for v in vals or []
                    if _strip_heads(v.lstrip(":")) in mains), None)
        if not hit and any(vals is None for vals in names):
            return ask._replace(rule="push-variable-ref")      # a run-time name could be main (R1)
        return _main_push(hit, ask) if hit else ask
    found = None
    for raw in refspecs:
        values = _word_values(raw)     # every value a name this command binds can hold (#80)
        if values is None and raw.startswith(":"):
            return Decision("ask", ASK_PUSH_DELETE.format(what=io.clean(raw, 120)), False, "hard_stops",
                            rule="push-variable-ref")      # R1, as --delete above
        if values is None:
            return Decision("ask", ASK_PUSH_VAR.format(ref=io.clean(raw, 80)), False, "hard_stops", rule="push-variable-ref")
        for ref in values:
            d = _check_push_ref(ref, mains, cwd)
            if d and d.rule == "push-main":
                return d
            found = found or d
    if found:
        return found
    if not refspecs:
        cur = _current_branch(cwd)
        if cur in mains:
            return _main_push(cur, Decision("ask", ASK_MAIN_PUSH.format(branch=cur), False, "hard_stops",
                                            rule="push-main"))
    return None


def _check_push_ref(ref, mains, cwd):
    """The decision for one refspec with no run-time name left in it (a `$(...)` may remain)."""
    if ref.startswith(":"):
        ask = Decision("ask", ASK_PUSH_DELETE.format(what=io.clean(ref, 120)), False, "hard_stops",
                       rule="push-delete")
        if _strip_heads(ref[1:]) in mains:
            return _main_push(_strip_heads(ref[1:]), ask)
        return ask
    dst = ref.split(":", 1)[1] if ":" in ref else ref
    if PLACEHOLDER in dst:
        if not _only_branch_queries(CTX.get("cmd") or ""):
            return Decision("ask", ASK_PUSH_VAR.format(ref=io.clean(ref.replace(PLACEHOLDER, "$(...)"), 80)),
                            False, "hard_stops", rule="push-variable-ref")
        dst = dst.replace(PLACEHOLDER, _current_branch(cwd))
    if dst in ("HEAD", "@"):
        dst = _current_branch(cwd)
    dst = _strip_heads(dst)
    if dst in mains:
        return _main_push(dst, Decision("ask", ASK_MAIN_PUSH.format(branch=dst), False, "hard_stops",
                                        rule="push-main"))
    return None


SUBST_BODY_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
BRANCH_QUERY_RE = re.compile(r"^\s*git\s+(?:branch\s+--show-current|rev-parse\s+--abbrev-ref\s+HEAD|"
                             r"symbolic-ref\s+(?:--short\s+HEAD|HEAD\s+--short))\s*$")


def _only_branch_queries(cmd):
    """True when every $(...) / backtick body in cmd is a current-branch query."""
    bodies = [m.group(1) if m.group(1) is not None else m.group(2) for m in SUBST_BODY_RE.finditer(cmd)]
    return bool(bodies) and all(BRANCH_QUERY_RE.match(b) for b in bodies)


def _check_git_reset(args):
    for a in args:
        if a == "--":
            break
        if a == "--hard":
            return REASON_RESET
    return None


def _check_git_clean(args):
    force = False
    dry_run = False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a == "--force":
            force = True
        elif a == "--dry-run":
            dry_run = True
        elif a in ("--exclude",):
            i += 1
        elif a.startswith("-") and not a.startswith("--") and len(a) > 1:
            letters = a[1:]
            for k, ch in enumerate(letters):
                if ch == "f":
                    force = True
                elif ch == "n":
                    dry_run = True
                elif ch == "e":
                    if k == len(letters) - 1:
                        i += 1
                    break
        i += 1
    return REASON_CLEAN if force and not dry_run else None


def _check_git_merge(args, cwd):
    if args and args[0] in ("--abort", "--continue", "--quit", "-h", "--help"):
        return None
    cur = _current_branch(cwd)
    if cur and cur in _main_branches():
        return Decision("ask", ASK_MERGE_MAIN.format(branch=cur), False, "hard_stops", rule="merge-main")
    return None


DENY_BRANCH_MAIN = ("harness guard-bash: a subagent cannot {what} `{branch}`, a main branch (profile "
                    "mainBranches). Return to the main session.")


def _check_git_branch(args):
    force_delete = delete = force = move = False
    pos, after = [], False
    for a in args:
        if after or not a.startswith("-") or a == "-":
            pos.append(a)
            continue
        if a == "--":
            after = True
        elif a == "--delete":
            delete = True
        elif a == "--force":
            force = True
        elif a in ("--move", "--copy"):
            move = True
        elif a.startswith("-") and not a.startswith("--"):
            if "D" in a[1:]:
                force_delete = True
            if "d" in a[1:]:
                delete = True
            if "f" in a[1:]:
                force = True
            if "M" in a[1:] or "C" in a[1:]:
                force, move = True, True
    mains = _main_branches()

    def main_of(word):
        """The main branch `word` names, its value when it is a name this command binds (#80)."""
        return next((v for v in _word_values(word) or [] if v in mains), None) if word else None

    if CTX.get("subagent"):        # owner decision, 0.3.0: a subagent never resets or deletes main
        hit, what = None, None
        if force_delete or (delete and force):
            hit, what = next((main_of(p) for p in pos if main_of(p)), None), "force-delete"
        elif force and move:
            hit, what = main_of(pos[-1] if pos else ""), "overwrite"
        elif force and not delete:
            hit, what = main_of(pos[0] if pos else ""), "force-move"
        if hit:
            return Decision("deny", DENY_BRANCH_MAIN.format(what=what, branch=io.clean(hit, 80)), False, "hard_stops",
                            rule="branch-main")
    if force and not delete and not force_delete:   # `git branch -f|-M|-C <main> ...` in the main session
        hit = main_of(pos[-1] if pos else "") if move else main_of(pos[0] if pos else "")
        if hit:
            return Decision("ask", ASK_BRANCH_MOVE_MAIN.format(what="git branch -f " + io.clean(hit, 60),
                                                               branch=io.clean(hit, 60)),
                            False, "hard_stops", rule="branch-main")
    if force_delete or (delete and force):        # R1: a main branch (or a run-time name) keeps its ask
        main = any(main_of(p) or _word_values(p) is None for p in pos)
        return Decision("ask", ASK_BRANCH_D, False, "hard_stops", rule="branch-main" if main else "branch-force-delete")
    return None


def _is_git_write(sub, args):
    if sub in GIT_WRITE_SUBS:
        return True
    if sub == "checkout":
        return "-b" in args or "-B" in args
    if sub == "switch":
        return any(a in ("-c", "-C", "--create", "--force-create") for a in args)
    return False


WIPE_SPECS = {":/", ":/:", ":(top)", ":(top).", "*", ":*", ":(glob)**", "**"}
PULL_VALUE_OPTS = {"-s", "--strategy", "-X", "--strategy-option", "--depth", "--deepen", "--shallow-since",
                   "--shallow-exclude", "-o", "--server-option", "--upload-pack", "--negotiation-tip",
                   "--refmap", "-j", "--jobs", "--recurse-submodules-default"}
HISTORY_SUBS = {"update-ref": "update-ref", "filter-branch": "filter-branch", "filter-repo": "filter-repo"}
GIT_CONFIG_READS = {"--get", "--get-all", "--get-regexp", "--get-urlmatch", "-l", "--list", "get", "list",
                    "--show-origin", "--show-scope", "--name-only"}
GIT_CONFIG_WRITES = {"--unset", "--unset-all", "unset", "set", "--add", "--replace-all", "--rename-section",
                     "--remove-section", "rename-section", "remove-section", "--edit", "-e", "edit"}


def _split_flags(args):
    """(flags, positionals) of a git subcommand: short groups split into letters, long options
    without their `=value`, words after `--` always positional."""
    flags, pos, after = set(), [], False
    for a in args:
        if after or a == "-" or not a.startswith("-"):
            pos.append(a)
        elif a == "--":
            after = True
        elif a.startswith("--"):
            flags.add(a.split("=", 1)[0])
        else:
            flags.update("-" + c for c in a[1:])
    return flags, pos


def _wipes_tree(spec):
    """A pathspec that names the whole tree (or the folder the command runs in)."""
    return spec in WIPE_SPECS or os.path.normpath(spec) in (".", "..")


def _check_git_discard(sub, args):
    """`git checkout .` / `-- .` / `-f`, `git restore .` (worktree), `git switch -f|--discard-changes`:
    uncommitted work in the whole tree is lost (deny, git_destructive)."""
    flags, pos = _split_flags(args)
    if flags & {"-h", "--help", "-p", "--patch"}:
        return None
    what = None
    if sub == "switch" and flags & {"-f", "--force", "--discard-changes"}:
        what = "git switch " + ("--discard-changes" if "--discard-changes" in flags else "--force")
    elif sub == "checkout" and flags & {"-f", "--force"}:
        what = "git checkout --force"
    elif sub in ("checkout", "restore") and any(_wipes_tree(p) for p in pos):
        if sub == "restore" and flags & {"-S", "--staged"} and not flags & {"-W", "--worktree"}:
            return None           # the index only: no work is lost
        what = "git %s %s" % (sub, next(p for p in pos if _wipes_tree(p)))
    if not what:
        return None
    return Decision("deny", REASON_DISCARD.format(what=what), True, "git_destructive", rule="discard-changes")


IMMEDIATE = {"now", "all"}


def _expire_now(args, names):
    """True when an `--expire`-style option in `names` is set to now / all (`--prune=now`)."""
    for k, a in enumerate(args):
        name, eq, val = a.partition("=")
        if name in names:
            val = val if eq else (args[k + 1] if k + 1 < len(args) else "")
            if val.strip().lower() in IMMEDIATE:
                return True
    return False


def _sub_history_deny(what, why):
    return Decision("deny", DENY_SUB_HISTORY.format(what=what, why=why), False, "git_destructive", rule="prune-now")


def _check_git_prune(sub, args):
    """From a subagent (owner decision, 0.3.0): `git gc --prune=now|all` and `git prune` (no
    --expire: it prunes every unreachable object now; -n is a dry run) deny. The main session and
    a dated prune stay free."""
    if not CTX.get("subagent") or any(a in ("-h", "--help", "-n", "--dry-run") for a in args):
        return None
    if sub == "gc" and _expire_now(args, {"--prune"}):
        return _sub_history_deny("gc --prune=now", "deletes unreachable commits")
    if sub == "prune" and not any(a.startswith("--expire") for a in args):
        return _sub_history_deny("prune", "deletes unreachable commits")
    return None


def _main_ref_move(sub, args):
    """From a subagent: `git checkout -B <main> ...`, `git switch -C <main> ...` and `git update-ref
    [-d] refs/heads/<main> ...` move or delete main like `git branch -f|-D <main>`: deny."""
    if not CTX.get("subagent"):
        return None
    mains = _main_branches()
    hit = None
    if sub in ("checkout", "switch"):
        flags = ("-B",) if sub == "checkout" else ("-C", "--force-create")
        for k, a in enumerate(args[:-1]):
            if a in flags and args[k + 1] in mains:
                hit = args[k + 1]
    elif sub == "update-ref":
        pos = [a for a in args if not a.startswith("-")]
        if pos and _strip_heads(pos[0]) in mains and pos[0].startswith("refs/heads/"):
            hit = _strip_heads(pos[0])
    if hit:
        return Decision("deny", DENY_BRANCH_MAIN.format(what="move or delete", branch=io.clean(hit, 80)), False,
                        "hard_stops", rule="branch-main")
    return None


def _check_git_history(sub, args):
    """`git reflog expire|delete`, `git update-ref`, `git filter-branch`, `git filter-repo`: ask.
    `reflog expire --expire[-unreachable]=now|all` from a subagent: deny."""
    if any(a in ("-h", "--help") for a in args):
        return None
    if sub == "update-ref":
        found = _main_ref_move(sub, args)
        if found:
            return found
    if sub == "reflog":
        words = [a for a in args if not a.startswith("-")]
        if not words or words[0] not in ("expire", "delete"):
            return None
        if CTX.get("subagent") and words[0] == "expire" and _expire_now(args, {"--expire", "--expire-unreachable"}):
            return _sub_history_deny("reflog expire --expire=now", "drops the reflog that could undo a rewrite")
        what = "reflog " + words[0]
    elif sub in HISTORY_SUBS:
        what = HISTORY_SUBS[sub]
    else:
        return None
    return Decision("ask", ASK_HISTORY.format(what=what), False, "git_destructive", rule="history-rewrite")


def _hooks_path_decision(what):
    if CTX.get("subagent"):
        return Decision("deny", DENY_HOOKS_PATH.format(what=what), False, None, rule="hooks-path")
    return Decision("ask", ASK_HOOKS_PATH.format(what=what), False, "self_protect", rule="hooks-path")


def _check_git_config(args):
    """`git config [--global] core.hooksPath <dir>` (or set / unset / --unset): ask; a read
    (`--get`, no value) is free."""
    keys = [k for k, a in enumerate(args) if a.lower() == "core.hookspath"]
    if not keys or any(a in GIT_CONFIG_READS for a in args):
        return None
    k = keys[0]
    rest = [a for a in args[k + 1:] if not a.startswith("-")]
    if rest or any(a in GIT_CONFIG_WRITES for a in args[:k]):
        return _hooks_path_decision("git config core.hooksPath")
    return None


GIT_CONFIG_VALUE_OPTS = {"-f", "--file", "--blob", "--type", "--default", "--comment", "--value", "--url"}
GIT_CONFIG_NO_SET = {"--unset", "--unset-all", "unset", "--remove-section", "remove-section"}
GIT_EXEC_SECTIONS = re.compile(r"(?i)^(?:alias|core|credential|include|includeif|uploadpack|gpg|diff|merge|"
                               r"filter)(?:\.|$)")


def _git_config_words(args):
    """The positional words of `git config <args>`: the values of options that take one (`-f x`,
    `--type bool`) are not the key, and git 2.46's `set` subcommand word is dropped."""
    pos, i = [], 0
    while i < len(args):
        a = args[i]
        if a in GIT_CONFIG_VALUE_OPTS:
            i += 2
            continue
        if not a.startswith("-"):
            pos.append(a)
        i += 1
    return pos[1:] if pos[:1] == ["set"] else pos


def _git_alias_hides_a_rule(value):
    """True when a stored (non-`!`) alias expands to a git command a guard rule decides on: the
    later `git <alias>` is never expanded by the guard, so the alias is judged when it is written."""
    try:
        words = shlex.split(value)
    except ValueError:
        return True
    if not words:
        return False
    saved = dict(CTX.get("branch") or {})
    try:
        hit = _check_git_sub(["git"] + words)
    finally:
        CTX["branch"] = saved
    hits = hit if isinstance(hit, (list, tuple)) and not isinstance(hit, Decision) else [hit]
    return any(h and getattr(h, "rule", None) != "git-write" for h in hits)


def _check_git_config_write(args):
    """`git config [set] [--file F] <key> <value>` that makes git run a command (git-exec-config,
    a control; git-run-config for a pager or an editor); a read or an unset is free."""
    if any(a in GIT_CONFIG_READS or a in GIT_CONFIG_NO_SET for a in args):
        return None
    pos = _git_config_words(args)
    if any(a in ("--rename-section", "rename-section") for a in args) or pos[:1] == ["rename-section"]:
        names = [p for p in pos if p != "rename-section"]
        if len(names) >= 2 and GIT_EXEC_SECTIONS.match(names[1]):
            return _git_run_config_decision("git config rename-section " + io.clean(names[1], 40), "alias.x")
        return None
    if len(pos) < 2 or pos[0].lower() == "core.hookspath":
        return None
    key, value = pos[0], pos[1]
    if _git_run_config(key, value):
        return _git_run_config_decision("git config " + io.clean(key, 40), key)
    if key.lower().startswith("alias.") and _git_alias_hides_a_rule(value):
        return _git_run_config_decision("git config " + io.clean(key, 40), key)
    return None


def _check_git_pull(args, cwd):
    """`git pull <remote> <branch>` while on a main branch, when <branch> is not a main branch: it
    merges (or rebases) that branch into main. A plain `git pull` (sync main) stays free."""
    mains = _main_branches()
    cur = _current_branch(cwd)
    if not cur or cur not in mains or any(a in ("-h", "--help") for a in args):
        return None
    pos, i = [], 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and a != "-":
            i += 2 if a in PULL_VALUE_OPTS else 1
            continue
        pos.append(a)
        i += 1
    for ref in pos[1:]:
        src = _strip_heads(ref.lstrip("+").split(":", 1)[0])
        if src and src not in mains:
            return Decision("ask", ASK_PULL_MAIN.format(ref=io.clean(src, 80), branch=cur), False, "hard_stops",
                            rule="merge-main")
    return None


GIT_RUN_KEYS = re.compile(r"(?i)^(?:core\.(?:pager|sshcommand|editor|fsmonitor|askpass|gitproxy)|"
                          r"credential(?:\..*)?\.helper|diff\.external|sequence\.editor|gpg(?:\.\w+)?\.program|"
                          r"(?:diff|merge|filter)\..+\.(?:textconv|command|driver|clean|smudge|process)|"
                          r"pager\..+|uploadpack\.packobjectshook|alias\..+|include\.path|includeif\..+\.path)$")
SAFE_PAGERS = {"", "cat", "less", "less -r", "less -R", "less -FRX", "more", "false", "true"}


GIT_EXEC_KEYS = re.compile(r"(?i)^(?:alias\..+|core\.(?:fsmonitor|sshcommand|askpass|gitproxy|hookspath)|"
                           r"credential(?:\..*)?\.helper|uploadpack\.packobjectshook|"
                           r"(?:diff|merge|filter)\..+\.(?:textconv|command|driver|clean|smudge|process)|"
                           r"gpg(?:\.\w+)?\.program|include\.path|includeif\..+\.path)$")


def _git_config_rule(key):
    """git-exec-config (a control: ask, deny from a subagent) for a setting that runs a command on
    every later git call; git-run-config (uncertain) for a pager or an editor."""
    return "git-exec-config" if GIT_EXEC_KEYS.match(key) else "git-run-config"


def _git_run_config_decision(what, key):
    rule = _git_config_rule(key)
    if rule == "git-exec-config":
        return Decision("ask", ASK_GIT_EXEC.format(what=io.clean(what, 60)), False, "self_protect", rule=rule)
    return Decision("ask", ASK_GIT_RUN_CONFIG.format(what=what, tool="git"), False, "hard_stops", rule=rule)


def _git_run_config(key, value):
    """True when git config `key=value` makes git run a command (an `!` alias, a pager, an editor,
    an ssh command, a credential helper, a diff / filter driver)."""
    if not GIT_RUN_KEYS.match(key):
        return False
    if key.lower().startswith("alias."):
        return value.lstrip().startswith("!")
    return value.strip() not in SAFE_PAGERS


def _git_alias_expanded(argv):
    """`git -c alias.p='push --force' p origin x` -> the argv git runs (`git push --force origin x`)."""
    aliases, i = {}, 1
    while i < len(argv) and argv[i].startswith("-"):
        if argv[i] == "-c" and i + 1 < len(argv) and argv[i + 1].lower().startswith("alias."):
            key, _, value = argv[i + 1].partition("=")
            if not value.lstrip().startswith("!"):
                aliases[key[len("alias."):]] = value
        i += 2 if argv[i] in GIT_GLOBAL_OPTS_WITH_ARG else 1
    if i < len(argv) and argv[i] in aliases:
        try:
            return argv[:i] + shlex.split(aliases[argv[i]]) + argv[i + 1:]
        except ValueError:
            return None
    return None


def _git_global_configs(argv):
    """(option, key, value) for each `-c key=value` and `--config-env[=]key=VAR` before git's
    subcommand; value is None for --config-env (an environment variable gives it at run time)."""
    out, i = [], 1
    while i < len(argv) and argv[i].startswith("-"):
        a = argv[i]
        spec = argv[i + 1] if a in ("-c", "--config-env") and i + 1 < len(argv) else (
            a[len("--config-env="):] if a.startswith("--config-env=") else None)
        if spec is not None and "=" in spec:
            key, _, value = spec.partition("=")
            out.append(("-c" if a == "-c" else "--config-env", key, value if a == "-c" else None))
        i += 2 if a in GIT_GLOBAL_OPTS_WITH_ARG else 1
    return out


def _check_git(argv):
    """The git rules; a `-c` or `--config-env` setting that runs a command asks unless a rule found more."""
    expanded = _git_alias_expanded(argv)
    if expanded:
        argv = expanded
    found = _check_git_sub(argv)
    if found and (not isinstance(found, Decision) or found.decision == "deny"):
        return found
    weak = found if found and (found.rule == "git-write" or io.RULE_POLICY.get(found.rule) == "uncertain") else None
    strong = None if weak else found      # an opt-in or uncertain ask never hides a setting that runs a command
    for opt, key, value in _git_global_configs(argv):
        if key.lower() == "core.hookspath":
            continue                                    # _check_git_sub's hooks-path decision
        if value is None and GIT_EXEC_KEYS.match(key):  # --config-env: the value is not in the text
            return strong or _git_run_config_decision("git --config-env " + io.clean(key, 40), key)
        if value is not None and _git_run_config(key, value):
            return strong or _git_run_config_decision("git -c " + io.clean(key, 40), key)
    return found


# git accepts any unique abbreviation of a long option (`git reset --har` is --hard). Per
# subcommand, the long options the git rules read, most dangerous first: any abbreviation (one
# letter is enough for git: `git reset --h` is --hard) that is a prefix of one of them is read as
# the first it fits. A prefix several fit is ambiguous to git too (git refuses it), so reading it
# as the most dangerous never frees a command that would run.
GIT_LONG_OPTS = {
    "push": ("--force", "--delete", "--mirror", "--all", "--branches", "--force-with-lease",
             "--force-if-includes", "--repo", "--push-option", "--receive-pack", "--exec", "--dry-run", "--help"),
    "reset": ("--hard", "--merge", "--keep", "--soft", "--mixed", "--help"),
    "clean": ("--force", "--exclude", "--dry-run", "--help"),
    "branch": ("--delete", "--force", "--move", "--copy", "--help"),
    "checkout": ("--force", "--patch", "--help"),
    "switch": ("--force", "--discard-changes", "--force-create", "--create", "--help"),
    "restore": ("--worktree", "--staged", "--source", "--patch", "--help"),
    "gc": ("--prune", "--help"),
    "prune": ("--expire", "--dry-run", "--help"),
    "reflog": ("--expire", "--expire-unreachable", "--all", "--dry-run", "--help"),
    "stash": ("--help",),
}


def _git_long_expanded(sub, args):
    """args with each abbreviated long option (before `--`) written out in full (GIT_LONG_OPTS)."""
    names = GIT_LONG_OPTS.get(sub)
    if not names:
        return args
    out, done = [], False
    for a in args:
        if done or not a.startswith("--") or a == "--":
            done = done or a == "--"
            out.append(a)
            continue
        name, eq, value = a.partition("=")
        if name not in names and len(name) >= 3:          # `--` + at least one letter
            fits = [n for n in names if n.startswith(name)]
            if fits:
                name = fits[0]
        out.append(name + eq + value)
    return out


def _check_git_sub(argv):
    cwd = CTX["cwd"] or CTX["root"]
    i = 1
    while i < len(argv) and argv[i].startswith("-"):
        if argv[i] == "-C" and i + 1 < len(argv):
            cwd = io.resolve(argv[i + 1], cwd or os.getcwd())
        if argv[i] == "-c" and i + 1 < len(argv) and argv[i + 1].lower().startswith("core.hookspath="):
            return _hooks_path_decision("git -c core.hooksPath=...")
        if (argv[i] == "--config-env" and i + 1 < len(argv) and argv[i + 1].lower().startswith("core.hookspath=")) \
                or argv[i].lower().startswith("--config-env=core.hookspath="):
            return _hooks_path_decision("git --config-env core.hooksPath=...")
        i += 2 if argv[i] in GIT_GLOBAL_OPTS_WITH_ARG else 1
    if i >= len(argv):
        return None
    sub, args = argv[i], _git_long_expanded(argv[i], argv[i + 1:])
    if sub in ("checkout", "restore", "switch"):
        found = _check_git_discard(sub, args) or _main_ref_move(sub, args)
        if found:
            return found
        if sub in ("checkout", "restore"):
            for spec in _split_flags(args)[1]:
                rel = _protected_rel(spec, cwd)
                if rel:                     # `git checkout -- .claude/settings.json` rewrites a control
                    return _self_protect_decision(rel)
    if sub in ("rm", "mv", "apply", "am"):
        found = _check_git_file_writes(sub, args, cwd, CTX.get("reds") or ())
        if found:
            return found
    if sub in ("reflog",) or sub in HISTORY_SUBS:
        return _check_git_history(sub, args)
    if sub in ("gc", "prune"):
        return _check_git_prune(sub, args)
    if sub == "symbolic-ref":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 2 and pos[1].startswith("refs/heads/") and _strip_heads(pos[1]) in _main_branches():
            return Decision("ask", ASK_BRANCH_MOVE_MAIN.format(what="git symbolic-ref " + io.clean(" ".join(pos[:2]), 80),
                                                               branch=io.clean(_strip_heads(pos[1]), 60)),
                            False, "hard_stops", rule="branch-main")
    if sub == "config":
        found = _check_git_config_write(args)
        if found:
            return found
        return _check_git_config(args)
    if sub == "pull":
        found = _check_git_pull(args, cwd)
        if found:
            return found
    if sub == "stash":
        found = _check_git_stash(args)
    elif sub == "push":
        found = _check_git_push(args, cwd)
    elif sub == "reset":
        found = _check_git_reset(args)
    elif sub == "clean":
        found = _check_git_clean(args)
    elif sub == "merge":
        found = _check_git_merge(args, cwd)
    elif sub == "branch":
        found = _check_git_branch(args)
    else:
        found = None
        if sub in ("checkout", "switch"):
            _note_branch_change(sub, args, cwd)
    if found:
        return found
    if _is_git_write(sub, args):
        label = "git " + sub + (" " + args[0] if sub in ("checkout", "switch") and args else "")
        return Decision("ask", ASK_GIT_WRITE.format(sub=label), False, "git_write_prompts", rule="git-write")
    return None


def _note_branch_change(sub, args, cwd):
    """Remember the branch a `git checkout|switch` in this command moves to, so a later
    `git merge` or bare `git push` in the same chain is judged on that branch."""
    create = ("-b", "-B") if sub == "checkout" else ("-c", "-C", "--create", "--force-create")
    target = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a in create:
            target = args[i + 1] if i + 1 < len(args) else None
            break
        if a.startswith("-"):
            i += 1
            continue
        target = a
        break
    if target and target != "-":
        CTX["branch"][cwd or CTX["cwd"] or CTX["root"]] = target


def _check_gh(argv):
    words = []
    skip = False
    for a in argv[1:]:
        if skip:
            skip = False
        elif a in ("-R", "--repo", "--hostname"):
            skip = True
        elif not a.startswith("-"):
            words.append(a)
    if words[:2] == ["alias", "set"] and (any(a in ("-s", "--shell") for a in argv) or
                                         any(w.startswith("!") for w in words[2:])):
        return Decision("ask", ASK_GIT_RUN_CONFIG.format(what="gh alias set --shell", tool="gh"), False,
                        "hard_stops", rule="git-run-config")
    if words[:2] == ["pr", "merge"]:
        return Decision("ask", ASK_GH_MERGE, False, "hard_stops", rule="gh-pr-merge")
    if words[:2] in (["workflow", "run"], ["run", "rerun"]) or \
            (words[:1] == ["release"] and words[1:2] in (["create"], ["delete"], ["upload"], ["edit"])):
        return Decision("ask", ASK_DEPLOY.format(what="`gh %s`" % " ".join(words[:2])), False, "hard_stops",
                        rule="deploy")
    if words[:1] == ["api"]:
        return _check_gh_api(argv[1:])
    if words[:2] == ["pr", "create"]:
        return Decision("ask", ASK_GIT_WRITE.format(sub="gh pr create"), False, "git_write_prompts", rule="git-write")
    return None


GH_API_VALUE_OPTS = {"-X", "--method", "-f", "--raw-field", "-F", "--field", "-H", "--header",
                     "--input", "-q", "--jq", "-t", "--template", "--hostname", "-p", "--preview",
                     "--cache", "-R", "--repo"}
GH_API_BODY_OPTS = {"-f", "--raw-field", "-F", "--field", "--input"}
GH_API_WRITE = {"POST", "PUT", "PATCH", "DELETE"}
GH_GRAPHQL_WRITE = re.compile(r"(?i)\b(?:mergePullRequest|mergeBranch|enablePullRequestAutoMerge|"
                              r"updateRef|updateRefs|deleteRef|createRef|updateBranchProtectionRule)\b")


def _check_gh_api(args):
    """`gh api` writes that merge, move refs or change a main branch's settings."""
    method, path, body, values = "", "", False, []
    i = 0
    while i < len(args):
        a = args[i]
        name, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
        if a == "api" and not path and not values:
            i += 1
            continue
        if name in GH_API_VALUE_OPTS or (a[:2] in ("-X", "-f", "-F", "-H") and len(a) > 2):
            short_val = a[2:] if not a.startswith("--") and len(a) > 2 else None
            if short_val is not None:
                v, name = short_val, a[:2]
            elif eq:
                v = val
            else:
                v = args[i + 1] if i + 1 < len(args) else ""
                i += 1
            if name in ("-X", "--method"):
                method = v.upper()
            if name in GH_API_BODY_OPTS:
                body = True
                values.append(v)
        elif not a.startswith("-") and not path:
            path = a
        i += 1
    method = method or ("POST" if body else "GET")
    if method not in GH_API_WRITE:
        return None
    mains = [re.escape(m) for m in _main_branches()]
    path_l = path.split("?", 1)[0]
    hit = re.search(r"/(?:merges?|git/refs)(?:/|$)", path_l)
    if not hit and mains:
        hit = re.search(r"/branches/(?:%s)(?:/|$)" % "|".join(mains), path_l)
    if not hit and path_l.strip("/") == "graphql":
        hit = any(GH_GRAPHQL_WRITE.search(v) for v in values)
    if not hit and re.search(r"/(?:dispatches|releases)(?:/|$)", path_l):
        return Decision("ask", ASK_DEPLOY.format(what="`gh api -X %s %s`" % (method, io.clean(path_l, 80))), False,
                        "hard_stops", rule="deploy")
    if hit:
        return Decision("ask", ASK_GH_API.format(method=method, path=io.clean(path_l, 100)), False,
                        "hard_stops", rule="gh-api-write")
    return None


# --------------------------------------------------------------------------------------------
# install_guard
# --------------------------------------------------------------------------------------------

NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal",
               "isntall", "add"}
NPM_VALUE_OPTS = {"--prefix", "--registry", "-w", "--workspace", "--cache", "--userconfig",
                  "--omit", "--include", "--tag", "--install-strategy", "--filter", "-F", "-C",
                  "--dir", "--cwd", "--modules-folder", "--cache-folder"}
PIP_VALUE_OPTS = {"-r", "--requirement", "-c", "--constraint", "-t", "--target", "-i",
                  "--index-url", "--extra-index-url", "-f", "--find-links", "--prefix", "--root",
                  "--upgrade-strategy", "--platform", "--python-version", "--implementation",
                  "--abi", "--src", "--cache-dir", "--progress-bar", "--log", "--python", "-p"}
LOCAL_SPEC = re.compile(r"^(?:\.{1,2}(?:/|$)|/|~|file:)")


def _positionals(args, value_opts=(), editable_as_pkg=False):
    out = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            out.extend(args[i + 1:])
            break
        if editable_as_pkg and a in ("-e", "--editable") and i + 1 < len(args):
            out.append(args[i + 1])
            i += 2
            continue
        if a.startswith("-"):
            if "=" not in a and a in value_opts:
                i += 1
            i += 1
            continue
        out.append(a)
        i += 1
    return out


def _names(spec):
    if spec.startswith("@"):
        m = re.match(r"^(@[^/@\s]+/[^@\s]+)", spec)
        return [spec, m.group(1)] if m else [spec]
    return [spec, re.split(r"[@<>=!~;\[\s]", spec, 1)[0]]


def _install_decision(specs):
    specs = [s for s in specs if s and not LOCAL_SPEC.match(s)]
    if not specs:
        return None
    allow = [p for p in _prof().get("guards", {}).get("installAllow") or [] if isinstance(p, str)]
    left = [s for s in specs
            if not any(fnmatch.fnmatchcase(n, p) for n in _names(s) for p in allow)]
    if not left:
        return None
    what = ", ".join(io.clean(s, 80) for s in left[:5]) + (" ..." if len(left) > 5 else "")
    return Decision("ask", ASK_INSTALL.format(what="`%s`" % what), False, "install_guard", rule="install")


def _runner_package(args):
    """npx / npm exec args: (yes flag, packages it would fetch, nested -c script)."""
    yes = False
    pkgs = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            if i + 1 < len(args):
                pkgs.append(args[i + 1])
            break
        if a in ("-y", "--yes"):
            yes = True
        elif a in ("-p", "--package") and i + 1 < len(args):
            pkgs.append(args[i + 1])
            i += 1
        elif a.startswith("--package="):
            pkgs.append(a.split("=", 1)[1])
        elif a in ("-c", "--call"):
            return yes, pkgs, args[i + 1] if i + 1 < len(args) else ""
        elif not a.startswith("-"):
            if not pkgs:
                pkgs.append(a)
            break
        i += 1
    return yes, pkgs, None


def _check_install(prog, argv):
    args = argv[1:]
    sub = args[0] if args else ""
    if prog == "npm":
        if sub in NPM_INSTALL:
            return _install_decision(_positionals(args[1:], NPM_VALUE_OPTS))
        if sub in ("exec", "x"):
            yes, pkgs, _ = _runner_package(args[1:])
            return _install_decision(pkgs) if yes else None
        return None
    if prog in ("pnpm", "bun"):
        if sub in ("add", "install", "i", "a"):
            return _install_decision(_positionals(args[1:], NPM_VALUE_OPTS))
        if prog == "pnpm" and sub == "dlx":
            return _install_decision(_positionals(args[1:], NPM_VALUE_OPTS)[:1])
        return None
    if prog == "yarn":
        if sub == "global" and len(args) > 1 and args[1] == "add":
            return _install_decision(_positionals(args[2:], NPM_VALUE_OPTS))
        if sub == "add":
            return _install_decision(_positionals(args[1:], NPM_VALUE_OPTS))
        if sub == "dlx":
            return _install_decision(_positionals(args[1:], NPM_VALUE_OPTS)[:1])
        return None
    if prog == "npx":
        yes, pkgs, _ = _runner_package(args)
        return _install_decision(pkgs) if yes else None
    if re.match(r"^pip[0-9.]*$", prog):
        if sub == "install":
            return _install_decision(_positionals(args[1:], PIP_VALUE_OPTS, editable_as_pkg=True))
        return None
    if re.match(r"^python[0-9.]*$", prog) and args[:2] == ["-m", "pip"]:
        if len(args) > 2 and args[2] == "install":
            return _install_decision(_positionals(args[3:], PIP_VALUE_OPTS, editable_as_pkg=True))
        return None
    if prog == "uv":
        if args[:2] == ["pip", "install"]:
            return _install_decision(_positionals(args[2:], PIP_VALUE_OPTS, editable_as_pkg=True))
        if sub == "add":
            return _install_decision(_positionals(args[1:], PIP_VALUE_OPTS))
        if args[:2] == ["tool", "install"]:
            return _install_decision(_positionals(args[2:], PIP_VALUE_OPTS))
        return None
    if prog == "poetry" and sub == "add":
        return _install_decision(_positionals(args[1:], PIP_VALUE_OPTS))
    if prog in ("pipx", "gem", "brew") and sub in ("install", "reinstall"):
        return _install_decision(_positionals(args[1:], {"--python", "-v", "--version"}))
    if prog == "cargo" and sub == "install":
        rest = args[1:]
        pkgs = _positionals(rest, {"--path", "--git", "--version", "--root", "--branch", "--tag",
                                   "--rev", "--registry", "--index", "--features", "-F"})
        for k, a in enumerate(rest):
            if a == "--git" and k + 1 < len(rest):
                pkgs.append(rest[k + 1])
        return _install_decision(pkgs)
    if prog == "expo" and sub == "install":
        return _install_decision(_positionals(args[1:], NPM_VALUE_OPTS))
    if prog == "go" and sub in ("install", "get"):
        return _install_decision(_positionals(args[1:], {"-C", "-modfile"}))
    if prog == "claude" and sub == "plugin" and len(args) > 1:
        if args[1] in ("install", "i"):
            return _install_decision(_positionals(args[2:], {"--scope", "-s"}))
        if args[1] == "marketplace" and len(args) > 2 and args[2] == "add":
            return _install_decision(_positionals(args[3:], {"--scope", "-s"}))
    return None


# --------------------------------------------------------------------------------------------
# egress_guard: curl / wget
# --------------------------------------------------------------------------------------------

CURL_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CURL_BODY_OPTS = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
                  "--data-urlencode", "--json", "-F", "--form", "--form-string", "-T",
                  "--upload-file"}
CURL_GET_DATA_OPTS = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
                      "--data-urlencode", "--json"}     # the bodies -G/--get turns into a query
CURL_SHORT_VALUE = set("HoAeubcKwxmrECDYyzUQtPh")
CURL_LONG_VALUE = {"--header", "--user-agent", "--output", "--user", "--cookie", "--cookie-jar",
                   "--config", "--write-out", "--proxy", "--max-time", "--connect-timeout",
                   "--retry", "--referer", "--cert", "--key", "--cacert", "--oauth2-bearer",
                   "--resolve", "--connect-to", "--range", "--dump-header", "--proto",
                   "--retry-delay", "--retry-max-time", "--limit-rate", "--interface"}
WGET_BODY_OPTS = {"--post-data", "--post-file", "--body-data", "--body-file"}
VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _parse_curl(args):
    """(what, urls) for a curl call: what is a write method, "a request body via <flag>", or ""
    for a read. -G/--get counts only as a real flag (never as another option's value) and only
    turns -d/--data*/--json data into a query string: with it, the call is a read when every body
    is from that family, there is no -F/--form/-T/--upload-file, no write method and no --next."""
    method, urls = "", []
    bodies = []
    get = nxt_used = False
    i = 0
    n = len(args)
    while i < n:
        a = args[i]
        nxt = args[i + 1] if i + 1 < n else ""
        if a.startswith("--") and len(a) > 2:
            name, eq, val = a.partition("=")
            if name == "--request":
                method = val if eq else nxt
                i += 0 if eq else 1
            elif name in CURL_BODY_OPTS:
                bodies.append(name)
                i += 0 if eq else 1
            elif name == "--url":
                urls.append(val if eq else nxt)
                i += 0 if eq else 1
            elif name == "--get":
                get = True
            elif name == "--next":
                nxt_used = True
            elif name in CURL_LONG_VALUE and not eq:
                i += 1
        elif a.startswith("-") and len(a) > 1:
            letters = a[1:]
            for k, ch in enumerate(letters):
                rest = letters[k + 1:]
                if ch == "G":
                    get = True
                    continue
                if ch == ":":
                    nxt_used = True
                    continue
                if ch == "X":
                    method = rest or nxt
                elif ch in "dFT":
                    bodies.append("-" + ch)
                elif ch not in CURL_SHORT_VALUE:
                    continue
                if not rest:
                    i += 1
                break
        else:
            urls.append(a)
        i += 1
    method = method.upper()
    if method in CURL_WRITE_METHODS:
        return method, urls
    if not bodies:
        return "", urls
    other = [b for b in bodies if b not in CURL_GET_DATA_OPTS]
    if get and not other and not nxt_used:
        return "", urls     # -G/--get sends the -d data as a query string: a GET, not a write
    return "a request body via " + (other[0] if other else bodies[-1]), urls


def _parse_wget(args):
    what, urls = "", []
    i = 0
    while i < len(args):
        a = args[i]
        name, eq, val = a.partition("=")
        if name in WGET_BODY_OPTS:
            what = what or "a request body via " + name
            i += 0 if eq else 1
        elif name == "--method":
            m = (val if eq else (args[i + 1] if i + 1 < len(args) else "")).upper()
            if m in CURL_WRITE_METHODS:
                what = m
            i += 0 if eq else 1
        elif not a.startswith("-") and ("://" in a or a.startswith("$")):
            urls.append(a)
        i += 1
    return what, urls


def _host_of(url):
    root = CTX["root"]

    def value(m):
        name = m.group(1) or m.group(2)
        own = [v for v in CTX["assign"].get(name) or [] if "$" not in v and PLACEHOLDER not in v]
        return own[0] if own else _secrets.env_lookup(name, root)   # set in this command, else env
    expanded = VAR_RE.sub(value, url)
    if "://" not in expanded:
        expanded = "http://" + expanded
    try:
        from urllib.parse import urlsplit
        return (urlsplit(expanded).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _prod_host(host):
    for entry in _prof().get("guards", {}).get("prodHosts") or []:
        if not isinstance(entry, str) or not entry.strip():
            continue
        e = entry.strip().lower()
        if "*" in e or "?" in e:
            if fnmatch.fnmatchcase(host, e):
                return entry
        elif host == e or host.endswith("." + e):
            return entry
    return None


def _check_egress(prog, args):
    text = " ".join(args)
    root = CTX["root"]
    types = _secrets.secret_types(text, root, "<%s-args>" % prog)
    if types:
        return Decision("deny", DENY_EGRESS_SECRET.format(prog=prog, types=", ".join(types[:5])),
                        False, "egress_guard", rule="egress-secret")
    if _secrets.env_value_hit(text, root):
        return Decision("deny", DENY_EGRESS_ENV.format(prog=prog), False, "egress_guard", rule="egress-env-value")
    money = _check_money_http(prog, args) or _check_send_http(prog, args)
    if money and io.level_decision("hard_stops", "ask") is not None:
        return money
    return _check_prod_write(prog, args)


def _check_prod_write(prog, args):
    """A write-shaped curl / wget / httpie request to a host in guards.prodHosts: ask."""
    if prog == "curl":
        what, urls = _parse_curl(args)
    elif prog == "wget":
        what, urls = _parse_wget(args)
    else:
        what, urls = _parse_httpie(args)
    if what:
        for url in urls:
            entry = _prod_host(_host_of(url))
            if entry:
                return Decision("ask", ASK_PROD_WRITE.format(prog=prog, what=what, host=entry),
                                False, "egress_guard", rule="prod-write")
    return None


# --------------------------------------------------------------------------------------------
# Money (hard_stops): the stripe CLI and write requests to payment APIs
# --------------------------------------------------------------------------------------------

MONEY_HOSTS = ("api.stripe.com", "files.stripe.com", "api.paypal.com", "api-m.paypal.com",
               "api.sandbox.paypal.com", "api-m.sandbox.paypal.com", "api.braintreegateway.com",
               "api.sandbox.braintreegateway.com", "api.squareup.com", "connect.squareup.com",
               "connect.squareupsandbox.com", "api.razorpay.com", "api.paddle.com",
               "sandbox-api.paddle.com", "api.lemonsqueezy.com")
HTTPIE_PROGS = {"http", "https", "xh", "xhs"}
HTTPIE_VALUE_OPTS = {"-a", "--auth", "-A", "--auth-type", "-o", "--output", "--session",
                     "--session-read-only", "--verify", "--cert", "--cert-key", "--proxy", "--timeout",
                     "--max-redirects", "-p", "--print", "--pretty", "-s", "--style",
                     "--format-options", "--default-scheme", "--boundary", "--ssl", "--ciphers",
                     "--response-charset", "--response-mime"}
HTTPIE_ITEM_SEP = re.compile(r":=@|:=|==|=@|=|@|:")
HTTP_METHOD_WORDS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
STRIPE_VALUE_OPTS = {"--api-key", "--project-name", "-p", "--config", "--color", "--log-level",
                     "--device-name", "--stripe-account", "--stripe-version", "-v", "-d", "--data",
                     "-e", "--expand", "-i", "--idempotency"}
STRIPE_FREE_CMDS = {"get", "listen", "logs", "trigger", "fixtures", "login", "logout", "config",
                    "completion", "samples", "serve", "status", "version", "help", "open",
                    "feedback", "community", "plugin", "apps", "resources", "daemon"}
STRIPE_NAMESPACES = {"terminal", "test_helpers", "billing_portal", "checkout", "issuing", "treasury",
                     "radar", "reporting", "sigma", "identity", "financial_connections", "tax",
                     "billing", "climate", "forwarding", "entitlements"}
STRIPE_READ_VERBS = {"list", "retrieve", "search", "get", "upcoming", "upcoming_lines", "preview",
                     "preview_lines", "resend"}


def _money_host(host):
    for entry in MONEY_HOSTS:
        if host == entry or host.endswith("." + entry):
            return entry
    return None


def _parse_httpie(args):
    """(what, [url]) for an httpie / xh request: what is a write method, "a request body", or ""."""
    pos, raw = [], False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos.extend(args[i + 1:])
            break
        if a.startswith("--"):
            name, eq, _ = a.partition("=")
            if name == "--raw":
                raw = True
                i += 0 if eq else 1
            elif name in HTTPIE_VALUE_OPTS and not eq:
                i += 1
        elif a.startswith("-") and len(a) > 1:
            if a in HTTPIE_VALUE_OPTS:
                i += 1
        else:
            pos.append(a)
        i += 1
    if not pos:
        return "", []
    method = ""
    if len(pos) > 1 and pos[0].upper() in HTTP_METHOD_WORDS and pos[0].isalpha():
        method = pos.pop(0).upper()
    url, items = pos[0], pos[1:]
    if method:
        return (method if method in CURL_WRITE_METHODS else ""), [url]
    for item in items:
        m = HTTPIE_ITEM_SEP.search(item)
        if m and m.group(0) not in (":", "=="):
            return "a request body", [url]
    return ("a request body via --raw" if raw else ""), [url]


def _check_money_http(prog, args):
    """Ask on a write-shaped request to a payment API host (MONEY_HOSTS)."""
    if prog == "curl":
        what, urls = _parse_curl(args)
    elif prog == "wget":
        what, urls = _parse_wget(args)
    else:
        what, urls = _parse_httpie(args)
    if not what:
        return None
    for url in urls:
        entry = _money_host(_host_of(url))
        if entry:
            return Decision("ask", ASK_MONEY.format(what="this %s request (%s) to %s" % (prog, what, entry)),
                            False, "hard_stops", rule="money")
    return None


def _check_stripe(args):
    """Ask on a stripe CLI call that changes state; reads, listen, logs and trigger stay free."""
    if any(a in ("-h", "--help") for a in args):
        return None
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            if "=" not in a and a in STRIPE_VALUE_OPTS:
                i += 1
        else:
            pos.append(a)
        i += 1
    if not pos:
        return None
    cmd = pos[0].lower()
    if cmd in ("post", "delete"):
        return Decision("ask", ASK_MONEY.format(what="`stripe %s`" % cmd), False, "hard_stops", rule="money")
    if cmd in STRIPE_FREE_CMDS:
        return None
    k = 2 if cmd in STRIPE_NAMESPACES else 1
    if len(pos) <= k:
        return None
    verb = pos[k].lower()
    if verb in STRIPE_READ_VERBS or verb.startswith(("list_", "retrieve_")):
        return None
    what = "`stripe %s`" % io.clean(" ".join(pos[:k + 1]), 80)
    return Decision("ask", ASK_MONEY.format(what=what), False, "hard_stops", rule="money")


# --------------------------------------------------------------------------------------------
# Real sends (hard_stops): email, SMS, call and chat APIs and CLIs
# --------------------------------------------------------------------------------------------

SEND_HOSTS = ("api.twilio.com", "messaging.twilio.com", "conversations.twilio.com",
              "api.sendgrid.com", "api.resend.com", "api.mailgun.net", "api.eu.mailgun.net",
              "api.postmarkapp.com", "api.vonage.com", "api.nexmo.com", "rest.nexmo.com",
              "messagebird.com", "hooks.slack.com", "api.telnyx.com")
GMAIL_SEND_RE = re.compile(r"/gmail/v1/users/[^/]+/(?:messages|drafts)/send\b")
SES_HOST_RE = re.compile(r"^email(?:-smtp)?(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com$")
SLACK_POST_RE = re.compile(r"^/api/chat\.(?:postMessage|postEphemeral|scheduleMessage)\b")
TWILIO_SEND_RE = re.compile(r"(?:^|:)(?:messages|calls):create$")
MAIL_PROGS = {"mail", "mailx"}


def _send_host(host):
    for entry in SEND_HOSTS:
        if host == entry or host.endswith("." + entry):
            return entry
    if SES_HOST_RE.match(host):
        return "Amazon SES"
    return None


def _url_path(url):
    from urllib.parse import urlsplit
    text = url if "://" in url else "http://" + url
    try:
        return urlsplit(text).path or ""
    except ValueError:
        return ""


def _check_send_http(prog, args):
    """Ask on a write-shaped request to an email / SMS / call / chat API (SEND_HOSTS, Amazon SES),
    and on any request to Slack's chat.postMessage family (a GET with a query string sends too)."""
    if prog == "curl":
        what, urls = _parse_curl(args)
    elif prog == "wget":
        what, urls = _parse_wget(args)
    else:
        what, urls = _parse_httpie(args)
    for url in urls:
        host = _host_of(url)
        if (host == "slack.com" or host.endswith(".slack.com")) and SLACK_POST_RE.match(_url_path(url)):
            return Decision("ask", ASK_SEND.format(what="this %s request to Slack chat.postMessage" % prog),
                            False, "hard_stops", rule="real-send")
        entry = _send_host(host) if what else None
        if not entry and what and host.endswith("googleapis.com") and GMAIL_SEND_RE.search(_url_path(url)):
            entry = "the Gmail send API"
        if entry:
            return Decision("ask", ASK_SEND.format(what="this %s request (%s) to %s" % (prog, what, entry)),
                            False, "hard_stops", rule="real-send")
        store = _release.release_host(host) if what else None
        if store:
            return Decision("ask", ASK_RELEASE.format(what="this %s request (%s) to %s" % (prog, what, store)),
                            False, "hard_stops", rule="release")
    return None


def _check_send_cli(prog, args):
    """Ask on `twilio ... messages:create|calls:create`, `sendmail` and `mail|mailx -s`."""
    if any(a in ("-h", "--help") for a in args):
        return None
    if prog == "twilio":
        for a in args:
            if not a.startswith("-") and TWILIO_SEND_RE.search(a.lower()):
                return Decision("ask", ASK_SEND.format(what="`twilio %s`" % io.clean(a, 80)), False,
                                "hard_stops", rule="real-send")
        return None
    if prog == "sendmail":
        return Decision("ask", ASK_SEND.format(what="`sendmail`"), False, "hard_stops", rule="real-send")
    if prog in MAIL_PROGS and any(a == "-s" or (a.startswith("-s") and not a.startswith("--")) for a in args):
        return Decision("ask", ASK_SEND.format(what="`%s -s`" % prog), False, "hard_stops", rule="real-send")
    return None


AWS_VALUE_OPTS = {"--region", "--profile", "--output", "--endpoint-url", "--query", "--color", "--ca-bundle",
                  "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"}
AWS_SENDS = {("ses", "send-email"), ("ses", "send-raw-email"), ("ses", "send-templated-email"),
             ("ses", "send-bulk-templated-email"), ("ses", "send-custom-verification-email"),
             ("sesv2", "send-email"), ("sesv2", "send-bulk-email"), ("sesv2", "send-custom-verification-email"),
             ("sns", "publish"), ("sns", "publish-batch"), ("pinpoint-email", "send-email"),
             ("pinpoint", "send-messages"), ("pinpoint", "send-users-messages"),
             ("pinpoint-sms-voice-v2", "send-text-message"), ("pinpoint-sms-voice-v2", "send-voice-message")}


def _check_aws(args):
    """Ask on `aws ses|sesv2 send-*`, `aws sns publish[-batch]` and the Pinpoint sends (global
    options before the service skipped); `help` / `--help` stay free."""
    if any(a in ("help", "--help", "-h") for a in args):
        return None
    words, i = [], 0
    while i < len(args) and len(words) < 2:
        a = args[i]
        if a.startswith("-"):
            i += 2 if a in AWS_VALUE_OPTS else 1
            continue
        words.append(a.lower())
        i += 1
    if tuple(words) in AWS_SENDS:
        return Decision("ask", ASK_SEND.format(what="`aws %s %s`" % tuple(words)), False, "hard_stops",
                        rule="real-send")
    if len(words) == 2 and (re.match(r"^(?:delete|terminate|remove|purge|deregister|disable|stop|reboot|"
                                     r"put-bucket-policy|update-function-code|deploy|restore)", words[1]) or
                            (words[0] == "s3" and (words[1] == "rb" or (words[1] in ("rm", "sync", "mv") and
                                                                        ("--recursive" in args or "--delete" in args))))):
        return Decision("ask", ASK_DEPLOY.format(what="`aws %s %s`" % tuple(words)), False, "hard_stops",
                        rule="deploy")
    return None


DB_DROP_WORDS = re.compile(r"(?i)\b(?:flushall|flushdb|dropDatabase|drop\s*\(|dropIndexes|deleteMany|remove\s*\(|"
                           r"drop\s+(?:table|database|schema|collection)|truncate)\b")


def _check_nosql(prog, args):
    """`redis-cli ... flushall|flushdb|del`, `mongosh|mongo ... --eval '...drop...'`: ask (db-write)."""
    words = [a.lower() for a in args]
    if prog == "redis-cli" and any(w in ("flushall", "flushdb") for w in words):
        what = "redis-cli " + next(w for w in words if w in ("flushall", "flushdb"))
    elif prog in ("mongosh", "mongo") and any(DB_DROP_WORDS.search(a) for a in args):
        what = prog + " --eval (drop / delete)"
    else:
        return None
    return Decision("ask", ASK_DEPLOY.format(what="`%s`" % what), False, "hard_stops", rule="db-write")


# --------------------------------------------------------------------------------------------
# Redirects, self_protect writes, env-file uploads
# --------------------------------------------------------------------------------------------

OUT_REDIRECTS = {">", ">>", ">|", "&>", "&>>", "<>"}


def _redirects(segment):
    """[(op, target)] for the file redirects in one simple command: op "out" or "in".
    `2>&1`, `>&-` (fd duplication) and heredocs are not files."""
    try:
        lex = shlex.shlex(segment, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        return []
    out = []
    i = 0
    while i < len(toks):
        t = toks[i]
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t in OUT_REDIRECTS and nxt:
            out.append(("out", nxt))
            i += 2
            continue
        if t == ">&" and nxt and not re.match(r"^(?:\d+|-)$", nxt):
            out.append(("out", nxt))
            i += 2
            continue
        if t == "<" and nxt:
            out.append(("in", nxt))
            i += 2
            continue
        if t == "<<<" and nxt:
            out.append(("here", nxt))     # a here-string: its text, not a file
            i += 2
            continue
        if t in ("<<", "<<-", "<<<", "<&", ">&"):
            i += 2
            continue
        i += 1
    return out


PROTECTED = [".claude/settings*.json", ".claude/switches*.json", ".claude/harness-profile.json",
             ".claude/hooks/**", ".claude/consent.json", ".mcp.json", ".git/config", ".git/config.worktree"]
PROTECTED_DIRS = {"", ".claude", ".claude/hooks"}
HOME_PROTECTED = ["settings*.json"]
PROTECTED_TEXT = re.compile(r"\.claude/(?:settings[\w.-]*\.json|switches[\w.-]*\.json|"
                            r"harness-profile\.json|hooks(?:/|\b))", re.I)
SCRIPT_WRITES = re.compile(r"open\s*\([^)]*,\s*(?:mode\s*=\s*)?['\"][^'\"]*[wax+]|write_text|write_bytes|"
                           r"\.write\s*\(|writeFileSync|writeFile|appendFile|os\.(?:remove|unlink|rename|"
                           r"replace|chmod)|\.unlink\s*\(|\.rename\s*\(|rmtree|shutil\.(?:copy|move)|"
                           r"\.truncate\s*\(|rmSync|unlinkSync|renameSync|json\.dump\s*\(|"
                           r"open\s*\(?\s*(?:my\s+)?[$\w]+\s*,\s*['\"]\s*\+?[>|]|copyFile|cpSync|symlink(?:Sync|_to)?\s*\(|"
                           r"hardlink_to|os\.link\s*\(|\.touch\s*\(|\bmkdir(?:Sync)?\s*\(|makedirs|copytree")
HOME_CONTROL_TEXT = re.compile(r"\.claude/plugins\b|\.git/hooks\b|stats/consent\.json|baselines/(?:[0-9a-f]{16}\b|key\b)|"
                               r"(?:~|\$\{?HOME\}?)/\.claude/settings[\w.-]*\.json", re.I)
INTERPRETERS = re.compile(r"^(?:python[0-9.]*|node|nodejs|deno|bun|perl|ruby|php)$")
WRITE_ANY_ARG = {"rm", "truncate", "chmod", "chown", "chgrp", "unlink", "rmdir", "shred"}
ROOT_TREE_PROGS = {"rm", "rmdir", "shred"}   # only these count the project root itself as a tree


def _abs(token, cwd):
    if not token or PLACEHOLDER in token or "$" in token:
        return None
    try:
        return io.resolve(token, cwd or CTX["cwd"] or CTX["root"])
    except (OSError, ValueError):
        return None


def _protected_rel(token, cwd, tree=False, root_ok=False):
    """The harness control file `token` names (relative label), or None. With tree, a folder
    that holds them (.claude, .claude/hooks; the project root itself only with root_ok) counts too."""
    absp = _abs(token, cwd)
    if not absp:
        return None
    rel = profile.rel_to_root(absp, CTX["root"])
    if rel is not None:      # case-insensitive: on macOS `.CLAUDE/switches.json` IS the switches file
        if profile.control_hit(rel, PROTECTED, _prof()):
            return rel
        same = profile.control_same_file(CTX["root"], absp, PROTECTED)
        if same:
            return same
        if tree and profile.fold_name(rel) in PROTECTED_DIRS and (rel or root_ok):
            return rel or "."
        return None
    home = os.path.realpath(os.path.join(os.path.expanduser("~"), ".claude"))
    hrel = profile.rel_to_root(absp, home)
    if hrel is not None and any(fnmatch.fnmatchcase(profile.fold_name(hrel), g) for g in HOME_PROTECTED):
        return "~/.claude/" + hrel
    return None


def _ticket_rel(token, cwd):
    """`token` as a path relative to the root when it is a Markdown file under paths.work."""
    absp = _abs(token, cwd)
    if not absp:
        return None
    rel = io.rel_to_root(absp, CTX["root"])
    work = (io.s(_prof().get("paths", {}).get("work")) or "docs/work").strip("/")
    if rel and rel.endswith(".md") and (rel + "/").startswith(work + "/"):
        return rel
    return None


def _sed_in_place(args):
    for a in args:
        if a == "--":
            break
        if a.startswith("--in-place"):
            return True
        if re.match(r"^-[EnrsuzlL]*i", a):
            return True
    return False


def _write_targets(prog, args, reds):
    """(paths it writes, paths it writes or removes as trees) for one simple command."""
    files = [t for op, t in reds if op == "out"]
    trees = []
    pos = [a for a in args if not a.startswith("-")]
    if prog == "tee":
        files += pos
    elif prog == "sed" and _sed_in_place(args):
        files += _edited_files(prog, args)        # the sed script is no path
    elif prog == "perl" and any(re.match(r"^-[a-zA-Z]*i", a) for a in args):
        files += _edited_files(prog, args)
    elif prog in ("cp", "install", "mv", "ln"):
        target = None
        for k, a in enumerate(args):
            if a in ("-t", "--target-directory") and k + 1 < len(args):
                target = args[k + 1]
            elif a.startswith("--target-directory="):
                target = a.split("=", 1)[1]
        if target:
            dests, srcs = [target], [p for p in pos if p != target]
        else:
            dests, srcs = pos[-1:], pos[:-1]
        for d in dests:
            files.append(d)
            for src in srcs:
                files.append(os.path.join(d, os.path.basename(src.rstrip("/"))))
        if prog == "mv":
            trees += srcs   # moving a control file (or .claude) away removes it
    elif prog in WRITE_ANY_ARG:
        trees += pos
    elif prog == "dd":
        files += [a[3:] for a in args if a.startswith("of=")]
    return files, trees


def _check_home_controls(prog, args, reds, cwd):
    """self_protect (F5): a shell write (the protectedPaths writer detection, _pp_targets) to a
    harness control outside the project's list: ~/.claude/settings*.json, ~/.claude/plugins/**,
    the git hooks folder, the plugin data's stats consent and switches, the main checkout's
    settings and switches. Ask; deny from a subagent. A target decided at run time: no opinion."""
    for tok, tree in _pp_targets(prog, args, reds) + [(t, True) for t in _write_targets(prog, args, reds)[1]]:
        for word in _brace_words(tok):
            texts, unresolved = _expand_word(_plugin_data_word(word))
            if unresolved:
                continue
            for text in texts:
                absp = _pp_abs(text, cwd)
                what = profile.self_protect_hit(CTX["root"], absp, tree=tree) if absp else None
                if what:
                    return _home_decision(tok, what)
    return None


PLUGIN_DATA_VAR = re.compile(r"\$(?:\{CLAUDE_PLUGIN_DATA\}|CLAUDE_PLUGIN_DATA\b)")


def _plugin_data_word(word):
    """`$CLAUDE_PLUGIN_DATA` / `${CLAUDE_PLUGIN_DATA}` in a write target is the plugin data folder (its
    stats consent and switches are harness controls). Only the control check reads it this way."""
    data = os.environ.get("CLAUDE_PLUGIN_DATA")
    if not data or "CLAUDE_PLUGIN_DATA" not in word:
        return word
    return PLUGIN_DATA_VAR.sub(lambda m: data, word)


def _home_decision(tok, what):
    shown = io.clean(tok.replace(PLACEHOLDER, "$(...)"), 120)
    if CTX.get("subagent"):
        return Decision("deny", DENY_SELF_HOME.format(path=shown, what=what), False, None, rule="self-protect")
    return Decision("ask", ASK_SELF_HOME.format(path=shown, what=what), False, "self_protect", rule="self-protect")


# Programs whose path operands are only read (or only named): any other program given a harness
# control as an operand is taken to write it (security review 0.3.0: `patch f p`, `ed f`, `vim f`,
# `yq -i`, `sort -o`, `awk -i inplace` ...). The writers the guard models (_write_targets,
# _pp_targets) are judged by their real targets instead.
OPERAND_READERS = {
    "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "wc", "stat",
    "ls", "diff", "cmp", "comm", "file", "du", "tree", "readlink", "realpath", "basename", "dirname", "test",
    "[", "[[", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "sha512sum", "b2sum", "cksum", "od",
    "hexdump", "strings", "nl", "jq", "bat", "column", "fold", "fmt", "rev", "tac", "cut", "paste", "echo",
    "printf", "cd", "pushd", "popd", "source", ".", "export", "declare", "typeset", "local", "readonly",
    "unset", "alias", "type", "which", "command", "true", "false", ":", "pwd", "xargs", "parallel", "watch",
    "git", "env", "time", "nohup", "nice", "timeout", "sudo", "exec", "eval",
    "for", "select", "case",     # a loop's word list is its values, not files it writes
    # the harness's own tools read the profile and controls; harness-setup --write and the
    # approval command have their own rules
    "harness-guardrails", "harness-check", "harness-doctor", "harness-eval", "harness-statusline",
    "harness-report", "harness-learn", "docs-lint", "docs-check", "brain-lint", "brain-ids", "instructions-check",
    "md-location-check", "secret-scan", "verify", "ticket-state", "harness-env", "harness-stats-admin",
} | SHELLS
OPERAND_MODELLED = WRITE_ANY_ARG | {"tee", "sed", "perl", "cp", "install", "mv", "ln", "dd", "curl", "wget", "find",
                                    "patch", "harness-setup"}      # and PP_VALUE_OPTS (below)


def _operand_writes(prog, args):
    """[(word, tree)] a program the guard does not model could write: every operand (and option
    `=value`) for a program off OPERAND_READERS; an interpreter's script file itself is run, not
    written (`python3 .claude/hooks/x.py`), and a harness tool run by one is a reader."""
    if not prog or prog in OPERAND_READERS or prog in OPERAND_MODELLED or prog in PP_VALUE_OPTS or             "$" in prog or PLACEHOLDER in prog:
        return []
    pos = [a for a in args if a and not a.startswith("-")]
    if INTERPRETERS.match(prog):
        if any(a in INLINE_CODE_OPTS or a == "-m" for a in args):
            if "-m" in args:          # `python3 -m json.tool in out`: the module's words count
                k = args.index("-m")
                pos = [a for a in args[k + 2:] if not a.startswith("-")]
            else:
                return []             # inline code: rules 13 / 20 read the script text
        elif pos:
            if os.path.basename(pos[0]) in OPERAND_READERS:
                return []
            pos = pos[1:]
    words = pos + [a.split("=", 1)[1] for a in args if a.startswith("-") and "=" in a]
    return [(w, True) for w in words]


PATCH_MAX = 1024 * 1024
PATCH_HEADER = re.compile(r"^(?:\+\+\+|---) (\S+)|^diff --git (\S+) (\S+)|^(?:rename|copy) (?:from|to) (\S.*)$",
                          re.M)
ASK_PATCH = ("harness guard-bash: `{what}` applies a patch the guard cannot read ({why}), so it cannot tell "
             "whether it changes a harness control (settings, switches, profile, hooks). Save the patch to a "
             "file in the project and apply that, or confirm the user asked for this.")
PATCH_VALUE_OPTS = {"-i", "--input", "-o", "--output", "-d", "--directory", "-p", "--strip", "-r", "--reject-file",
                    "-B", "--prefix", "-D", "--ifdef", "-F", "--fuzz", "-V", "--version-control", "-z", "--suffix",
                    "-Y", "--basename-prefix", "-g", "--get", "--quoting-style"}
GIT_APPLY_VALUE_OPTS = {"-p", "-C", "--exclude", "--include", "--directory", "--whitespace", "--build-fake-ancestor",
                        "-S", "--patch-format", "--resolvemsg", "--chunking", "--quoted-cr"}


def _patch_targets(text):
    """The file names a patch's headers carry (`---` / `+++`, `diff --git a/x b/y`, rename / copy)."""
    names = []
    for m in PATCH_HEADER.finditer(text):
        for g in m.groups():
            if g and g != "/dev/null":
                names.append(g.strip().strip('"'))
    return names


def _patch_control(names, bases):
    """The harness control a patch's file names reach (any strip level, from any base), or None."""
    for name in dict.fromkeys(names):
        parts = [p for p in name.split("/") if p]
        for k in range(len(parts)):
            cand = "/".join(parts[k:])
            for base in bases:
                rel = _protected_rel(cand, base)
                if rel:
                    return rel
                absp = _abs(cand, base)
                what = profile.self_protect_hit(CTX["root"], absp) if absp else None
                if what:
                    return what
    return None


def _read_patch(word, cwd):
    """(text, None) of a patch file, or (None, why) when it cannot be read."""
    if not word or word == "-":
        return None, "read from stdin"
    path = _pp_abs(word, cwd)
    if not path:
        return None, "its name is decided at run time"
    try:
        if os.path.getsize(path) > PATCH_MAX:
            return None, "larger than 1 MB"
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(), None
    except OSError:
        return None, "the file is not there yet"


def _written_here(word, cwd):
    """True when some simple command of the whole command writes `word` (a redirect, cp, curl -o,
    tee, ...): the file on disk now is not what it will hold when the later segment runs."""
    target = _pp_abs(word, cwd)
    if not target:
        return False
    for segment in split_commands(CTX.get("cmd") or ""):
        argv = _strip_prefixes(_tokenize(segment))
        prog = os.path.basename(argv[0]) if argv else ""
        reds = _redirects(segment)
        words = [t for t, _ in _pp_targets(prog, argv[1:], reds)] + _write_targets(prog, argv[1:], reds)[0]
        if any(_pp_abs(w, cwd) == target for w in words if w):
            return True
    return False


def _check_patch(what, sources, reds, bases, cwd):
    """A patch applied from `sources` (or a `< file` / stdin when none): the control it changes
    (self_protect), or an ask when the patch cannot be read (or this command writes it first)."""
    sources = list(sources) or [t for op, t in reds if op == "in"] or [_piped_file() or "-"]
    for src in sources:
        text, why = _read_patch(src, cwd)
        if text is not None and _written_here(src, cwd):
            text, why = None, "this command writes it before applying it"
        if text is None:
            return Decision("deny" if CTX.get("subagent") else "ask", ASK_PATCH.format(what=io.clean(what, 40), why=why),
                            False, "self_protect", rule="patch-unread")
        rel = _patch_control(_patch_targets(text), bases)
        if rel:
            return _self_protect_decision(rel)
    return None


def _check_patch_cmd(args, reds, cwd):
    """`patch [options] [originalfile [patchfile]]`: the patch file (-i, the second operand or
    stdin) is read for the files it changes; with an original file named, only that one."""
    pos, src, base, out, i = [], None, cwd, [], 0
    while i < len(args):
        a = args[i]
        name, eq, val = a.partition("=")
        if a in PATCH_VALUE_OPTS and i + 1 < len(args):
            if a in ("-o", "--output"):
                out.append(args[i + 1])
            if a in ("-i", "--input"):
                src = args[i + 1]
            elif a in ("-d", "--directory"):
                base = _pp_abs(args[i + 1], cwd) or cwd
            i += 2
            continue
        if eq and name == "--output":
            out.append(val)
        elif eq and name in ("--input", "--directory"):
            if name == "--input":
                src = val
            else:
                base = _pp_abs(val, cwd) or cwd
        elif a.startswith("-i") and len(a) > 2 and not a.startswith("--"):
            src = a[2:]
        elif not a.startswith("-") or a == "-":
            pos.append(a)
        i += 1
    if src is None and len(pos) > 1:
        src = pos[1]
    for word in out + pos[:1]:     # the output file, else the original file it patches in place
        rel = _protected_rel(word, cwd, tree=True)
        if rel:
            return _self_protect_decision(rel)
    if pos and not out:
        return None
    return _check_patch("patch", [src] if src else [], reds, [base, CTX["root"]], cwd)


def _check_git_file_writes(sub, args, cwd, reds):
    """git subcommands that change files in the work tree: `rm` / `mv` of a control (not
    `rm --cached`), and `apply` / `am`, whose patch headers are read (a patch the guard cannot read
    asks). `apply --check|--stat|--numstat|--summary` (without --apply) and `--cached` only read or
    touch the index."""
    flags, pos = _split_flags(args)
    if flags & {"-h", "--help"}:
        return None
    if sub in ("rm", "mv"):
        if sub == "rm" and "--cached" in flags:
            return None
        for p in pos:
            rel = _protected_rel(p, cwd, tree=True)
            if rel:
                return _self_protect_decision(rel)
        return None
    if sub == "am" and flags & {"--continue", "--abort", "--skip", "--quit", "--show-current-patch", "-r",
                                "--resolved", "--retry"}:
        return None
    if sub == "apply":
        if flags & {"--check", "--stat", "--numstat", "--summary"} and "--apply" not in flags:
            return None
        if "--cached" in flags:
            return None
    srcs, i = [], 0
    while i < len(args):
        a = args[i]
        if a in GIT_APPLY_VALUE_OPTS:
            i += 2
            continue
        if not a.startswith("-") or a == "-":
            srcs.append(a)
        i += 1
    return _check_patch("git " + sub, srcs, reds, [cwd, CTX["root"]], cwd)


def _wild_control(tok, cwd, tree):
    """A write target the guard cannot spell out that could still be a control: a shell glob
    (`.claude/sw*`, `.claude/s?itches.json`) that matches one, or a word with a variable whose
    literal tail is `.claude/<control>` (`"$HOME/../$PWD/.claude/switches.json"`)."""
    if "$" in tok or PLACEHOLDER in tok:
        k = tok.rfind(".claude/")
        if k >= 0 and (k == 0 or tok[k - 1] == "/") and "$" not in tok[k:] and PLACEHOLDER not in tok[k:]:
            if profile.control_hit(tok[k:], PROTECTED, _prof()):
                return tok[k:]
        return None
    if not _globbed(tok, tok):
        return None
    for word in _brace_words(tok):
        absp = _pp_abs(word, cwd)
        rel = profile.rel_to_root(absp, CTX["root"]) if absp else None
        if rel is not None:
            hit = profile.control_glob_hit(rel, _prof(), tree)
            if hit:
                return hit
    return None


def _check_writes(prog, argv, reds, cwd):
    """self_protect and ticket-approval writes by one simple command."""
    args = argv[1:]
    home = _check_home_controls(prog, args, reds, cwd)
    if home and _switch("self_protect") != "off":      # the switch files are read only on a hit
        return home
    files, trees = _write_targets(prog, args, reds)
    for tok, tree in _pp_targets(prog, args, reds) + _operand_writes(prog, args):
        if tok not in files and tok not in trees:          # touch, rsync, mkdir, curl -o, find -delete, ed ...
            (trees if tree else files).append(tok)
    if prog == "patch":
        found = _check_patch_cmd(args, reds, cwd)
        if found:
            return found
    for t in files + trees:
        rel = _wild_control(t, cwd, t in trees)
        if rel:
            return _self_protect_decision(rel)
    for t in files + trees:
        rel = _protected_rel(t, cwd, tree=t in trees, root_ok=prog in ROOT_TREE_PROGS)
        if not rel and "$" in t:                 # `D=.claude; echo > $D/settings.json`
            texts, unresolved = _expand_word(t)
            for text in texts:                   # `for f in $D/.claude/switches.json; do echo > "$f"`
                rel = rel or _wild_control(text, cwd, t in trees) or (
                    None if unresolved else _protected_rel(text, cwd, tree=t in trees, root_ok=prog in ROOT_TREE_PROGS))
        if rel:
            return _self_protect_decision(rel)
    text = CTX.get("cmd") or ""
    cached = CTX.get("record_text")
    if not cached or cached[0] is not text:          # once per command: this runs for every segment
        cached = CTX["record_text"] = (text, bool(TICKET_RECORD_TEXT.search(text)))
    record = cached[1]
    if "APPROVED" in text or record:
        for t in files + trees:
            rel = _ticket_rel(t, cwd)
            if rel:
                return _approval_decision(rel, record=bool(record) and "APPROVED" not in text)
    if prog == "harness-setup" or (PY_RE.match(prog) and any(
            os.path.basename(a) == "harness-setup" for a in args[:3])):
        if "--write" in args:
            return Decision("ask", ASK_SETUP_WRITE, False, "self_protect", rule="setup-write")
    return None


def _self_protect_decision(rel):
    """A write to the project's harness controls: ask; deny from a subagent."""
    if CTX.get("subagent") and _switch("self_protect") != "off":
        return Decision("deny", DENY_SELF_PROJECT.format(rel=io.clean(rel, 120)), False, None, rule="self-protect")
    return Decision("ask", ASK_SELF_PROTECT.format(rel=io.clean(rel, 120)), False, "self_protect", rule="self-protect")


def _check_other_checkout(prog, args, reds, cwd):
    """A subagent's shell write outside the project into another git checkout (#70): a worktree of
    the project's repo (`<repo>-wt/*`, `.claude/worktrees/*`, the main checkout) or a checkout of a
    different repo. The write itself gets no decision (R1: uncertain, the auto-mode classifier
    judges it); only that checkout's harness controls, protected paths and ticket approval lines
    are judged (_checkout_controls). Git is asked only for a target outside the project
    (harness_lib.checkouts, cached per folder)."""
    if not CTX.get("subagent"):
        return None
    from harness_lib import checkouts
    for tok, tree in _pp_targets(prog, args, reds) + [(t, True) for t in _write_targets(prog, args, reds)[1]]:
        texts, unresolved = _expand_word(tok)
        absp = _pp_abs(texts[0], cwd) if texts and not unresolved else None
        if not absp or (io.rel_to_root(absp, CTX["root"]) is not None and io.rel_to_root(
                os.path.realpath(absp), os.path.realpath(CTX["root"])) is not None):
            continue                                 # in the project, also through symlinks
        top = checkouts.checkout_of(absp)
        found = _checkout_controls(prog, tok, tree, checkouts.rel_in(absp, top)) if top else None
        if found:
            return found
    return None


def _checkout_controls(prog, tok, tree, rel):
    """The decision for a write to `rel` in another git checkout (any repo): its harness
    controls are self_protect (as in the project; a folder that holds them counts for a tree
    write, the checkout itself only for rm / rmdir / shred), its protected paths are the project's
    protectedPaths entries (the entry's subagent decision), and an approval line written into a
    ticket under its paths.work is a ticket approval (as _ticket_rel in the project)."""
    if rel is None:
        return None
    if profile.control_hit(rel, PROTECTED, _prof()) or (
            tree and profile.fold_name(rel) in PROTECTED_DIRS and (rel or prog in ROOT_TREE_PROGS)):
        return _self_protect_decision(rel or ".")
    work = (io.s(_prof().get("paths", {}).get("work")) or "docs/work").strip("/")
    if "APPROVED" in (CTX.get("cmd") or "") and rel.endswith(".md") and (rel + "/").startswith(work + "/"):
        return _approval_decision(rel)
    entries = [e for e in _pp_entries() if e.get("write", True)] if rel else []
    entry = profile.protected_hit(entries, os.path.join(CTX["root"], rel), tree=tree, deep_tree=False) \
        if entries else None
    return _pp_decision(entry, tok) if entry else None


def _approval_decision(rel, record=False):
    deny, ask = (DENY_TICKET_RECORD, ASK_TICKET_RECORD) if record else (DENY_TICKET_APPROVAL, ASK_TICKET_APPROVAL)
    if CTX.get("subagent"):
        return Decision("deny", deny.format(rel=io.clean(rel, 120)), False, None, rule="ticket-approval")
    return Decision("ask", ask.format(rel=io.clean(rel, 120)), False, "self_protect", rule="ticket-approval")


# A shell edit of a ticket that names a line the done gate reads (guard-files RECORD_LOG_RE /
# RECORD_FM_RE): the kind / parent frontmatter, the create record, the scope history.
TICKET_RECORD_TEXT = re.compile(r"(?<![\w-])(?:kind|parent)\s*:|created \(|scope_paths\s*:|\bSCOPE\b")


PATH_QUOTES = "'\"`\n"
OPEN_MODE_PREFIX = re.compile(r"^[+<>|]+\s*")


def _path_mention(rx, cmd):
    """The first match of rx that reads as a path operand, or None. The text around a match up
    to the nearest quote or line break on each side (after a Perl open-mode prefix such as `>`)
    must hold no whitespace: `'~/.claude/plugins/x'`, `homedir() + '/.claude/plugins/x'` and a
    glob such as `'~/.claude/plugins/*/x'` count; the same path inside a sentence, or inside a
    shell line written into a doc as text (the consent line `H=$(ls -d <plugins cache>/... |
    sort -V | tail -1); ...`), is text, not a target. The project and home folders count as one
    word, so a space in their own names (`<home>/My Projects/app/.claude/...`) is no sentence."""
    bases = sorted({b for b in (CTX["root"], profile.home_dir()) if b and re.search(r"\s", b)} |
                   {os.path.realpath(b) for b in (CTX["root"], profile.home_dir()) if b and
                    re.search(r"\s", os.path.realpath(b))}, key=len, reverse=True)
    for m in rx.finditer(cmd):
        lo, hi = m.start(), m.end()
        while lo > 0 and cmd[lo - 1] not in PATH_QUOTES:
            lo -= 1
        while hi < len(cmd) and cmd[hi] not in PATH_QUOTES:
            hi += 1
        chunk = cmd[lo:hi].strip()
        for base in bases:
            chunk = chunk.replace(base, "/_")
        if not re.search(r"\s", OPEN_MODE_PREFIX.sub("", chunk)):
            return m
    return None


def _check_script_writes(cmd, progs):
    """Whole command: an interpreter whose inline script or heredoc names a harness control file
    (or a ticket, with APPROVED) and writes. A home control (HOME_CONTROL_TEXT) or a project control
    (PROTECTED_TEXT) counts only where it reads as a path (_path_mention), not where a doc line or
    sentence being written names it (`write('Add the hook to ~/.claude/settings.json.')`)."""
    if not any(INTERPRETERS.match(p) for p in progs) or not SCRIPT_WRITES.search(cmd):
        return None
    judged = _script_write_targets(cmd)
    if judged is not None:                  # the files the scripts really write (#68)
        found = _script_control(judged[0])
        if found:
            return found
        if not judged[1]:
            return _script_approval(cmd)
    m = _path_mention(HOME_CONTROL_TEXT, cmd)
    if m and _switch("self_protect") != "off":   # (read only when the text names one)
        return _home_decision(m.group(0), "a harness or Claude Code control")
    m = _path_mention(PROTECTED_TEXT, cmd)
    if m:
        return _self_protect_decision(m.group(0))
    return _script_approval(cmd)


def _script_approval(cmd):
    work = (io.s(_prof().get("paths", {}).get("work")) or "docs/work").strip("/")
    if "APPROVED" in cmd and work and work in cmd:
        return _approval_decision(work)
    return None


# --------------------------------------------------------------------------------------------
# The files an interpreter script really writes (#68). A script that writes one file while a
# string in it names a harness control or a protected path (a doc line, a test fixture, a
# replacement text) does not write that control: the targets of its write calls are what count.
# A target the guard cannot spell out (built at run time, a call it does not model) leaves the
# decision to the older text test (_path_mention / _pp_mentioned).
# --------------------------------------------------------------------------------------------

SCRIPT_OPEN = re.compile(r"(?<![\w$.])(?:(?:io|codecs|gzip|bz2|lzma|os|fs|fsp|File)\s*\.\s*)?open(?:Sync)?\s*\(")
SCRIPT_RECV_OPEN = re.compile(r"\.\s*open\s*\(")
OPEN_MODULES = {"io", "codecs", "gzip", "bz2", "lzma", "os", "fs", "fsp", "File", "webbrowser", "tarfile", "zipfile"}
FS_ANY = r"(?:\.\s*|(?<![\w$.]))"                  # any receiver, or a bare (imported) name
FS_MOD = r"(?:(?<![\w$.])(?:fs|fsp|fse|fsPromises|promises|fs\s*\.\s*promises)\s*\.\s*|(?<![\w$.]))"
# (language, call pattern ending at its `(`, target argument indexes (None: all), receiver is a
# target, the write removes, moves or re-permissions a tree)
SCRIPT_CALLS = [
    ("py", re.compile(r"\.\s*(?:write_text|write_bytes|touch|mkdir)\s*\("), (), True, False),
    ("py", re.compile(r"\.\s*(?:unlink|rmdir|chmod|lchmod)\s*\("), (), True, True),
    ("py", re.compile(r"\.\s*(?:rename|symlink_to|hardlink_to|link_to)\s*\("), (0,), True, True),
    ("py", re.compile(r"(?<![\w$.])os\s*\.\s*(?:mkdir|makedirs|truncate|mkfifo|utime)\s*\("), (0,), False, False),
    ("py", re.compile(r"(?<![\w$.])(?:os\s*\.\s*(?:remove|unlink|rmdir|removedirs|chmod|lchmod|chown|lchown)|"
                      r"shutil\s*\.\s*(?:rmtree|chown))\s*\("), (0,), False, True),
    ("py", re.compile(r"(?<![\w$.])(?:os\s*\.\s*(?:rename|renames|replace|symlink|link)|shutil\s*\.\s*move)\s*\("),
     (0, 1), False, True),
    ("py", re.compile(r"(?<![\w$.])shutil\s*\.\s*(?:copy|copy2|copyfile|copytree|copymode|copystat)\s*\("),
     (1,), False, False),
    ("js", re.compile(FS_ANY + r"(?:writeFile|appendFile|createWriteStream|outputFile|outputJson|writeJson|"
                      r"writeJSON|ensureFile|ensureDir|emptyDir|mkdirp|mkdirSync|truncateSync|utimesSync)"
                      r"(?:Sync)?\s*\("), (0,), False, False),
    ("js", re.compile(FS_ANY + r"(?:rmSync|rmdirSync|unlinkSync|chmodSync|chownSync|lchownSync)\s*\("),
     (0,), False, True),
    ("js", re.compile(FS_MOD + r"(?:rm|rmdir|unlink|mkdir|truncate|chmod|chown|lchown|utimes|remove)\s*\("),
     (0,), False, True),
    ("js", re.compile(FS_ANY + r"(?:renameSync|symlinkSync|linkSync|moveSync)\s*\("), (0, 1), False, True),
    ("js", re.compile(FS_MOD + r"(?:rename|symlink|link|move)\s*\("), (0, 1), False, True),
    ("js", re.compile(FS_ANY + r"(?:copyFile|copyFileSync|cpSync|copySync)\s*\("), (1,), False, False),
    ("js", re.compile(FS_MOD + r"(?:cp|copy)\s*\("), (1,), False, False),
    ("rb", re.compile(r"(?<![\w$.])File\s*\.\s*(?:write|binwrite)\s*\("), (0,), False, False),
    ("rb", re.compile(r"(?<![\w$.])(?:File\s*\.\s*(?:delete|unlink|rename|chmod|symlink|link|truncate)|"
                      r"FileUtils\s*\.\s*\w+)\s*\("), None, False, True),
    ("pl", re.compile(r"(?<![\w$>])(?:unlink|rename|chmod|truncate|symlink|link|mkdir|rmdir)\s*\("),
     None, False, True),
]
HANDLE_WRITE = re.compile(r"\.\s*write\s*\(|json\.dump\s*\(|\.\s*truncate\s*\(")
SCRIPT_PATH_WRAP = re.compile(r"^(?:str|Path|pathlib\s*\.\s*Path|PurePath|PosixPath|os\s*\.\s*fspath|"
                              r"os\s*\.\s*path\s*\.\s*(?:expanduser|abspath|realpath|normpath|join)|"
                              r"path\s*\.\s*(?:join|resolve|normalize)|File\s*\.\s*(?:join|expand_path))\s*\(")
STR_PREFIXED = re.compile(r"""^([rRbBuU]{0,2})('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")$""")
MASK = "\0"


def _mask_code(code, lang):
    """(masked, spans): the code with every string literal and comment blanked (same length), and
    their (start, end) spans. A write call or an assignment inside a string is text, not code."""
    out, spans, i, n = list(code), [], 0, len(code)
    line_comment = "#" if lang in ("py", "rb", "pl") else "//"
    while i < n:
        c = code[i]
        j = None
        if code.startswith(line_comment, i) or (lang == "php" and c == "#"):
            j = code.find("\n", i)
            j = n if j < 0 else j
        elif lang in ("js", "php") and code.startswith("/*", i):
            j = code.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif lang == "py" and code.startswith(("'''", '"""'), i):
            j = code.find(code[i:i + 3], i + 3)
            j = n if j < 0 else j + 3
        elif c in "'\"" or (c == "`" and lang in ("js", "rb", "pl")):
            j = i + 1
            while j < n and code[j] != c:
                if code[j] == "\\":
                    j += 1
                elif code[j] == "\n" and c != "`":
                    break
                j += 1
            j = min(j + 1, n)
        if j is None:
            i += 1
            continue
        spans.append((i, j))
        out[i:j] = MASK * (j - i)
        i = j
    return "".join(out), spans


def _call_args(masked, code, k):
    """([argument texts], end) of the call whose `(` is at masked[k], split at its top-level
    commas (a keyword argument keeps its `name=`), or None when the call does not close."""
    depth, start, args = 0, k + 1, []
    for j in range(k, len(masked)):
        ch = masked[j]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                if code[start:j].strip():
                    args.append(code[start:j].strip())
                return args, j + 1
        elif ch == "," and depth == 1:
            args.append(code[start:j].strip())
            start = j + 1
    return None


def _receiver(masked, code, dot):
    """The expression before `.method(` at masked[dot]: a name, a dotted name, or one call such as
    `Path('docs/x.md')`; None when it is anything else (`(root / 'x')`)."""
    head = masked[:dot].rstrip()
    m = re.search(r"(?:[A-Za-z_$][\w$]*\s*\.\s*)*[A-Za-z_$][\w$]*\s*(?:\((?:[^()]|\([^()]*\))*\))?$", head)
    return code[m.start():len(head)] if m else None


def _str_lit(expr, lang):
    """The text of a plain string literal (r'', b'' allowed; f-strings and interpolation: None)."""
    m = STR_PREFIXED.match(expr.strip())
    if not m or "f" in m.group(1).lower():
        return None
    if "r" in m.group(1).lower():
        return m.group(2)[1:-1]
    return _str_value(m.group(2), lang)


class _ScriptScope(object):
    def __init__(self, code, masked, lang, argv):
        self.code, self.masked, self.lang, self.argv = code, masked, lang, argv


def _kwarg(args, names):
    for a in args:
        m = re.match(r"^(\w+)\s*=(?!=)\s*(.*)$", a, re.S)
        if m and m.group(1) in names:
            return m.group(2)
    return None


def _positional(args, i):
    pos = [a for a in args if not re.match(r"^\w+\s*=(?!=)", a)]
    return pos[i] if i < len(pos) else None


def _name_values(name, sc, depth):
    """(values, unresolved) of a simple variable: every assignment of a literal (or of a path the
    guard can spell out); any other binding (a loop variable, `with ... as`, `+=`, an unpacking, a
    parameter) or no assignment leaves it unresolved."""
    e = re.escape(name)
    lead = r"(?<![\w$.])"
    other = [lead + r"for\b[^\n:]*?" + lead + e + r"(?![\w$])[^\n]*?\b(?:in|of)\b",
             r"\bas\s+" + e + r"(?![\w$])", lead + e + r"\s*(?:[-+*/%|&^@]|//|\*\*|<<|>>)=",
             r"(?m)(?:^|;)[ \t]*(?:[\w$]+\s*,\s*)*" + e + r"\s*(?:,\s*[\w$]+\s*)+=(?![=>])",
             r"(?m)(?:^|;)[ \t]*(?:[\w$]+\s*,\s*)+" + e + r"\s*=(?![=>])", lead + e + r"\s*:=",
             r"\b(?:def|function)\b[^\n]*\([^)]*" + lead + e + r"(?![\w$])", lead + e + r"\s*=>"]
    if any(re.search(p, sc.masked) for p in other):
        return [], True
    values, unresolved = [], False
    found = False
    for m in re.finditer(lead + r"(?:(?:const|let|var|my|our|local)\s+)?" + e + r"\s*(?::[^=\n]+)?=(?![=>])",
                         sc.masked):
        found = True
        depth_b, j = 0, m.end()
        while j < len(sc.masked):
            ch = sc.masked[j]
            if ch in "([{":
                depth_b += 1
            elif ch in ")]}":
                depth_b -= 1
            elif ch in "\n;" and depth_b <= 0:
                break
            j += 1
        vals, unres = _resolve_path(sc.code[m.end():j], sc, depth + 1)
        values += [v for v in vals if v not in values]
        unresolved = unresolved or unres
    return values, unresolved or not found


def _resolve_path(expr, sc, depth=0):
    """(values, unresolved) for a path expression in a script: a string literal, a variable
    assigned literals, Path(...) / os.path.join(...) / path.join(...) of those, `A / 'b'`, or
    sys.argv[N] (the interpreter's own arguments)."""
    e = expr.strip()
    while e.startswith("(") and e.endswith(")"):
        got = _call_args(_mask_code(e, sc.lang)[0], e, 0)
        if not got or got[1] != len(e):
            break
        e = e[1:-1].strip()
    if depth > 4 or not e:
        return [], True
    lit = _str_lit(e, sc.lang)
    if lit is not None:
        return ([], True) if ("$" in lit and sc.lang in ("pl", "php")) else ([lit], False)
    if sc.lang == "js":
        m = re.match(r"^`([^`$\\]*)`$", e)
        if m:
            return [m.group(1)], False
    masked = _mask_code(e, sc.lang)[0]
    m = re.match(r"^(.*?)\.\s*(?:resolve|expanduser|absolute)\s*\(\s*\)$", e, re.S)
    if m:
        return _resolve_path(m.group(1), sc, depth + 1)
    m = SCRIPT_PATH_WRAP.match(masked)
    got = _call_args(masked, e, m.end() - 1) if m else None
    if m and got and got[1] == len(e) and got[0]:
        parts = []
        for a in got[0]:
            vals, unres = _resolve_path(a, sc, depth + 1)
            if unres or not vals:
                return [], True
            parts.append(vals)
        out = [""]
        for vals in parts:
            out = [os.path.join(o, v) if o else v for o in out for v in vals][:PP_MAX_VARIANTS]
        return out, False
    if sc.lang == "py" and "/" in masked:
        pieces, depth_b, start = [], 0, 0
        for j, ch in enumerate(masked):
            if ch in "([{":
                depth_b += 1
            elif ch in ")]}":
                depth_b -= 1
            elif ch == "/" and depth_b == 0:
                pieces.append(e[start:j])
                start = j + 1
        if len(pieces) >= 1 and depth_b == 0:
            return _resolve_path("os.path.join(%s)" % ", ".join(pieces + [e[start:]]), sc, depth + 1)
    if sc.lang in ("py", "js", "rb") and "+" in masked:
        pieces, depth_b, start = [], 0, 0
        for j, ch in enumerate(masked):
            if ch in "([{":
                depth_b += 1
            elif ch in ")]}":
                depth_b -= 1
            elif ch == "+" and depth_b == 0 and masked[j + 1:j + 2] != "=" and masked[:j].strip():
                pieces.append(e[start:j])
                start = j + 1
        if pieces and depth_b == 0:
            out = [""]
            for piece in pieces + [e[start:]]:
                vals, unres = _resolve_path(piece, sc, depth + 1)
                if unres or not vals:
                    return [], True
                out = [o + v for o in out for v in vals][:PP_MAX_VARIANTS]
            return out, False
    m = re.match(r"^sys\s*\.\s*argv\s*\[\s*(\d+)\s*\]$", e)
    if m and sc.lang == "py":
        k = int(m.group(1))
        if sc.argv is None or k >= len(sc.argv):
            return [], True
        texts, unres = _expand_word(sc.argv[k])
        return ([], True) if unres else (texts, False)
    if re.match(r"^[A-Za-z_$@][\w$]*$", e):
        return _name_values(e, sc, depth)
    return [], True


def _code_write_targets(prog, code, argv):
    """([(path, tree)], unresolved) for the files an interpreter script writes: the targets of
    its open-for-write and file calls. unresolved is True when a target is built at run time or
    a write the guard sees in the code (SCRIPT_WRITES) is no call it models."""
    lang = _lang(prog)
    if not lang:
        return [], True
    if not SCRIPT_WRITES.search(code):
        return [], False
    masked, spans = _mask_code(code, lang)
    sc = _ScriptScope(code, masked, lang, argv)
    values, sites, unresolved = [], [], [False]

    def take(expr, tree):
        if expr is None:
            unresolved[0] = True
            return
        vals, unres = _resolve_path(expr, sc)
        unresolved[0] = unresolved[0] or unres
        values.extend((v, tree) for v in vals)

    for rx, recv in ((SCRIPT_OPEN, False), (SCRIPT_RECV_OPEN, True)):
        for m in rx.finditer(masked):
            r = _receiver(masked, code, m.start()) if recv else None
            if recv and r is not None and r.strip() in OPEN_MODULES:
                continue                      # io.open(...) and the like: read above
            got = _call_args(masked, code, m.end() - 1)
            sites.append((m.start(), m.end()))
            if got is None:
                unresolved[0] = True
                continue
            args = got[0]
            if lang == "pl" and not recv:
                if len(args) >= 3:
                    mode, target = _str_lit(args[1], lang), args[2]
                else:
                    spec = _str_lit(args[1], lang) if len(args) == 2 else None
                    mm = re.match(r"^\s*(\+?[<>]{1,2}|\|)?\s*(.*)$", spec or "", re.S)
                    mode, target = (mm.group(1) or "<", repr(mm.group(2))) if spec is not None else (None, None)
                if mode is None:
                    unresolved[0] = True
                elif ">" in mode or "+" in mode:
                    take(target, False)
                continue
            if m.group(0).lstrip().startswith("os") and not recv:
                flags = " ".join(args[1:2])
                if re.search(r"O_(?:WRONLY|RDWR|CREAT|APPEND|TRUNC)", flags):
                    take(_positional(args, 0), False)
                continue
            target = r if recv else (_kwarg(args, ("file", "path")) or _positional(args, 0))
            mode_expr = _kwarg(args, ("mode", "flags")) or _positional(args, 0 if recv else 1)
            if mode_expr is None:
                continue                      # no mode: a read
            mode = _str_lit(mode_expr, lang)
            if mode is None:
                unresolved[0] = True
            elif re.search(r"[wax+]", mode):
                take(target, False)
    for call_lang, rx, which, recv, tree in SCRIPT_CALLS:
        if call_lang != lang:
            continue
        for m in rx.finditer(masked):
            got = _call_args(masked, code, m.end() - 1)
            sites.append((m.start(), m.end()))
            if got is None:
                unresolved[0] = True
                continue
            if recv:
                take(_receiver(masked, code, m.start()), tree)
            for i in (range(len(got[0])) if which is None else which):
                take(_positional(got[0], i), tree)
    for m in SCRIPT_WRITES.finditer(code):
        if any(a <= m.start() < b for a, b in spans) or any(a <= m.start() < b for a, b in sites):
            continue
        if HANDLE_WRITE.match(m.group(0)):
            continue                          # a write to a handle: its open is judged above
        unresolved[0] = True
    return values, unresolved[0]


def _interp_scripts(cmd):
    """[(prog, code, argv, cwd)] for every interpreter script in cmd: inline code (-c / -e), a
    literal script fed on stdin (a heredoc, a here-string, echo piped in) and a script this command
    wrote from a heredoc and then runs; argv is the script's own sys.argv and cwd the folder it runs
    in (None: unknown). A script file on disk is not read here: its operands are judged per
    command (_operand_writes). None when some interpreter reads a stdin script built at run time."""
    out, written, at = [], {}, 0
    segs = split_commands(cmd)
    docs = _heredocs(cmd) if "<<" in cmd else []
    cwd = CTX["cwd"] or CTX["root"] or ""
    for k, segment in enumerate(segs):
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        chdirs = []
        argv = _strip_prefixes(_tokenize(segment), chdirs)
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        if prog in ("cd", "pushd", "popd"):
            cwd = _script_cd(argv, cwd)
            continue
        here = cwd
        for d in chdirs:                    # `env -C X` / `sudo -D X`: this command runs in X
            here = _script_cd(["cd", d], here)
        if prog in ("cat", "tee") and "<<" in segment:
            doc = next((d for d in docs if idx >= 0 and idx <= d[0] <= idx + len(segment)), None)
            targets = [(cwd, t) for op, t in _redirects(segment) if op == "out"] + (
                [(here, a) for a in argv[1:] if not a.startswith("-")] if prog == "tee" else [])
            for base, t in targets:
                if doc and base is not None:
                    written[os.path.normpath(os.path.join(base, t))] = doc
            continue
        if not INTERPRETERS.match(prog):
            continue
        codes = _inline_code(argv)
        if codes:
            last = max([i for i, a in enumerate(argv) if any(a is c for c in codes)] or [len(argv)])
            for code in codes:
                out.append((prog, code, ["-c"] + argv[last + 1:], here))
            continue
        pos = [a for a in argv[1:] if not a.startswith("-") or a == "-"]
        if _stdin_code(segment, argv, cmd, idx):
            script, _ = _literal_stdin(cmd, segs, k, segment)
            if script is None:
                return None
            out.append((prog, script, ["-"] + (pos[1:] if pos[:1] == ["-"] else pos), here))
            continue
        doc = written.get(os.path.normpath(os.path.join(here, pos[0]))) if pos and here is not None else None
        if doc:
            if not doc[2]:
                return None
            out.append((prog, doc[1], pos, here))
    return out


def _script_cd(argv, cwd):
    """The folder after `cd` / `pushd` in the command, or None when the guard cannot spell it."""
    if os.path.basename(argv[0]) == "popd" or cwd is None:
        return None
    args = [a for a in argv[1:] if a not in ("-L", "-P", "-e", "-@", "--")]
    word = args[0] if args else "~"
    if word == "-":
        return None
    texts, unresolved = _expand_word(word)
    if unresolved or len(texts) != 1:
        return None
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(texts[0])))


def _script_write_targets(cmd):
    """([(absolute path, tree)], unresolved) the interpreter scripts of cmd write
    (_code_write_targets), or None when a script cannot be read. A relative target is taken from
    the folder the script runs in (a `cd` the guard cannot spell out leaves it unknown)."""
    scripts = _interp_scripts(cmd)
    if scripts is None:
        return None
    out, unresolved = [], False
    for prog, code, argv, cwd in scripts:
        vals, unres = _code_write_targets(prog, code, argv)
        unresolved = unresolved or unres
        for v, tree in vals:
            texts = [v]
            if "$" in v or PLACEHOLDER in v:      # `python3 -c "...open('$S/x','w')"`: the shell's value
                more, unres = _expand_word(v)
                if unres:
                    unresolved = True
                    continue
                texts += more
            for text in texts:
                text = os.path.expanduser(profile.expand_home(text))
                if not os.path.isabs(text):
                    if cwd is None:
                        unresolved = True
                        continue
                    text = os.path.join(cwd, text)
                out.append((os.path.normpath(text), tree))
    return out, unresolved


def _script_control(values):
    """The self_protect decision for the first script write target that is a harness control
    (a home control first, as _check_script_writes reads them), or None."""
    cwd = CTX["cwd"] or CTX["root"]
    for v, tree in values:
        absp = _pp_abs(v, cwd)
        what = profile.self_protect_hit(CTX["root"], absp, tree=tree) if absp else None
        if (what or HOME_CONTROL_TEXT.search(v)) and _switch("self_protect") != "off":
            return _home_decision(v, what or "a harness or Claude Code control")
    for v, tree in values:
        m = None if _temp_path(v) else PROTECTED_TEXT.search(v)     # a sandbox copy in a temp folder
        rel = _protected_rel(v, cwd, tree=tree) or (m.group(0) if m else None)
        if rel:
            return _self_protect_decision(rel)
    return None


# --------------------------------------------------------------------------------------------
# Protected paths (profile guards.protectedPaths; switch hard_stops): shell writes into them
# --------------------------------------------------------------------------------------------

DENY_PROTECTED = ("harness protected path `{id}`: {reason} This command writes `{path}` (protected: "
                  "`{glob}`). Reads stay free.")
ASK_PROTECTED_VAR = ("harness guard-bash: this command writes to `{tok}`, a path decided at run time "
                     "(a variable, `$(...)` or an unknown folder), and the profile protects paths "
                     "(guards.protectedPaths) that it could be. Spell the path out, or confirm the user "
                     "asked for it.")
PP_VALUE_OPTS = {
    "truncate": {"-s", "--size", "-r", "--reference"},
    "touch": {"-t", "-d", "-r", "--date", "--reference"},
    "mkdir": {"-m", "--mode"},
    "install": {"-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix"},
    "cp": {"-S", "--suffix"}, "mv": {"-S", "--suffix"}, "ln": {"-S", "--suffix"},
    "rsync": {"-e", "--rsh", "--exclude", "--include", "--filter", "-f", "--files-from", "--exclude-from",
              "--include-from", "--chmod", "--chown", "--log-file", "--rsync-path", "--partial-dir",
              "--temp-dir", "-T", "--backup-dir", "--suffix", "--timeout", "--port", "--password-file",
              "--bwlimit", "--max-size", "--min-size", "--compare-dest", "--copy-dest", "--link-dest"},
    "sed": set(), "perl": set(),
    "chmod": set(), "chown": set(), "chgrp": set(),
    "tee": set(), "rm": set(), "rmdir": set(), "shred": {"-n", "--iterations", "-s", "--size"}, "unlink": set(),
}
PP_TREE_PROGS = {"rm", "rmdir", "shred", "unlink", "chmod", "chown", "chgrp"}
PP_FILE_PROGS = {"tee", "truncate", "touch", "mkdir"}
PP_MAX_VARIANTS = 16
SHELL_WRITES = re.compile(r">|\b(?:tee|cp|mv|install|ln|rsync|dd|truncate|touch|mkdir|chmod|chown|rm|"
                          r"sed\s+-\w*i|perl\s+-\w*i)\b")
MKTEMP_ASSIGN = re.compile(r"(?:^|[\s;&|(])([A-Za-z_][A-Za-z0-9_]*)=[\"']?\$\(\s*mktemp\b")
SAFE_ENV_VARS = ("TMPDIR", "TMP", "TEMP")


def _pp_entries():
    """The profile's protectedPaths, compiled once per context. A malformed list marks the
    profile broken (every non-read-only command then asks)."""
    if CTX["pp"] is None:
        entries, err = profile.protected_paths(_prof(), CTX["root"])
        if err:
            _mark_broken(err, "guard-bash:protectedPaths", ValueError("protectedPaths"))
        CTX["pp"] = entries
    return [e for e in CTX["pp"] if not e.get("switch") or _switch(e["switch"]) != "off"]


def _record_assignments(argv):
    """Remember `NAME=value` words a simple command assigns in the shell (leading assignments,
    export/declare/local/readonly/typeset; a `for` / `select` loop name takes each word of its
    list). Every value seen is kept: a later write is judged against each of them."""
    k = 0
    while k < len(argv) and argv[k] in SHELL_KEYWORDS:      # `do for f in ...`
        k += 1
    if argv[k:k + 1] in (["for"], ["select"]) and argv[k + 2:k + 3] == ["in"] and \
            re.match(r"^[A-Za-z_]\w*$", argv[k + 1]):
        vals = CTX["assign"].setdefault(argv[k + 1], [])
        vals += [w for w in argv[k + 3:] if w not in vals]
        return
    i = 0
    while i < len(argv):
        t = argv[i]
        if ENV_ASSIGN_RE.match(t):
            name = re.match(r"[A-Za-z_][A-Za-z0-9_]*", t).group(0)
            value = t.split("=", 1)[1]
            if PLACEHOLDER in value and name in CTX["tmpvars"] and value.strip() == PLACEHOLDER:
                value = os.path.join(os.path.realpath(_tempdir()), "harness-mktemp")
            vals = CTX["assign"].setdefault(name, [])
            if value not in vals:
                vals.append(value)
            i += 1
            continue
        if t in ("export", "declare", "typeset", "local", "readonly") and i == 0:
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 1
            continue
        break


ANSI_C = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
EMPTY_QUOTES = re.compile(r"(?<=[^\s;&|<>()])(?:''|\"\")|(?:''|\"\")(?=[^\s;&|<>()])")
BACKTICK_ECHO = re.compile(r"`\s*echo\s+([^\s$`()'\";&|<>\\-][^$`()'\";&|<>\\\n]*?)\s*`")


def _ansi_c(body):
    """The text of a bash $'...' string (\\xHH, \\NNN octal, \\n, \\t, \\\\, \\')."""
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        n = body[i + 1]
        m = re.match(r"x([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{1,4})", body[i + 1:])
        if m:
            out.append(chr(int(m.group(1) or m.group(3), 16)) if (m.group(1) or m.group(3)) else chr(int(m.group(2), 8)))
            i += 1 + m.end()
            continue
        out.append({"n": "\n", "t": "\t", "r": "\r", "a": "", "b": "", "e": "", "f": "", "v": ""}.get(n, n))
        i += 2
    return "".join(out)


def _plain_text(cmd):
    """cmd with spellings the shell turns into plain words written plainly: $'...' (decoded and
    single-quoted), empty quotes inside a word (`.e''nv`), `$(echo <literal>)` and `` `echo <literal>` ``."""
    if "$'" in cmd:
        cmd = ANSI_C.sub(lambda m: shlex.quote(_ansi_c(m.group(1))), cmd)
    if "''" in cmd or '""' in cmd:
        cmd = EMPTY_QUOTES.sub("", cmd)
    for _ in range(8):                      # `'.' + 'env'` in inline code is `'.env'`
        if "+" not in cmd:
            break
        joined = STR_CONCAT.sub(lambda m: m.group(1) + m.group(2) + m.group(4) + m.group(1), cmd)
        if joined == cmd:
            break
        cmd = joined
    if "echo" in cmd and ("$(" in cmd or "`" in cmd):
        cmd = ECHO_SUBST.sub(lambda m: m.group(1), cmd)
        cmd = BACKTICK_ECHO.sub(lambda m: m.group(1), cmd)
    return cmd


STR_CONCAT = re.compile(r"(['\"])([^'\"\\\n]{0,200})\1\s*\+\s*(['\"])([^'\"\\\n]{0,200})\3")
SIMPLE_ASSIGN = re.compile(r"(?:^|[;&|(\s])([A-Za-z_]\w*)=([^\s;&|()$`'\"<>]+)(?=[\s;&|)]|$)")


def _built_text(cmd):
    """cmd with the values it assigns (`x=push; git $x ...`, one literal value per name) put in,
    after _plain_text. The same text when nothing changes."""
    text = _plain_text(cmd)
    values = {}
    for name, value in SIMPLE_ASSIGN.findall(text):
        values.setdefault(name, set()).add(value)
    for name, vals in values.items():
        if len(vals) == 1:
            v = next(iter(vals))
            text = re.sub(r"\$\{%s\}|\$%s\b" % (name, name), lambda m: v, text)
    return text


LOOP_LIST = re.compile(r"(?:^|[;&|(\s])(?:for|select)\s+([A-Za-z_]\w*)\s+in\s+([^;\n&|()`]*?)\s*(?:;|\n)\s*do(?=\s)")


def _loop_texts(text):
    """`text` once per value of its `for` / `select` loop names (`for o in -f; do git push $o ...`):
    each loop's list read as words, each `$NAME` / `${NAME}` put in. A list the guard cannot read
    (a `$`, `$(...)`) gives no variant for that name: the command is judged as written (R1: a value
    decided at run time is uncertain, as `git reset $(cat x)` without a loop). At most
    MAX_NAME_VALUES variants."""
    outs = [text]
    for m in LOOP_LIST.finditer(text):
        name = m.group(1)
        try:
            values = shlex.split(m.group(2), posix=True)
        except ValueError:
            continue
        if not values or any("$" in v or PLACEHOLDER in v for v in values):
            continue
        ref = re.compile(r"\$\{%s\}|\$%s(?!\w)" % (name, name))
        if not ref.search(text):
            continue
        outs = [ref.sub(lambda _m, v=v: shlex.quote(v), o) for o in outs for v in values][:MAX_NAME_VALUES]
    return [o for o in outs if o != text]


def _check_built(cmd):
    """R-b (security review 0.3.1): a command whose program or words are built at run time keeps the
    destructive decision of the command it builds: the built text (assignments, $'...', empty quotes,
    `$(echo ...)` put in) is judged, and only its destructive, control or secret findings count. A
    program word still decided at run time (`$X ...`, `eval "$X"`, `sh -c "$X"`) in a command that
    names a destructive action (DESTRUCTIVE_WORDS) is a hidden command: ask, deny from a subagent."""
    if "$" not in cmd and "`" not in cmd and "eval" not in cmd and "''" not in cmd and '""' not in cmd:
        return None
    built = _built_text(cmd)
    kept = None
    for text in ([built] if built != cmd else []) + _loop_texts(built)[:MAX_NAME_VALUES]:
        saved = {k: CTX.get(k) for k in ("uncertain", "cwd", "cwd_unknown", "oldpwd")}
        try:
            found = _find(text, 1)
        finally:
            CTX.update(saved)
        if found and io.RULE_POLICY.get(found[4]) not in ("uncertain", "uncertain-main"):
            if found[0] == "deny":
                return found
            kept = kept or found
    if kept:
        return kept
    for segment in split_commands(built)[:64]:
        argv = _strip_prefixes(_tokenize(segment))
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        run_time = "$" in argv[0] or PLACEHOLDER in argv[0] or \
            (prog == "eval" and any("$" in a or PLACEHOLDER in a for a in argv[1:])) or \
            (prog in SHELLS and "-c" in argv[1:-1] and any("$" in a or PLACEHOLDER in a for a in argv[argv.index("-c") + 1:][:1]))
        if run_time:
            m = BUILT_WORDS.search(built)
            word = m.group(0) if m else None
            if word:
                return Decision("ask", ASK_HIDDEN_BIG.replace("is too big for the guard to read ({what})",
                                                              "builds its program at run time").format(
                                    word=io.clean(word, 40)), False, "hard_stops", rule="hidden-command")
    return None


ECHO_SUBST = re.compile(r"\$\(\s*echo\s+([^\s$`()'\";&|<>\\-][^$`()'\";&|<>\\\n]*?)\s*\)")
PWD_SUBST = re.compile(r"\$\(\s*pwd(?:\s+-[LP])?\s*\)|`\s*pwd(?:\s+-[LP])?\s*`")
READ_BUILTINS = {"read", "mapfile", "readarray"}
READ_VALUE_OPTS = {"read": {"-a", "-d", "-i", "-n", "-N", "-p", "-t", "-u"},
                   "mapfile": {"-d", "-n", "-O", "-s", "-u", "-C", "-c"}}


def _record_here_reads(segment, argv):
    """`read [-r] f <<< WORD`, `mapfile -t a <<< WORD`: the variables now hold WORD (a path the
    command may read later as "$f" or "${a[0]}")."""
    argv = _strip_prefixes(argv)
    if not argv or argv[0] not in READ_BUILTINS:
        return
    here = [t for op, t in _redirects(segment) if op == "here"]
    if not here:
        return
    opts = READ_VALUE_OPTS["read" if argv[0] == "read" else "mapfile"]
    names, k = [], 1
    while k < len(argv):
        a = argv[k]
        if a in opts:
            if a == "-a" and k + 1 < len(argv):
                names.append(argv[k + 1])
            k += 2
            continue
        if not a.startswith("-") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", a):
            names.append(a)
        k += 1
    if not names:
        names = ["REPLY" if argv[0] == "read" else "MAPFILE"]
    for name in names:
        for word in here:
            vals = CTX["assign"].setdefault(name, [])
            value = word.strip()
            if value not in vals:
                vals.append(value)


def _tempdir():
    import tempfile
    return tempfile.gettempdir()


def _expand_word(tok, depth=0):
    """(texts, unresolved) for one shell word: `~`, `$HOME` / `${HOME}`, $TMPDIR and values this
    command assigns are put in. When some part stays unknown (another variable, `$(...)`), the
    texts are what comes before it and unresolved is True."""
    tok = profile.expand_home(tok)
    if tok.startswith("~"):
        user_home = os.path.expanduser(tok.split("/", 1)[0])
        if user_home.startswith("~"):
            return [""], True
        tok = user_home + tok[len(tok.split("/", 1)[0]):]
    cut_sub = tok.find(PLACEHOLDER)
    cut_var = tok.find("$")
    cuts = [c for c in (cut_sub, cut_var) if c >= 0]
    if not cuts:
        return [tok], False
    i = min(cuts)
    if i == cut_sub or depth >= 4:
        return [tok[:i]], True
    m = VAR_RE.match(tok, i)
    if not m:
        return [tok[:i]], True
    name = m.group(1) or m.group(2)
    if name == "HOME":
        values = [profile.home_dir()]
    elif name == "PWD" and name not in CTX["assign"] and not CTX["cwd_unknown"] and CTX["cwd"]:
        values = [CTX["cwd"]]                       # the folder the command is in at this point
    elif name == "OLDPWD" and name not in CTX["assign"] and CTX.get("oldpwd") and not CTX["cwd_unknown"]:
        values = [CTX["oldpwd"]]                    # the folder before this command's last cd
    elif name in CTX["assign"]:
        values = CTX["assign"][name]
    elif name in SAFE_ENV_VARS and os.environ.get(name):
        values = [os.environ[name]]
    else:
        return [tok[:i]], True
    texts, unresolved = [], False
    for v in values:
        sub, unres = _expand_word(tok[:i] + v + tok[m.end():], depth + 1)
        unresolved = unresolved or unres
        for t in sub:
            if t not in texts and len(texts) < PP_MAX_VARIANTS:
                texts.append(t)
    return texts, unresolved


def _pp_abs(text, cwd):
    if os.path.isabs(text):
        return os.path.normpath(text)
    if CTX["cwd_unknown"] or not cwd:
        return None
    return os.path.normpath(os.path.join(cwd, text))


def _pp_decision(entry, tok):
    return Decision(entry["subagentDecision"] if CTX.get("subagent") else entry["decision"], DENY_PROTECTED.format(
        id=io.clean(entry["id"], 60), reason=entry["reason"].rstrip(".") + ".", path=io.clean(tok, 120),
        glob=io.clean(entry["glob"], 120)), False, "hard_stops", rule=_token(entry["id"]),
        family=entry.get("switch"))


def _pp_judge(tok, tree, cwd, keep=None):
    """The protected-path decision for one write target, or None (`keep`: an entry filter)."""
    entries = [e for e in _pp_entries() if e.get("write", True) and (keep is None or keep(e))]
    if not entries or not tok:
        return None
    if _brace_wide(tok):
        return Decision("ask", ASK_BRACES.format(tok=io.clean(tok, 80)), False, "hard_stops", rule="brace-cap")
    texts, unresolved = [], False
    for word in _brace_words(tok):
        more, unres = _expand_word(word)
        texts += [t for t in more if t not in texts]
        unresolved = unresolved or unres
    for text in texts:
        if unresolved:
            # the known head of the path: a target under a protected folder is that folder's write
            head = text[:text.rfind("/") + 1] if "/" in text else ""
            absp = _pp_abs(head + "_", cwd) if head else None
            entry = profile.protected_hit(entries, absp) if absp else None
        else:
            absp = _pp_abs(text, cwd)
            if absp is None:
                unresolved = True
                continue
            entry = profile.protected_hit(entries, absp, tree=tree, deep_tree=False)
        if entry:
            return _pp_decision(entry, tok)
    if unresolved and not _temp_target(texts, cwd, entries):
        return Decision("ask", ASK_PROTECTED_VAR.format(tok=io.clean(tok.replace(PLACEHOLDER, "$(...)"), 120)),
                        False, "hard_stops", rule="protected-path-unresolved")
    return None


TEMP_ROOTS = ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp")


def _temp_roots():
    roots = set()
    for r in TEMP_ROOTS + (_tempdir(), os.environ.get("TMPDIR") or ""):
        if r and os.path.isabs(r):
            roots.update({os.path.normpath(r), os.path.realpath(r)})
    return roots


def _temp_path(path):
    """True when the absolute `path` lies in a temp folder ($TMPDIR, /tmp, the session scratch
    folder) and neither in the project nor in a folder that holds it."""
    if not path or not os.path.isabs(path):
        return False
    forms = {os.path.normpath(path), os.path.realpath(path)}
    if not any(profile._under(f, r, False) for f in forms for r in _temp_roots()):
        return False
    return not any(profile._under(f, b, True) for f in forms for b in _kept_folders())


def _kept_folders():
    """Folders a temp-folder write never counts as free in: the project, the home folder and the
    plugin data folder (each, and any folder above it)."""
    out = set()
    for b in (CTX["root"], profile.home_dir(), os.environ.get("CLAUDE_PLUGIN_DATA")):
        if b:
            out.update({os.path.normpath(b), os.path.realpath(b)})
    return out


def _temp_target(texts, cwd, entries):
    """True when every run-time write target (the known head of each spelling, `texts`) lies in a
    temp folder ($TMPDIR, /tmp, the session scratch folder under it): the folder holding the
    unknown name is under a temp root, is neither in the project nor above it, and holds no
    protected path. Such a write (`> "$TMPDIR/$r.json"`, `D=<scratch>; > $D/$f`) is free."""
    if not texts:
        return False
    roots = _temp_roots()
    bases = _kept_folders()
    lits = [lit.rstrip("/") for e in entries for lit in e["literals"] if lit.rstrip("/")]
    for text in texts:
        head = text[:text.rfind("/") + 1] if "/" in text else ""
        folder = _pp_abs(head or ".", cwd)
        if not folder:
            return False
        forms = {folder, os.path.realpath(folder)}
        if not any(profile._under(f, r, False) for f in forms for r in roots):
            return False
        if any(profile._under(f, b, False) or profile._under(b, f, False) for f in forms for b in bases):
            return False                     # in the project, or a folder that holds it
        if any(profile._under(lit, f, False) for f in forms for lit in lits):
            return False                     # a protected path lies in that folder
    return True


def _pp_positionals(prog, args):
    """The non-option words of a command (values of PP_VALUE_OPTS options left out)."""
    value_opts = PP_VALUE_OPTS.get(prog, set())
    pos, skip = [], False
    for k, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a == "--":
            pos += args[k + 1:]
            break
        if a in value_opts:
            skip = True
            continue
        if a.startswith("-") and a != "-":
            continue
        pos.append(a)
    return pos


def _edited_files(prog, args):
    """The files `sed -i` / `perl -i` edit: the positional words, minus the script itself when no
    -e/-f (sed) or -e/-E (perl) gave it. Short groups are read letter by letter: after `i` the
    rest is the backup suffix; an expression letter takes the rest of the group or the next word."""
    expr = "ef" if prog == "sed" else "eE"
    valued = "l" if prog == "sed" else "IMmx0"
    files, has_expr, k, bsd = [], False, 0, False
    while k < len(args):
        a = args[k]
        k += 1
        if a == "--":
            files += args[k:]
            break
        if a in ("--expression", "--file"):
            has_expr, k = True, k + 1
            continue
        if a.startswith("--"):
            has_expr = has_expr or a.startswith(("--expression=", "--file="))
            continue
        if not a.startswith("-") or a == "-":
            files.append(a)
            continue
        body = a[1:]
        for j, ch in enumerate(body):
            if ch == "i":
                if prog == "sed" and j == len(body) - 1 and k < len(args) and args[k] == "":
                    bsd, k = True, k + 1       # BSD `sed -i '' SCRIPT FILE`: '' is the backup suffix
                break
            if ch in expr:
                has_expr = True
                if j == len(body) - 1:
                    k += 1
                break
            if ch in valued:
                if j == len(body) - 1 and prog == "sed":
                    k += 1
                break
    if has_expr:
        return files
    return files[1:] or (files if bsd else [])     # `sed -i '' FILE` (GNU: an empty script): FILE


def _pp_targets(prog, args, reds):
    """[(word, tree)] a simple command writes: tree marks a remove, move-away, link or
    permission change, which also counts when the protected folder lies under the target."""
    out = [(t, False) for op, t in reds if op == "out"]
    if prog == "find":
        if "-delete" in args or any(os.path.basename((_strip_prefixes(w) or ["true"])[0]) not in FIND_LOOKERS
                                    for w in _find_exec_words(args)):
            out += [(p, True) for p in _find_starts(args)]   # it may remove or change anything below
        return out
    if prog not in PP_VALUE_OPTS and prog not in ("dd", "curl", "wget"):
        return out
    pos = _pp_positionals(prog, args)
    if prog in ("sed", "perl"):
        if prog == "sed" and not _sed_in_place(args):
            return out
        if prog == "perl" and not any(re.match(r"^-[a-zA-Z]*i", a) for a in args):
            return out
        out += [(p, False) for p in _edited_files(prog, args)]
    elif prog in ("chmod", "chown", "chgrp"):
        ref = any(a.startswith("--reference") for a in args)
        out += [(p, True) for p in (pos if ref else pos[1:])]
    elif prog in PP_TREE_PROGS:
        out += [(p, True) for p in pos]
    elif prog in PP_FILE_PROGS:
        out += [(p, False) for p in pos]
    elif prog in ("cp", "install", "mv", "ln", "rsync"):
        target = None
        for k, a in enumerate(args):
            if a in ("-t", "--target-directory") and k + 1 < len(args):
                target = args[k + 1]
            elif a.startswith("--target-directory="):
                target = a.split("=", 1)[1]
        if prog == "install" and any(re.match(r"^-[a-zA-Z]*d", a) or a == "--directory" for a in args):
            return out + [(p, False) for p in pos]
        pos = [p for p in pos if p != target]
        dests, srcs = ([target], pos) if target else (pos[-1:], pos[:-1])
        for d in dests:
            out.append((d, any(src.endswith("/") for src in srcs)))
            for src in srcs:
                out.append((d.rstrip("/") + "/" + os.path.basename(src.rstrip("/")), True))
        if prog in ("mv", "ln"):
            out += [(src, True) for src in srcs]   # moving it away; a link that aliases it
    elif prog == "dd":
        out += [(a[3:], False) for a in args if a.startswith("of=")]
    elif prog in ("curl", "wget"):
        long_opt, short = ("--output", "-o") if prog == "curl" else ("--output-document", "-O")
        for k, a in enumerate(args):
            if a in (short, long_opt) and k + 1 < len(args):
                out.append((args[k + 1], False))
            elif a.startswith(long_opt + "="):
                out.append((a.split("=", 1)[1], False))
            elif a.startswith(short) and len(a) > 2 and not a.startswith("--"):
                out.append((a[2:], False))
    return out


def _check_protected(prog, argv, reds, cwd):
    """[Decision] for the protected paths a simple command writes (deny first)."""
    if not _pp_entries():
        return []
    found = []
    keep = (lambda e: not _find_names_skip(argv[1:], e)) if prog == "find" else None
    for tok, tree in _pp_targets(prog, argv[1:] if argv else [], reds):
        d = _pp_judge(tok, tree, cwd, keep)
        if d:
            if d.decision == "deny":
                return [d]
            found.append(d)
    return found[:1]


DENY_PROTECTED_READ = ("harness protected path `{id}`: {reason} This command reads `{path}` (protected for "
                       "reads too: `{glob}`).")
GREP_PROGS = {"grep", "egrep", "fgrep"}
ALWAYS_RECURSIVE = {"rg", "ag", "ack", "rsync", "tar", "bsdtar", "zip", "7z", "7za"}
FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}


def _find_starts(args):
    """The start folders of a `find` command (the words before its first expression)."""
    starts = []
    for a in args:
        if a.startswith("-") or a in ("(", "!", ")"):
            if a in ("-H", "-L", "-P"):
                continue
            break
        starts.append(a)
    return starts or ["."]


def _find_names(args):
    """[(pattern, kind)] from `find -name/-iname/-path/-ipath/-wholename` (kind: name|path, i: fold)."""
    out = []
    for k, a in enumerate(args[:-1]):
        if k and args[k - 1] in ("-not", "!"):
            continue              # `-not -path '*/.env*'` leaves the file out
        if a in ("-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"):
            out.append((args[k + 1], "name" if a.endswith("name") and "whole" not in a else "path",
                        a.startswith("-i")))
    return out


FIND_LOOKERS = {"ls", "stat", "du", "wc", "test", "[", "echo", "printf", "basename", "dirname", "realpath",
                "readlink", "true", "false", "file", "cat", "head", "tail", "grep", "egrep", "fgrep", "less",
                "md5sum", "sha1sum", "sha256sum", "shasum", "xxd", "od", "diff", "cmp"}   # read or look, never write
FIND_NONREADERS = {"ls", "stat", "du", "wc", "test", "[", "echo", "printf", "basename", "dirname", "realpath",
                   "readlink", "touch", "chmod", "chown", "mkdir", "true", "false", "file"}


def _find_exec_words(args):
    """[argv] of each `-exec|-execdir|-ok|-okdir ... ;|+` command of a find."""
    out, cur = [], None
    for a in args:
        if cur is None:
            if a in FIND_EXEC:
                cur = []
        elif a in (";", "+", "\\;"):
            out.append(cur)
            cur = None
        else:
            cur.append(a)
    if cur:
        out.append(cur)
    return out


def _find_exec_reader(args):
    """True when a find's -exec runs a program that reads file contents (not ls, stat, wc, ...)."""
    for words in _find_exec_words(args):
        argv = _strip_prefixes(words)
        if argv and os.path.basename(argv[0]) not in FIND_NONREADERS:
            return True
    return False


def _check_find_reads(args, entries, cwd):
    """A `find` under a folder that holds a read-protected file, whose -name / -path test matches
    that file, lists it for a reader (`| xargs cat`, `$(find ...)`): the entry, or None."""
    names = _find_names(args)
    if not names or not (_find_exec_reader(args) or LISTED_INTO.search(CTX.get("cmd") or "")):
        return None               # names listed, nothing read
    if not _find_exec_reader(args) and _listed_consumer() in FIND_NONREADERS:
        return None               # `| xargs ls -l`: names, not contents
    for start in _find_starts(args):
        texts, unresolved = _expand_word(start)
        if unresolved:
            continue
        absp = _pp_abs(texts[0], cwd)
        entry = profile.protected_hit(entries, absp, tree=True) if absp else None
        if not entry:
            continue
        for lit in entry.get("samples") or entry["literals"]:
            for pat, kind, fold in names:
                target = os.path.basename(lit) if kind == "name" else lit
                if fold or profile.CASE_FOLD:
                    target, pat = target.lower(), pat.lower()
                if fnmatch.fnmatchcase(target, pat):
                    return entry
    return None


def _recursive_read(prog, args):
    """True when the program reads whole folders (grep -r, rg, cp -r, rsync, tar, zip,
    find -exec), so a folder that holds a read-protected path counts as reading it."""
    if prog in ALWAYS_RECURSIVE:
        return True
    shorts = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if prog in GREP_PROGS:
        return bool(set(shorts) & {"r", "R"}) or any(a in ("--recursive", "--dereference-recursive") or
                                                     a.startswith("--directories=recurse") for a in args)
    if prog in ("cp", "scp"):
        return bool(set(shorts) & {"r", "R", "a"}) or any(a in ("--recursive", "--archive") for a in args)
    if prog == "find":
        return _find_exec_reader(args)
    if prog == "git":
        return _git_grep_mode(args) is not None
    return False


def _git_grep_mode(args):
    """"no-index" / "untracked" when `git grep` reads files git does not track (with
    --exclude-standard / --untracked .gitignore still applies), else None."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in GIT_GLOBAL_OPTS_WITH_ARG else 1
    if i >= len(args) or args[i] != "grep":
        return None
    rest = args[i + 1:]
    rest = rest[:rest.index("--")] if "--" in rest else rest
    if "--no-index" in rest:
        return "untracked" if "--exclude-standard" in rest else "no-index"
    return "untracked" if "--untracked" in rest else None


SEARCH_INFO_OPTS = {"--files", "--type-list", "--help", "-h", "--version", "-V", "--list-file-types"}


def _search_operands(prog, argv):
    """The path operands of a search (grep / rg / ag / ack / `git grep`) once its pattern is
    taken out: no operand means the folder it runs in (security review 0.3.0 item 4)."""
    words = _search_args(prog, argv)
    start = words.index("grep") + 1 if prog == "git" and "grep" in words else 1
    ops, i = [], start
    while i < len(words):
        a = words[i]
        if a == "--":
            ops += words[i + 1:]
            break
        if a.startswith("-") and a != "-":
            valued = a in SEARCH_VALUE_OPTS and (prog in ("rg", "ag") or a not in RG_ONLY_SHORT)
            i += 2 if (valued or a in ("-f", "--file")) and "=" not in a else 1
            continue
        ops.append(a)
        i += 1
    return ops


def _reads_cwd(prog, argv):
    """True when a recursive search names no path, so it reads the folder it runs in: grep -r
    always (GNU and BSD grep search the cwd, and read stdin too); rg / ag / ack unless a pipe feeds
    them (then they read stdin); `git grep --no-index|--untracked`. `rg --files` lists names."""
    if prog not in SEARCH_PROGS and prog != "git":
        return False
    if any(a in SEARCH_INFO_OPTS for a in argv[1:]):
        return False
    if prog in ("rg", "ag", "ack") and CTX.get("piped"):
        return False
    return not _search_operands(prog, argv)


SEARCH_PROGS = {"grep", "egrep", "fgrep", "rg", "ag", "ack", "zgrep"}
SEARCH_VALUE_OPTS = {"-A", "-B", "-C", "-m", "-d", "-D", "--label", "--context", "--after-context",
                     "--before-context", "--max-count", "--include", "--exclude", "--exclude-dir",
                     "--directories", "--devices", "--binary-files", "--color", "--colour", "-g", "--glob",
                     "--iglob", "-t", "--type", "-T", "--type-not", "--type-add", "-r", "--replace", "-M",
                     "--max-columns", "-j", "--threads", "--max-depth", "--maxdepth", "-E", "--encoding",
                     "--sort", "--sortr", "--pre", "--pre-glob", "--max-filesize", "--ignore-file",
                     "--path-separator", "--context-separator", "--field-match-separator", "--colors",
                     "--file-search-regex", "-G", "--ignore-dir", "--ignore", "--type-set"}
SEARCH_PATTERN_OPTS = {"-e", "--regexp"}
SEARCH_FILTER_OPTS = {"--include", "--exclude", "--exclude-dir", "-g", "--glob", "--iglob", "--ignore", "-G",
                      "--file-search-regex", "-t", "--type", "-T", "--type-not", "--type-add", "--ignore-dir"}
RG_ONLY_SHORT = {"-r", "-g", "-t", "-T", "-M", "-j", "-E", "-G"}     # grep reads these as flags


def _search_args(prog, argv):
    """argv without the search pattern of grep / rg / ag / ack / `git grep`: the pattern is text,
    not a file (`grep -rn "server.pem" docs` reads docs, not server.pem). `-e PATTERN` values are
    dropped; `-f FILE` is a real read and stays."""
    if prog == "git":
        k = next((k for k, a in enumerate(argv) if a == "grep"), None)
        if k is None or any(not a.startswith("-") for a in argv[1:k]):
            return argv
        head, args = argv[:k + 1], argv[k + 1:]
    elif prog in SEARCH_PROGS:
        head, args = argv[:1], argv[1:]
    else:
        return argv
    out, given, i, pattern_done = [], False, 0, False
    while i < len(args):
        a = args[i]
        name = a.split("=", 1)[0]
        if a in SEARCH_PATTERN_OPTS:
            given, i = True, i + 2
            continue
        if name in SEARCH_PATTERN_OPTS or (a.startswith("-e") and len(a) > 2 and not a.startswith("--")):
            given, i = True, i + 1
            continue
        if a in ("-f", "--file"):
            given = True
        if name in SEARCH_FILTER_OPTS and (prog in ("rg", "ag") or name.startswith("--")):
            i += 1 if "=" in a else 2       # a filter's value is a glob or a type, not a file
            continue
        out.append(a)
        if a == "--":
            rest = args[i + 1:]
            if not given and not pattern_done and rest:
                rest = rest[1:]
            return head + out[:-1] + rest
        if a.startswith("-") and a != "-":
            valued = a in SEARCH_VALUE_OPTS and (prog in ("rg", "ag") or a not in RG_ONLY_SHORT)
            if valued and "=" not in a and i + 1 < len(args):
                out.append(args[i + 1])
                i += 1
        elif not given and not pattern_done:
            pattern_done = True
            out.pop()
        i += 1
    return head + out


def _read_words(argv, reds):
    """Words a command could read: its arguments (an option's `=value`, a `name=value` operand such
    as `if=f`, a curl `@file` / `k=@file` / `k=<file`), its `< file` inputs, and the program itself
    when it is a path."""
    words = [t for op, t in reds if op == "in"]
    if argv and "/" in argv[0]:
        words.append(argv[0])
    for w in argv[1:] if argv else []:
        for v in ([w, w.split("=", 1)[1]] if "=" in w else [w]):
            words.append(v)
            if v[:1] in ("@", "<") and len(v) > 1:      # curl -d @f, -F k=@f, -F k=<f
                words.append(v[1:])
    return words


def _git_rev_paths(argv, cwd):
    """`git show <rev>:<path>` / `git cat-file -p <rev>:<path>`: the paths it prints, absolute
    (relative to the repo root; `./` and `../` relative to the cwd)."""
    words = [a for a in argv[1:] if not a.startswith("-")]
    i = 0
    while i < len(argv) - 1 and argv[i + 1] in ("-C", "-c", "--git-dir", "--work-tree"):
        i += 2
    sub = next((a for a in argv[i + 1:] if not a.startswith("-")), "")
    if sub not in ("show", "cat-file"):
        return []
    out = []
    for w in words:
        if ":" not in w or w.startswith(":/"):
            continue
        rel = w.split(":", 1)[1]
        if not rel:
            continue
        base = cwd if rel.startswith(("./", "../")) else (CTX["root"] or cwd)
        out.append(rel if os.path.isabs(rel) else os.path.join(base, rel))
    return out


LISTED_INTO = re.compile(r"\|\s*(?:xargs|parallel|while\b)|\$\(|`")


def _find_excludes(args, path):
    """True when a `-not` / `!` name or path test of a find leaves `path` out."""
    for k, a in enumerate(args[:-1]):
        if a in ("-not", "!") and k + 2 < len(args) and args[k + 1] in (
                "-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"):
            test, pat = args[k + 1], args[k + 2]
            target = os.path.basename(path) if test.endswith("name") and "whole" not in test else path
            if test.startswith("-i") or profile.CASE_FOLD:
                target, pat = target.lower(), pat.lower()
            if fnmatch.fnmatchcase(target, pat):
                return True
    return False


def _listed_consumer():
    """The program `| xargs <prog>` / `| parallel <prog>` runs in this command, or None."""
    for segment in split_commands(CTX.get("cmd") or ""):
        argv = _strip_prefixes(_tokenize(segment))
        if argv and os.path.basename(argv[0]) in ("xargs", "parallel"):
            i = 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in XARGS_VALUE_OPTS else 1
            return os.path.basename(argv[i]) if i < len(argv) else "echo"
    return None


def _lists_into_reader(prog, args, entries, cwd):
    """`find <folder> ... | xargs cat`, `ls <folder> | xargs cat`, `$(find <folder>)`: a folder that
    holds a read-protected file is listed (no -name test, or one that matches it) for a command
    that reads what it is given. The entry, or None."""
    if prog not in ("find", "ls") or not LISTED_INTO.search(CTX.get("cmd") or ""):
        return None
    consumer = _listed_consumer()
    if consumer and consumer in FIND_NONREADERS:
        return None                         # `| xargs wc -l`, `| xargs ls -l`: names, not contents
    if prog == "find":
        if _find_names(args):
            return None                     # judged by _check_find_reads
        starts, tree = _find_starts(args), True
    elif prog == "ls":
        starts = [a for a in args if not a.startswith("-")] or ["."]
        tree = any(a.startswith("-") and not a.startswith("--") and "R" in a for a in args) or "--recursive" in args
    else:
        return None
    hidden = prog != "ls" or any(re.match(r"^-[A-Za-z]*[aA]", a) or a in ("--all", "--almost-all") for a in args)
    for start in starts:
        texts, unresolved = _expand_word(start)
        if unresolved:
            continue
        absp = _pp_abs(texts[0], cwd)
        if not absp:
            continue
        if profile.GLOB_CHARS.search(texts[0]):          # `ls -d folder/*`: the names it could list
            entry = profile.protected_glob_hit(entries, absp)
            if entry:
                return entry
            continue
        for entry in entries:
            if entry.get("wild") and "**" in entry["pattern"]:
                paths = entry["samples"]
            else:
                paths = profile.on_disk(entry)          # a file that is not there is not listed
            for lit in paths:
                parent = os.path.dirname(lit)
                if os.path.basename(lit).startswith(".") and not hidden:
                    continue                            # plain `ls` skips dot files
                if prog == "find" and _find_excludes(args, lit):
                    continue                            # `-not -path '*/.env*'` leaves it out
                if profile._under(lit, absp, False) and (tree or profile._fold(parent) == profile._fold(absp.rstrip("/"))):
                    return entry
    return None


IGNORE_AWARE = {"rg", "ag"}


def _search_reaches(entry, folder, args):
    """rg / ag on a folder above a read-protected file: they skip gitignored files and dot files
    unless told not to (-u, --no-ignore, --hidden, ...). True when the search would read it."""
    shorts = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if "u" in shorts or any(a.startswith(("--no-ignore", "--unrestricted", "--skip-vcs-ignores", "--all-types"))
                            for a in args):
        return True
    hidden = any(a in ("--hidden", "--all-text") for a in args) or "." in shorts
    return profile.exposed(entry, folder, CTX["root"] or folder, hidden=hidden)


NOT_READERS = {"ls", "du", "stat", "test", "[", "realpath", "readlink", "basename", "dirname", "mkdir",
               "cd", "pushd", "echo", "printf"}


def _search_filters(prog, args):
    """(include globs, exclude globs) of a recursive grep / rg / ag search."""
    inc, exc = [], []
    i = 0
    while i < len(args):
        a = args[i]
        name, eq, val = a.partition("=")
        nxt = args[i + 1] if i + 1 < len(args) else ""
        value = val if eq else nxt
        if prog in GREP_PROGS and name in ("--include", "--exclude", "--exclude-dir"):
            (inc if name == "--include" else exc).append(value)
        elif prog in ("rg", "ag") and name in ("-g", "--glob", "--iglob", "-G", "--file-search-regex"):
            if name in ("-G", "--file-search-regex"):
                value = "*"           # a regex: not read as a glob
            (exc if value.startswith("!") else inc).append(value.lstrip("!"))
        elif prog == "ag" and name == "--ignore":
            exc.append(value)
        else:
            i += 1
            continue
        i += 1 if eq else 2
    return inc, exc


def _find_names_skip(args, entry):
    """True when a find's positive -name / -path tests can match no file the entry protects
    (`find . -name '*.pyc' -delete` never touches `.env`)."""
    names = _find_names(args)
    if not names or entry.get("folder", True):
        return False              # a protected folder: a name test can match any file in it
    paths = list(entry.get("samples") or []) + profile.on_disk(entry)
    for lit in paths:
        for pat, kind, fold in names:
            target = os.path.basename(lit) if kind == "name" else lit
            if fold or profile.CASE_FOLD:
                target, pat = target.lower(), pat.lower()
            if fnmatch.fnmatchcase(target, pat) or (kind == "path" and fnmatch.fnmatchcase(target, "*" + pat.lstrip("."))):
                return False
    return bool(paths)


def _filters_skip(prog, args, entry):
    """True when the search's include / exclude globs leave out every file the entry protects."""
    if prog == "find":
        return _find_names_skip(args, entry)
    if prog not in GREP_PROGS and prog not in ("rg", "ag"):
        return False
    inc, exc = _search_filters(prog, args)
    if (not inc and not exc) or entry.get("folder", True):
        return False
    fold = (lambda t: t.lower()) if profile.CASE_FOLD else (lambda t: t)
    names = {os.path.basename(p) for p in (entry.get("samples") or []) + profile.on_disk(entry)}
    names = [n for n in names if n]
    if not names:
        return False

    def hit(name, globs):
        return any(fnmatch.fnmatchcase(fold(name), fold(g.rstrip("/").split("/")[-1])) for g in globs if g)
    return all((inc and not hit(n, inc)) or hit(n, exc) for n in names)


def _check_protected_reads(prog, argv, reds, cwd):
    """[Decision] when a simple command names a read-protected path ("read": true): as an
    argument, an input redirect, `source` / `.`, a shell glob that could expand to it (braces
    expanded), a folder holding it given to a recursive reader, `git show <rev>:<path>`, or a
    folder holding it listed into a reader (`find ... | xargs cat`). ls, stat, du, test and the
    like only look at names, so they are not readers."""
    entries = profile.read_protected(_pp_entries())
    if not entries:
        return []
    tree = _recursive_read(prog, argv[1:] if argv else [])
    if prog == "find":
        entry = _check_find_reads(argv[1:], entries, cwd)
        if entry:
            return [_pp_read_decision(entry, "find " + " ".join(argv[1:3]))]
    entry = _lists_into_reader(prog, argv[1:] if argv else [], entries, cwd)
    if entry:
        return [_pp_read_decision(entry, prog + " " + " ".join(argv[1:3]))]
    if prog in NOT_READERS:
        words = [t for op, t in reds if op == "in"]
    elif prog == "find":           # its tests (-name, -path ...) are patterns, not paths
        words = [t for op, t in reds if op == "in"] + _find_starts(argv[1:]) + \
            [w for ex in _find_exec_words(argv[1:]) for w in ex[1:] if w != "{}"]
    else:
        words = _read_words(_search_args(prog, _without_inline_code(prog, argv)), reds)
    if prog == "git":
        words = [w for w in words if ":" not in w] + _git_rev_paths(argv, cwd)
    if tree and _reads_cwd(prog, argv):
        words.append(".")            # `grep -rn TOKEN`, `rg -uu TOKEN`: the cwd is the folder read
    wide = next((w for w in words if _brace_wide(w)), None)
    if wide:
        return [Decision("ask", ASK_BRACES.format(tok=io.clean(wide, 80)), False, "hard_stops", rule="brace-cap")]
    for word in [w for raw in words for w in _brace_words(raw)]:
        texts, unresolved = _expand_word(word)
        if unresolved:
            found = _unresolved_read(texts, entries, cwd, word)
            if found:
                return [found]
            continue
        for text in texts:
            absp = _pp_abs(text, cwd)
            if not absp:
                continue
            if _globbed(text, word):
                entry = profile.protected_glob_hit(entries, absp, tree=tree, shell=True)
            else:
                entry = profile.protected_hit(entries, absp, tree=tree)
                if entry and tree and not profile.protected_hit(entries, absp):
                    # a folder above it: read only when a file it protects is there (rg / ag also
                    # skip gitignored and dot files unless told not to)
                    reaches = _search_reaches(entry, absp, argv[1:]) if prog in IGNORE_AWARE else \
                        profile.exposed(entry, absp, CTX["root"] or absp,
                                        ignored_too=prog != "git" or _git_grep_mode(argv[1:]) == "no-index")
                    entry = entry if reaches else None
                if entry and tree and _filters_skip(prog, argv[1:], entry):
                    entry = None          # `grep -r --include='*.ts'`, `rg -g '!.env*'`: not searched
                if not entry and tree and io.rel_to_root(absp, CTX["root"]) is None:
                    # a folder outside the project, or above it: another checkout of the repo in it
                    # (one glob per checkout), else a walk for an `anywhere` name
                    entry = next((e for e in entries if profile.checkout_hit(e, absp, CTX["root"])), None)
                    if not entry and not profile._under(CTX["root"], absp, False):
                        walked = [(e, profile.found_below(e, absp)) for e in entries if e.get("anywhere")]
                        entry = next((e for e, hit in walked if hit), None)
                        if not entry and any(hit is None for _, hit in walked):
                            return [Decision("ask", ASK_BIG_FOLDER.format(tok=io.clean(word, 80)), False,
                                             "hard_stops", rule="protected-path-unresolved",
                                             family="secret_files")]
            if entry:
                return [_pp_read_decision(entry, word)]
    return []


def _pp_read_decision(entry, word):
    return Decision(entry["subagentDecision"] if CTX.get("subagent") else entry["decision"], DENY_PROTECTED_READ.format(
        id=io.clean(entry["id"], 60), reason=entry["reason"].rstrip(".") + ".",
        path=io.clean(word.replace(PLACEHOLDER, "$(...)"), 120), glob=io.clean(entry["glob"], 120)),
        False, "hard_stops", rule=_token(entry["id"]), family=(entry.get("switch"), "secret_files"))


def _unresolved_read(heads, entries, cwd, word):
    """A read whose word ends in a part decided at run time (`key.$EXT`, `folder/$F`): when the known
    head lies in the protected file's own folder and could still spell it, the entry's decision;
    when the head is a higher folder that holds it, ask. An empty head (`$F`) gets no opinion."""
    fold = (lambda t: t.lower()) if profile.CASE_FOLD else (lambda t: t)
    asked = None
    for head in heads:
        if not head:
            continue
        absp = _pp_abs(head, cwd)
        if not absp:
            continue
        if head.endswith("/"):
            absp = absp.rstrip("/") + "/"
        for entry in entries:
            for lit in entry["literals"]:
                if not fold(lit).startswith(fold(absp)):
                    continue
                if os.path.dirname(fold(lit)) == os.path.dirname(fold(absp)) or fold(absp) == fold(lit):
                    return _pp_read_decision(entry, word)
                asked = asked or Decision("ask", ASK_PROTECTED_VAR.format(
                    tok=io.clean(word.replace(PLACEHOLDER, "$(...)"), 120)).replace("writes to", "reads"),
                    False, "hard_stops", rule="protected-path-unresolved")
    return asked


def _pp_spellings(entry):
    """Texts that name an entry's protected folder in a script: the absolute folder (as written
    and resolved), and under the home or project folder `~/x`, `$HOME/x`, `${HOME}/x` and `x`;
    plus the folder's own names (all must appear) for paths built in pieces."""
    texts, parts = set(), []
    bases = [(profile.home_dir(), True), (CTX["root"] or "", False)]
    for lit in entry["literals"]:
        texts.add(lit)
        for base, is_home in bases:
            if not base:
                continue
            for b in dict.fromkeys([base, os.path.realpath(base)]):
                rel = io.rel_to_root(lit, b)
                if rel:
                    texts.add(rel)
                    if is_home:
                        texts.update({"~/" + rel, "$HOME/" + rel, "${HOME}/" + rel})
                    if not parts:
                        parts = [p for p in rel.split("/") if p]
    return texts, parts


def _pp_mentioned(text, entry):
    """True when `text` names the entry's folder as a path: one of its spellings as a whole path
    word, or all its folder names as path segments (`'keys'`, `keys/`, `/keys`), not as a word in
    code (`d.keys()`, `keys = []`) or inside a longer name (`cli-grants-old`; issue #30:
    `~/.config/tool.creds` does not name `~/.config/tool`, the same edge rule as profile.mentioned)."""
    fold = profile.CASE_FOLD
    hay = text.lower() if fold else text
    texts, parts = _pp_spellings(entry)
    for t in texts:
        if _seg_named(hay, t.lower() if fold else t):
            return True
    return bool(parts) and all(_seg_named(hay, p.lower() if fold else p) for p in parts)


def _seg_named(hay, t):
    e = re.escape(t)
    if "/" in t.strip("/"):
        return bool(re.search(r"(?<![\w.-])%s(?![\w.-])" % e, hay))
    return bool(re.search(r"(?<![\w.-])%s(?=/)|(?<=/)%s(?![\w.-])|(?<=['\"`])%s(?=['\"`])" % (e, e, e), hay))


def _check_protected_script(cmd, progs, stdin_shell):
    """Whole command: an inline interpreter script (python/node/perl/ruby -c|-e, or a heredoc fed
    to one) that writes and names a protected folder; a shell reading its script from stdin whose
    text writes and names one."""
    entries = _pp_entries()
    if not entries:
        return None
    has_interp = any(INTERPRETERS.match(p) for p in progs)
    # interpreter code names paths in quoted strings (`obj.key` is no path) and its command line
    # (`python3 -c '...' .env.x.local`); a shell script read from stdin names them bare too
    named = cmd if stdin_shell else _script_named(cmd)
    readers = profile.read_protected(entries)
    for entry in readers:     # any script naming it may read it
        if (has_interp or stdin_shell) and not entry.get("wild") and _pp_mentioned(cmd, entry):
            return _pp_read_decision(entry, "an inline script that names it")
    if readers and (has_interp or stdin_shell):
        entry = profile.script_mentions(readers, named, CTX["cwd"] or CTX["root"])
        if entry:
            return _pp_read_decision(entry, "an inline script that names it")
    interp = has_interp and SCRIPT_WRITES.search(cmd)
    shell = stdin_shell and SHELL_WRITES.search(cmd)
    if not (interp or shell):
        return None
    judged = None if shell else _script_write_targets(cmd)
    if judged is not None and not judged[1]:       # every target is known: judge those (#68)
        writable = [e for e in entries if e.get("write", True)]
        cwd = CTX["cwd"] or CTX["root"]
        for v, tree in judged[0]:
            absp = _pp_abs(v, cwd)
            entry = profile.protected_hit(writable, absp, tree=tree) if absp else None
            if entry:
                return _pp_decision(entry, "an inline script")
        return None
    asked = None
    for entry in [e for e in entries if e.get("write", True)]:     # `write: false`: writes are free
        if not _pp_broad(entry):
            if _pp_mentioned(cmd, entry):
                return _pp_decision(entry, "an inline script")
            continue
        # a wildcard under `/`, the home folder or the project root (`/**/.env`, `.env.*.local`):
        # naming that folder says nothing, so judge the script by the paths it names
        if profile.script_mentions([entry], named, CTX["cwd"] or CTX["root"]):
            return _pp_decision(entry, "an inline script")
        if asked is None and _pp_pieces_named(named, entry):
            asked = Decision("ask", ASK_PROTECTED_SCRIPT.format(id=io.clean(entry["id"], 60),
                                                                glob=io.clean(entry["glob"], 120)),
                             False, "hard_stops", rule="protected-path-unresolved", family=entry.get("switch"))
    return asked


ASK_PROTECTED_SCRIPT = ("harness guard-bash: this inline script writes a file whose path it builds at run "
                        "time from pieces of a protected name (`{id}`: `{glob}`, guards.protectedPaths). "
                        "Spell the target path out, or confirm the user asked for it.")
SCRIPT_STRINGS = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`")


def _interp_parts(cmd):
    """(args, codes) of each interpreter in `cmd`: its command-line words without its inline code
    or a heredoc body (`python3 - a/.env <<'EOF'` -> `-`, `a/.env`), and the inline code itself (the
    value of `-c` / `-e` / `--eval`)."""
    out, codes = [], []
    for seg in split_commands(cmd):
        argv = None
        for text in (seg, seg.split("\n", 1)[0]):
            try:
                argv = shlex.split(text, posix=True)
                break
            except ValueError:
                continue
        argv = _strip_prefixes(argv or [])
        if not argv or not INTERPRETERS.match(os.path.basename(argv[0])):
            continue
        skip = False
        for word in argv[1:]:
            if skip:
                skip = False
                codes.append(word)
            elif re.match(r"^-[A-Za-z]*[ceE]$", word) or word in ("--eval", "--command", "--print"):
                skip = True
            elif not word.startswith("<<"):
                out.append(word)
    return out, codes


def _script_named(cmd):
    """The text of `cmd` where an interpreter script names paths: its quoted strings (an inline
    `-c "..."` code counts by the strings inside it, so `a.key = 1` in the code is no path) and the
    interpreter's own arguments."""
    args, codes = _interp_parts(cmd)
    codes = set(codes)
    out = []
    for q in SCRIPT_STRINGS.findall(cmd):
        inner = q[1:-1]
        if q[0] == '"':
            inner = re.sub(r'\\(["\\$`])', r"\1", inner)
        out += SCRIPT_STRINGS.findall(inner) if inner in codes else [q]
    for code in codes:
        if "\n" in code:              # a multi-line code is not one quoted string above
            out += SCRIPT_STRINGS.findall(code)
    return "\n".join(out + args)


def _pp_broad(entry):
    """A wildcard entry whose literal folder is `/`, the home folder, or the project root or a
    folder above it: a script naming that folder (almost every path does) names no target in it."""
    if not entry.get("wild"):
        return False
    bases = set()
    for base in (profile.home_dir(), CTX["root"] or ""):
        if base:
            bases.update({base.rstrip("/"), os.path.realpath(base).rstrip("/")})
    for lit in entry["literals"]:
        lit = lit.rstrip("/")
        if not lit or any(b == lit or b.startswith(lit + "/") for b in bases):
            return True
    return False


def _pp_pieces_named(text, entry):
    """True when the named text of a script (_script_named) holds every literal piece of the
    entry's wildcard tail (`.env.*.local` -> `.env`, `.local`; `**/*.key` -> `.key`), each not
    followed by a name character: a path built in pieces at run time (`'.env.' + stage + '.local'`)."""
    tail = re.sub(r"\[[^\]]*\]", "*", entry.get("tail") or "")
    pieces = [p.rstrip(".") for p in re.split(r"[*?/]+", tail) if re.search(r"[A-Za-z0-9]", p)]
    if not pieces:
        return False
    hay = text
    flags = re.I if profile.CASE_FOLD else 0
    for piece in pieces:
        lead = "" if piece[0] == "." else r"(?<![A-Za-z0-9_])"
        if not re.search(lead + re.escape(piece) + r"(?![A-Za-z0-9_])", hay, flags):
            return False
    return True


ENV_NAME_RE = re.compile(r"^\.env(?:\.(?!(?:example|sample|template)$)[\w.-]+)?$",
                         re.I if profile.CASE_FOLD else 0)
NET_PROGS = {"curl", "wget", "http", "https", "xh", "xhs", "nc", "ncat", "netcat", "socat"}
STDIN_PROGS = {"http", "https", "xh", "xhs", "nc", "ncat", "netcat", "socat"}
CURL_FILE_OPTS = {"-d", "--data", "--data-binary", "--data-ascii", "--data-urlencode", "--json",
                  "-F", "--form", "-T", "--upload-file"}


def _is_env_file(token, cwd=None):
    token = io.s(token).strip().strip("'\"")
    if not token or PLACEHOLDER in token:
        return False
    if ENV_NAME_RE.match(os.path.basename(token.rstrip("/"))):
        return True
    env = _prof().get("envFiles") or {}
    rels = [io.s(env.get("local")) or ".env.local"]
    rels += [r for r in env.get("also") or [] if isinstance(r, str) and r.strip()]   # envFiles.also
    absp = _abs(token, cwd)
    return bool(absp) and any(absp == _abs(rel, CTX["root"]) for rel in rels)


def _file_of(opt, value):
    """The file an upload option value reads (None when it is literal data). `-` = stdin."""
    if opt in ("-T", "--upload-file", "--post-file", "--body-file"):
        return value
    if opt in ("-F", "--form"):
        m = re.search(r"=[@<]([^;]*)", value)
        return m.group(1) if m else None
    if opt == "--data-urlencode":
        m = re.match(r"^[^=@]*@(.*)$", value)
        return m.group(1) if m else None
    return value[1:] if value.startswith("@") else None


def _upload_files(prog, args):
    """Files (or "-" for stdin) a net command uploads."""
    out = []
    if prog == "curl":
        i = 0
        while i < len(args):
            a = args[i]
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if a.startswith("--"):
                name, eq, val = a.partition("=")
                if name in CURL_FILE_OPTS:
                    out.append(_file_of(name, val if eq else nxt))
                    i += 0 if eq else 1
                elif name in CURL_LONG_VALUE and not eq:
                    i += 1
            elif a.startswith("-") and len(a) > 1:
                letters = a[1:]
                for k, ch in enumerate(letters):
                    rest = letters[k + 1:]
                    if ch in "dFT":
                        out.append(_file_of("-" + ch, rest or nxt))
                    elif ch not in CURL_SHORT_VALUE:
                        continue
                    if not rest:
                        i += 1
                    break
            i += 1
    elif prog == "wget":
        for k, a in enumerate(args):
            name, eq, val = a.partition("=")
            if name in ("--post-file", "--body-file"):
                out.append(val if eq else (args[k + 1] if k + 1 < len(args) else ""))
    elif prog in ("http", "https", "xh", "xhs"):
        for a in args:
            m = re.match(r"^(?:[^=:@\s]*(?::=|=)?)@(.+)$", a)
            if m:
                out.append(m.group(1))
    return [f for f in out if f]


def _check_env_upload(prog, argv, reds, cwd):
    if prog not in NET_PROGS:
        return None
    for op, t in reds:
        if op == "in" and _is_env_file(t, cwd):
            return Decision("deny", DENY_ENV_UPLOAD.format(prog=prog, how="`< env file`"), False,
                            "egress_guard", rule="env-upload")
    for f in _upload_files(prog, argv[1:]):
        if _is_env_file(f, cwd):
            return Decision("deny", DENY_ENV_UPLOAD.format(prog=prog, how="as a file argument"), False,
                            "egress_guard", rule="env-upload")
    return None


def _reads_stdin(prog, args):
    if prog in STDIN_PROGS:
        return True
    return any(f in ("-", "/dev/stdin") for f in _upload_files(prog, args))


def _check_env_pipeline(cmd):
    """Whole command: a net command fed (stdin or $(...)) by a command that reads the env file."""
    parsed = []
    for segment in split_commands(cmd):
        argv = _strip_prefixes(_tokenize(segment))
        parsed.append((os.path.basename(argv[0]) if argv else "", argv, _redirects(segment)))
    reader = False
    for prog, argv, reds in parsed:
        if prog in NET_PROGS:
            continue
        if any(_is_env_file(a) for a in argv[1:]) or any(op == "in" and _is_env_file(t) for op, t in reds):
            reader = True
            break
    if not reader:
        return None
    for prog, argv, reds in parsed:
        if prog not in NET_PROGS:
            continue
        if ("|" in cmd and _reads_stdin(prog, argv[1:])) or any(PLACEHOLDER in a for a in argv[1:]):
            return Decision("deny", DENY_ENV_UPLOAD.format(
                prog=prog, how="fed by a command that reads the env file"), False, "egress_guard", rule="env-upload")
    return None


# --------------------------------------------------------------------------------------------
# Broken profile: ask on anything that is not plainly read-only
# --------------------------------------------------------------------------------------------

READ_ONLY_PROGS = {"ls", "cat", "grep", "egrep", "fgrep", "rg", "head", "tail", "wc", "pwd", "cd",
                   "true", "echo"}
READ_ONLY_GIT = {"status", "diff", "log", "show"}
READ_ONLY_TICKET = {"list", "show", "summary", "validate", "next-id", "done-check", "status"}


def _secret_shaped_read(prog, argv, reds):
    """A broken profile could be hiding read-protected entries: a read of a `.env*` file (also
    `git show <rev>:.env*` or a glob such as `.e*`) or of a path under ~/.config, or a recursive
    reader given a folder that holds ~/.config, is not read-only."""
    tree = _recursive_read(prog, argv[1:])
    words = [t for op, t in reds if op == "in"] + argv[1:]
    for raw in words:
        for word in profile.brace_expand(raw.split(":", 1)[1] if prog == "git" and ":" in raw else raw):
            texts, _ = _expand_word(word)
            for text in texts:
                name = os.path.basename(text.rstrip("/"))
                if name.startswith(".e") and (name.startswith(".env") or profile.GLOB_CHARS.search(name)):
                    return True
                absp = _pp_abs(text, CTX["cwd"] or CTX["root"])
                for config in SECRET_HOME_DIRS:
                    config = os.path.join(profile.home_dir(), config)
                    if absp and (profile._under(absp, config, tree) or
                                 profile._under(os.path.realpath(absp), os.path.realpath(config), tree)):
                        return True
    return False


SECRET_HOME_DIRS = (".config", ".ssh", ".aws", ".gnupg")


def _broken_env_read(cmd):
    """With a broken profile: True when a simple command names an env file (`.env`, `.env.local`,
    not .example / .sample / .template) as anything but a write target, or a run-time / glob
    spelling of one (`.e*`). Text tools that only print words (echo, printf) are not readers."""
    for segment in split_commands(cmd):
        reds = _redirects(segment)
        argv = _strip_prefixes(_tokenize(segment))
        if not argv or os.path.basename(argv[0]) in ("echo", "printf", "cd", "pwd", "true"):
            continue
        prog = os.path.basename(argv[0])
        written = {t for t, _ in _pp_targets(prog, argv[1:], reds)} | set(_write_targets(prog, argv[1:], reds)[0])
        words = [t for op, t in reds if op == "in"] + [a for a in argv[1:] if a not in written]
        for raw in words:
            raw = raw.split(":", 1)[1] if prog == "git" and ":" in raw else raw
            for word in profile.brace_expand(raw):
                name = os.path.basename(word.rstrip("/"))
                if ENV_NAME_RE.match(name) or (name.startswith(".e") and profile.GLOB_CHARS.search(name)):
                    return True
    return False


def _read_only(cmd):
    for segment in split_commands(cmd):
        reds = _redirects(segment)
        if any(op == "out" for op, _ in reds):
            return False
        argv = _strip_prefixes(_tokenize(segment))
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        if prog not in ("cd", "pwd", "echo", "true") and _secret_shaped_read(prog, argv, reds):
            return False
        if prog in READ_ONLY_PROGS:
            continue
        if prog == "git":
            words = [a for a in argv[1:] if not a.startswith("-")]
            if words[:1] and words[0] in READ_ONLY_GIT and "--output" not in " ".join(argv):
                continue
            return False
        if prog in TICKET_STATE_NAMES:
            if argv[1:2] and argv[1] in READ_ONLY_TICKET:
                continue
            return False
        return False
    return True


# --------------------------------------------------------------------------------------------
# Destructive SQL (on the whole command text)
# --------------------------------------------------------------------------------------------

SQL_RULES = [
    ("DROP", re.compile(r"(?i)\bDROP\s+(?:TABLE|SCHEMA|DATABASE|VIEW|MATERIALIZED\s+VIEW|FUNCTION|"
                        r"PROCEDURE|INDEX|TRIGGER|POLICY|TYPE|EXTENSION|ROLE|USER|SEQUENCE|COLUMN|"
                        r"CONSTRAINT|OWNED)\b")),
    ("TRUNCATE", re.compile(r"(?i)\bTRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?[\"\w.]+")),
    ("DELETE FROM", re.compile(r"(?i)\bDELETE\s+FROM\b")),
]
SQL_UPDATE = re.compile(r"(?i)\bUPDATE\s+(?:ONLY\s+)?[\"\w.]+\s+SET\b")
SQL_WHERE = re.compile(r"(?i)\bWHERE\b")
# Programs that post or store text and never run SQL: a doc this command wrote and hands to one of
# them (an issue or PR body, ticket evidence) is text (rule 7, _sql_carried).
SQL_TEXT_SINKS = {"gh", "harness-report", "harness-gh", "harness-learn", "ticket-state"}
TEXT_PROGS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "git", "gh", "cat",
              "head", "tail", "less", "more", "wc", "sed", "awk", "sort", "uniq", "cut", "tr",
              "ls", "find", "jq", "diff", "true", "false", "test", "[", "cd", "pwd", "tee",
              "touch", "mkdir", ":"}


SQL_COMMENTS = re.compile(r"/\*.*?\*/|--[^\n]*", re.S)
SQL_DELETE = re.compile(r"(?i)\bDELETE\s+FROM\b")
SQL_TRUE_WHERE = re.compile(r"(?i)\bWHERE\s+(?:TRUE|1|NOT\s+FALSE|('[^']*'|[\w.\"]+)\s*=\s*\1)\s*(?:$|\)|RETURNING\b)")
SQL_WRITE = re.compile(r"(?i)\b(?:INSERT\s+INTO|UPDATE\s+(?:ONLY\s+)?[\"\w.]+\s+SET|DELETE\s+FROM|MERGE\s+INTO|"
                       r"REPLACE\s+INTO|UPSERT\s+INTO|ALTER\s+\w+|CREATE\s+\w+|GRANT\s|REVOKE\s|"
                       r"COPY\s+[\"\w.]+(?:\s*\([^)]*\))?\s+FROM\b|CALL\s+\w)")


SQL_LITERAL = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"")


def _no_where(stmt):
    """True when a statement has no WHERE, or one that is always true (`WHERE 1=1`, `WHERE true`).
    String literals and quoted names are blanked first (`RETURNING 'where'` is not a filter)."""
    stmt = SQL_LITERAL.sub("''", stmt)
    return not SQL_WHERE.search(stmt) or bool(SQL_TRUE_WHERE.search(stmt))


def _sql_class(text):
    """("destructive", label): DROP ..., TRUNCATE, DELETE or UPDATE with no WHERE (or an always-true
    one); ("write", label): INSERT, UPDATE / DELETE with a WHERE, MERGE, ALTER, CREATE, GRANT ...;
    or None. Comments are dropped first (`delete/**/from`)."""
    text = SQL_COMMENTS.sub(" ", text)
    for label, rx in SQL_RULES[:2]:
        if rx.search(text):
            return "destructive", label
    write = None
    for stmt in text.split(";"):
        if SQL_DELETE.search(stmt) and _no_where(stmt):
            return "destructive", "DELETE FROM without WHERE"
        if SQL_UPDATE.search(stmt) and _no_where(stmt):
            return "destructive", "UPDATE without WHERE"
        m = SQL_WRITE.search(stmt)
        if m and not write:
            write = " ".join(m.group(0).split()[:2]).upper()
    return ("write", write) if write else None


def _sql_what(cmd):
    """The label of destructive SQL in cmd, or None (rule 7's text test)."""
    found = _sql_class(cmd)
    return found[1] if found and found[0] == "destructive" else None


def _db_host_class(host):
    """"local" (no host, localhost, a loopback address, a unix socket folder, the docker host),
    "unknown" (decided at run time), else "remote"."""
    h = (host or "").strip().strip("'\"").lower()
    if h in LOCAL_DB_HOSTS or h.startswith("/") or h.endswith(".localhost") or h.startswith("127."):
        return "local"
    if "$" in h or PLACEHOLDER in h:
        return "unknown"
    return "remote"


def _sql_decision(kind, what, host):
    """Owner decision (0.3.0): against a remote database host destructive SQL is denied (prod_db
    off -> ask) and a write asks; against a local one (or a host the command does not show: the
    shell's own PGHOST / DATABASE_URL are not visible here) destructive SQL asks and a write is
    free. A guards.destructiveSql set in the profile file still decides destructive SQL."""
    remote = _db_host_class(host) == "remote"
    shown = io.clean(host, 80)
    if kind == "write":
        if not remote:
            return None
        return Decision("ask", ASK_SQL_WRITE.format(what=what, host=shown), False, "hard_stops", rule="db-write")
    level = profile.explicit(CTX["root"], "guards.destructiveSql") if CTX.get("root") else None
    allowed = remote and _db_host_allowed(host)
    if level not in ("ask", "deny"):
        # owner Q17: a guards.dbHostsAllow host (staging, a dev database) asks; a subagent is denied
        level = ("deny" if CTX.get("subagent") else "ask") if allowed else ("deny" if remote else "ask")
    if level == "deny" and _switch("prod_db") == "off":
        level = "ask"
    if level == "deny" and remote and not allowed:
        reason = DENY_SQL.format(what=what, host=shown)
    else:
        reason = ASK_SQL.format(what=what)
    return Decision(level, reason, False, "hard_stops", rule="destructive-sql")


def _db_host_allowed(host):
    """True when host matches a guards.dbHostsAllow entry (a name or a glob, case-insensitive)."""
    h = (host or "").strip().strip("'\"").lower()
    allow = [a.lower() for a in (_prof().get("guards") or {}).get("dbHostsAllow") or [] if isinstance(a, str)]
    return bool(h) and any(h == a or fnmatch.fnmatchcase(h, a) for a in allow)


DB_URL_RE = re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb)://[^\s'\"]+")


def _check_sql(cmd):
    """Rule 7: destructive SQL in the text of a command that runs something other than a text tool.
    The host is the one a postgres:// / mysql:// URL in the command names (variables this command
    sets are put in), else unknown: ask."""
    if not SQL_WRITE.search(cmd) and not _sql_what(cmd):
        return None
    # the SQL as the programs that may run it receive it (shell quotes gone)
    found = _sql_class("\n".join(_sql_carried(cmd)))
    if not found:
        return None
    host = ""
    for url in DB_URL_RE.findall(_expand_assigned(cmd)):
        from urllib.parse import urlsplit
        try:
            h = urlsplit(url).hostname or ""
        except ValueError:
            continue
        if _db_host_class(h) == "remote":
            host = h
            break
    if found[0] == "write" and not host:
        return None
    return _sql_decision(found[0], found[1], host)


DB_SIGNAL = re.compile(
    r"\b(?:psycopg2?|sqlite3|pymysql|MySQLdb|mysql\.connector|sqlalchemy|asyncpg|aiopg|aiomysql|aiosqlite|"
    r"pg8000|duckdb|cx_Oracle|oracledb|pyodbc|peewee|django\.db|knex|sequelize|prisma|typeorm|drizzle|kysely|"
    r"mysql2?|pg-promise|postgres(?:ql)?|ActiveRecord|Sequel|PG::|DBI|PDO|mysqli|pg_query|sqlx|psql|pg_dump)\b|"
    r"\.\s*(?:execute\w*|query|raw|sql|unsafe|exec|run|all|prepare|\$executeRaw\w*|\$queryRaw\w*)\s*[(`]|"
    r"['\"](?:pg|better-sqlite3|@prisma/client|@neondatabase/serverless)['\"]")


def _code_may_run_sql(prog, code):
    """True when an interpreter's script could hand SQL in its text to a database: it uses a
    database driver or client, or it can run commands. Printing SQL is not running it."""
    lang = _lang(prog)
    if not lang:
        return True
    return bool(DB_SIGNAL.search(code) or RUN_HEADS[lang].search(code) or RUN_CAPS[lang].search(code) or
                (lang == "js" and JS_CHILD.search(code)))


def _sql_carried(cmd):
    """The texts of `cmd` that reach a program which may run them as SQL: the words, heredoc,
    here-string and piped-in text of any program other than a text tool (psql, a wrapper script,
    docker exec ...), a file this command wrote from a heredoc and then hands to one, and an
    interpreter's script only when it uses a database driver or can run commands (_code_may_run_sql).
    A doc written with `cat > f <<EOF`, a PR body, `print("DROP ...")` are text."""
    docs = _heredocs(cmd) if "<<" in cmd else []
    cwd = CTX["cwd"] or CTX["root"] or ""
    carried, written, emitted, out, at = [], {}, [], None, 0

    def key(word):
        return os.path.normpath(os.path.join(cwd, word)) if word else ""

    for segment in split_commands(cmd):
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        before = cmd[:idx].rstrip() if idx > 0 else ""
        stdin = out if before.endswith("|") else None
        out = None
        argv = _strip_prefixes(_tokenize(segment))
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        reds = _redirects(segment)
        attached = [b for start, b, _ in docs if idx >= 0 and idx <= start <= idx + len(segment)]
        attached += [t for op, t in reds if op == "here"] + ([stdin] if stdin else [])
        targets = [t for op, t in reds if op == "out"]
        if prog in TEXT_PROGS:
            text = "\n".join(argv[1:] + attached)
            if prog == "tee":
                targets += [a for a in argv[1:] if not a.startswith("-")]
        elif INTERPRETERS.match(prog):
            codes = _inline_code(argv)
            rest = _without_inline_code(prog, argv)[1:]
            pos = [a for a in rest if not a.startswith("-") or a == "-"]
            data = attached
            if not codes and (not pos or pos[0] == "-"):
                codes, data = attached, []        # the script comes from stdin
            elif not codes and key(pos[0]) in written:
                codes = [written[key(pos[0])]]    # a script this command wrote
            text = "\n".join(codes)
            if any(_code_may_run_sql(prog, c) for c in codes):
                carried += codes
            carried += rest + data
        elif prog in SQL_TEXT_SINKS:
            text = None                          # posts or stores the text, never runs it
        else:
            files = [written[key(a)] for a in argv[1:] + [t for op, t in reds if op == "in"] if key(a) in written]
            carried += argv + attached + files
            if PLACEHOLDER in segment:
                carried += emitted                # `db.sh "$(cat <<EOF ... EOF)"`
            text = None
        if text is not None:
            emitted.append(text)
            out = text
            for t in targets:
                written[key(t)] = text
    return carried


def _expand_assigned(text):
    """`$NAME` / `${NAME}` replaced by a value this command assigns (literal values only)."""
    def value(m):
        name = m.group(1) or m.group(2)
        own = [v for v in CTX["assign"].get(name) or [] if "$" not in v and PLACEHOLDER not in v]
        return own[-1] if own else m.group(0)
    return VAR_RE.sub(value, text) if "$" in text else text


# --------------------------------------------------------------------------------------------
# Names a command binds itself (#80), for the destructive git rules: `B=feat/x; git branch -D "$B"`
# deletes feat/x, not a main branch. A name counts only when the guard can be sure of every value
# it can hold: each binding is a plain top-level statement `NAME=literal` (or `export` / `readonly`
# NAME=literal), not a prefix (`B=x git ...` does not set $B for that line), not in a pipeline or
# a background job (a subshell), not `+=`, an array or a value with `$` or a space (an unquoted
# `$B` splits it into words; a command that names IFS binds nothing); and nothing else in the
# command names it (`for B in`, `read B`, `printf -v B`, `unset B`, `${B:-x}`, ...). A command
# with a subshell, substitution, backtick, brace group, heredoc or comment binds nothing. Every
# value is judged: one main value keeps the ask.
# --------------------------------------------------------------------------------------------

BIND_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
BRACE_REF_RE = re.compile(r"\$\{[^{}]*\}")
NAME_REF_RE = re.compile(r"(\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)")
MAX_NAME_VALUES = 16
# Builtins that can set a name the command text never spells (a sourced file, eval'd text, read /
# mapfile / declare / printf -v with a name built at run time, an exported function): after one,
# no bound value is known (0.3.2 security review 2). `export NAME=v` / `readonly NAME=v` alone bind.
NAME_SETTERS = {"source", ".", "eval", "read", "mapfile", "readarray", "declare", "typeset", "local", "let",
                "getopts", "unset", "export", "readonly"}


def _top_statements(cmd):
    """[(text, separator before, separator after)] for the top-level statements of a command
    with no subshell, substitution, backtick, brace group, heredoc or comment outside quotes (a
    `${NAME}` is fine); else None."""
    out, buf, before, i, n = [], [], "", 0, len(cmd)
    quote = None
    while i < n:
        c = cmd[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 1
            elif c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
        elif c == "\\" and i + 1 < n:
            buf.append(c)
            c = cmd[i + 1]
            i += 1
        elif c == "$" and cmd[i + 1:i + 2] == "{":
            m = BRACE_REF_RE.match(cmd, i)
            if not m:
                return None
            buf.append(m.group(0))
            i = m.end()
            continue
        elif c in "()`{}" or cmd.startswith("<<", i) or (c == "#" and (not buf or buf[-1].isspace())):
            return None
        elif c in ";\n" or (c in "&|" and not (buf and buf[-1] in "<>") and cmd[i + 1:i + 2] != ">"):
            sep = cmd[i:i + 2] if cmd[i:i + 2] in ("&&", "||", "|&") else c
            out.append(("".join(buf).strip(), before, sep))
            buf, before = [], sep
            i += len(sep)
            continue
        buf.append(c)
        i += 1
    if quote:
        return None
    out.append(("".join(buf).strip(), before, ""))
    return [s for s in out if s[0]]


def _bound_values():
    """{NAME: [values]} for the names this command binds as the section comment says (once per
    evaluation)."""
    cmd = CTX.get("cmd") or ""
    cache = CTX.get("bound")
    if cache and cache[0] == cmd:
        return cache[1]
    found, bad = {}, set()
    stmts = None if re.search(r"(?<!\w)IFS(?!\w)", cmd) else _top_statements(cmd)   # IFS splits values
    for text, before, after in stmts or []:
        try:
            argv = shlex.split(text, posix=True)
        except ValueError:
            stmts = None
            break
        if argv[:1] in (["export"], ["readonly"]) and len(argv) == 2 and BIND_RE.match(argv[1]):
            argv = argv[1:]
        words = argv
        while words[:1] in (["builtin"], ["command"]):
            words = words[1:]
        if words and (words[0] in NAME_SETTERS or (words[0] == "printf" and any(
                w.startswith("-v") for w in words[1:3]))):
            stmts = None                      # a name set the guard cannot see: nothing is known
            break
        m = BIND_RE.match(argv[0]) if len(argv) == 1 else None
        if not m:
            continue
        name, value = m.groups()
        if before in ("|", "|&") or after in ("|", "|&", "&") or PLACEHOLDER in value or \
                any(ch in value for ch in "$`*?[]{}~\\") or any(ch.isspace() for ch in value):
            bad.add(name)
            continue
        found.setdefault(name, []).append(value)
    out = {}
    for name, values in found.items() if stmts else ():
        mentions = len(re.findall(r"(?<!\w)%s(?!\w)" % name, cmd))
        refs = len(re.findall(r"\$%s(?!\w)|\$\{%s\}" % (name, name), cmd))
        if name not in bad and mentions == len(values) + refs:
            out[name] = values
    CTX["bound"] = (cmd, out)
    return out


def _word_values(word):
    """Every text `word` can be when its only `$` parts are names this command binds
    (_bound_values); None when any is unknown (the caller keeps its run-time ask). A `$(...)`
    placeholder is left for the caller."""
    if "$" not in word:
        return [word]
    bound = _bound_values()
    outs = [""]
    for part in NAME_REF_RE.split(word):
        if part.startswith("$") and NAME_REF_RE.fullmatch(part):
            values = bound.get(part.strip("${}"))
            if not values or len(outs) * len(values) > MAX_NAME_VALUES:
                return None
            outs = [o + v for o in outs for v in values]
        elif "$" in part:
            return None
        else:
            outs = [o + part for o in outs]
    return outs


# --------------------------------------------------------------------------------------------
# Judging one simple command
# --------------------------------------------------------------------------------------------

def _search_stops(text, mode):
    """The first deny (else the first ask) among the profile hard stops of `mode` that match
    `text`. A pattern that runs out of time marks the profile broken and is skipped."""
    first_ask = None
    for sid, rx, decision, reason, match, sub, sw in _hard_stops():
        if match != mode or (sw and _switch(sw) == "off"):
            continue                     # a switched-off stop must not hide another that matches
        if CTX.get("subagent"):
            decision = sub
        try:
            hit = _timed_search(rx, text)
        except _PatternTimeout as exc:
            # the profile reads broken: the command then asks. A subagent's deny stop counts as a
            # match (fail closed: padding a command until a deny pattern runs out must not make it
            # an ask)
            sub_deny = bool(CTX.get("subagent")) and decision == "deny"
            _mark_broken("hard stop `%s` took longer than %.1f s of CPU" % (sid, PATTERN_SECONDS),
                         "guard-bash:hardStops-timeout", exc, rule=_token(sid),
                         decision="deny" if sub_deny else "ask")
            CTX["timeout"] = True
            if sub_deny:
                return Decision("deny", "harness hard stop `%s` took too long to check on this command, so it "
                                "counts as a match: %s" % (sid, reason), False, "hard_stops", rule=_token(sid),
                                family=sw)
            continue
        if hit:
            found = Decision(decision, "harness hard stop `%s`: %s" % (sid, reason), False,
                             "hard_stops", rule=_token(sid), family=sw)
            if decision == "deny":
                return found
            first_ask = first_ask or found
    return first_ask


def _asks_help(argv):
    """`--help` before any `--`: the program prints its help and runs nothing (`-h` is not
    counted: psql and mysql read it as the host)."""
    for a in argv[1:]:
        if a == "--":
            return False
        if a == "--help":
            return True
    return False


def _check_hard_stops(argv):
    """match "command" stops: the simple command's words joined by single spaces. A `--help`
    call is free (it prints help and runs nothing)."""
    if _asks_help(argv):
        return None
    return _search_stops(" ".join(argv), "command")


def _check_raw_stops(cmd):
    """match "raw" stops: the whole command exactly as written (redirects, VAR= prefixes,
    heredocs, every chained statement)."""
    return _search_stops(cmd, "raw")


TICKET_STATE_NAMES = ("ticket-state", "ticket-state.py")
PY_RE = re.compile(r"^python[0-9.]*$")


APPROVE_VALUE_OPTS = ("--user-quote", "--reason")


def _check_plan_approval(argv):
    """`ticket-state approve <id> plan` or `approve <id> waive-<tier>` (an owner waiver of a FAILED
    verify tier): deny from a subagent, else ask; autonomy on skips the ask for a plan only, a waiver
    is always asked."""
    i = 0
    if PY_RE.match(os.path.basename(argv[0])):
        i = 1
        while i < len(argv) and argv[i].startswith("-"):
            if argv[i] in ("-m", "-c"):
                return None
            i += 1
    if i >= len(argv) or os.path.basename(argv[i]) not in TICKET_STATE_NAMES:
        return None
    pos = []
    rest = argv[i + 1:]
    j = 0
    while j < len(rest):
        a = rest[j]
        if a == "--":                       # everything after is positional
            pos += rest[j + 1:]
            break
        # a value option, also abbreviated (argparse's allow_abbrev; another copy of ticket-state
        # may still accept --user / --reas): its next word is a value, not the item
        if a.startswith("--") and "=" not in a and len(a) > 2 and any(o.startswith(a) for o in APPROVE_VALUE_OPTS):
            j += 2
            continue
        if not a.startswith("-"):
            pos.append(a)
        j += 1
    if len(pos) < 3 or pos[0] != "approve" or not (pos[2] == "plan" or pos[2].startswith("waive-")):
        return None
    waive = pos[2] != "plan"
    if CTX.get("subagent"):
        return Decision("deny", DENY_WAIVER_SUBAGENT if waive else DENY_PLAN_SUBAGENT, False, None,
                        rule="plan-approval")
    if not waive and io.switch("autonomy") == "on":
        return None
    return Decision("ask", ASK_WAIVER if waive else ASK_PLAN, False, None, rule="plan-approval")


PROPOSE_NAMES = ("harness-propose", "harness-propose.py")
# Programs that run another program on a pseudo-terminal (or feed it typed input): the command they
# start may be given as one string (`script -c "..."`, `expect -c 'spawn ...'`, `tmux new '...'`).
PTY_WRAPPERS = {"script", "expect", "unbuffer", "tmux", "screen", "socat", "ptyrun", "faketty", "empty", "zpty"}
OWNER_APPLY_TEXT = re.compile(r"harness-propose(?:\.py)?['\"]?\s+(?:\S+\s+)*?apply\b")
# Python code that loads the owner-apply library: `from harness_lib import proposals` (also in
# parentheses), `import harness_lib.proposals`, its dotted name in a string (import_module,
# __import__, run_module), `__import__('harness_lib', fromlist=[...proposals...])`, its file with a
# loader (run_path, spec_from_file_location, SourceFileLoader, exec), `import proposals` with
# harness_lib on sys.path. A read of its text (open, ast.parse) is not a load. Its file run as a
# script, or its module with -m: the same.
OWNER_APPLY_CODE = re.compile(
    r"\bfrom\s+harness_lib\s+import\s*(?:\([^)]*\bproposals\b|[^\n;]*\bproposals\b)"
    r"|\bfrom\s+harness_lib\.proposals\b|\bimport\s+[^\n;]*\bharness_lib\.proposals\b"
    r"|['\"]harness_lib\.proposals['\"]|__import__\s*\(\s*['\"]harness_lib['\"][^)]*\bproposals\b")
OWNER_APPLY_LOADER = re.compile(r"\b(?:run_path|spec_from_file_location|SourceFileLoader|load_source|exec|"
                                r"execfile|exec_module|load_module)\b")
OWNER_APPLY_BARE = re.compile(r"(?:^|[;\n]|\s)(?:import|from)\s+proposals\b")
OWNER_APPLY_FILE = re.compile(r"(?:^|/)harness_lib/proposals\.py$")
OWNER_APPLY_MODULE = re.compile(r"^(?:\w+\.)*harness_lib\.proposals$")


# Code that names both `proposals` and `harness_lib` (or runs in or with the harness_lib folder on
# its path: _owner_lib_context) loads it with any import or loader word (`import_module('.proposals',
# 'harness_lib')`, `'harness_lib.%s' % 'proposals'`); a plain read (open().read(), ast.parse,
# py_compile) names no such word. Adjacent string literals are joined first (`'p' 'roposals.py'`).
OWNER_APPLY_ANY_LOAD = re.compile(r"\b(?:import|__import__|import_module|run_path|run_module|"
                                  r"spec_from_file_location|SourceFileLoader|load_source|exec|execfile|"
                                  r"exec_module|load_module)\b")
PY_ADJACENT_STR = re.compile(r"(['\"])\s*\1")
OWNER_APPLY_COPIERS = {"cp", "ln", "link", "install", "rsync", "ditto", "gcp"}


def _loads_owner_apply(code):
    """True when python `code` loads harness_lib.proposals (OWNER_APPLY_CODE above)."""
    code = PY_ADJACENT_STR.sub("", code)
    if "proposals" not in code:
        return False
    if OWNER_APPLY_CODE.search(code):
        return True
    if "harness_lib/proposals.py" in code and OWNER_APPLY_LOADER.search(code):
        return True
    if ("harness_lib" in code or CTX.get("owner_lib")) and OWNER_APPLY_BARE.search(code):
        return True
    loads = [w for w in OWNER_APPLY_ANY_LOAD.findall(code) if w != "import"] or \
        re.findall(r"(?:^|[;\n])\s*(?:import|from)\s+(?!ast\b|py_compile\b|os\b|sys\b|json\b|re\b|pathlib\b|io\b)", code)
    return bool(loads) and ("harness_lib" in code or bool(CTX.get("owner_lib")))


def _owner_lib_context(argv, cwd):
    """True when a python command runs in the harness_lib folder or with it on PYTHONPATH (a bare
    `import proposals` or `-m proposals` then loads the owner-apply library)."""
    if cwd and os.path.basename(os.path.normpath(cwd)) == "harness_lib":
        return True
    for t in argv:
        if not ENV_ASSIGN_RE.match(t):
            continue
        name, value = t.split("=", 1)
        if name == "PYTHONPATH" and any(os.path.basename(os.path.normpath(p)) == "harness_lib"
                                        for p in value.split(":") if p):
            return True
    return False


def _check_owner_apply(argv):
    """#75: `harness-propose apply <id>` applies an owner-approved change to the harness controls
    after the person types a code in a real terminal. An agent never runs it: deny in the main session
    and in a subagent, also wrapped in a pseudo-terminal program. Not switchable (the person runs it
    outside Claude Code). Mentions (echo, grep, a commit message, a ticket line) stay free."""
    i = 0
    deny = Decision("deny", DENY_OWNER_APPLY_CODE, False, None, rule="owner-apply")
    lib = CTX.get("owner_lib")
    if OWNER_APPLY_FILE.search(argv[0]):                     # lib/harness_lib/proposals.py run itself
        return deny
    if os.path.basename(argv[0]) in OWNER_APPLY_COPIERS and any(
            os.path.basename(a) == "proposals.py" and ("harness_lib" in a or lib) for a in argv[1:]):
        return deny                                          # a copy or link of it, then imported
    if PY_RE.match(os.path.basename(argv[0])):
        i = 1
        while i < len(argv) and argv[i].startswith("-") and argv[i] != "-":
            a = argv[i]
            if a.startswith("--"):
                i += 1
                continue
            step = 1
            for j in range(1, len(a)):                       # a short option group: -Im, -Xdev, -c
                ch = a[j]
                if ch == "m":
                    mod = a[j + 1:] or (argv[i + 1] if i + 1 < len(argv) else "")
                    if OWNER_APPLY_MODULE.match(mod) or (lib and mod == "proposals"):
                        return deny                          # python3 -m harness_lib.proposals
                    return None
                if ch == "c":
                    return None
                if ch in "WX":
                    step = 1 if a[j + 1:] else 2
                    break
            i += step
    prog = os.path.basename(argv[i]) if i < len(argv) else ""
    if i and i < len(argv) and (OWNER_APPLY_FILE.search(argv[i]) or (lib and prog == "proposals.py")):
        return deny                                          # python3 .../proposals.py
    if prog in PROPOSE_NAMES:
        pos = [a for a in argv[i + 1:] if not a.startswith("-")]
        if pos[:1] == ["apply"]:
            return Decision("deny", DENY_OWNER_APPLY, False, None, rule="owner-apply")
        return None
    if os.path.basename(argv[0]) in PTY_WRAPPERS and OWNER_APPLY_TEXT.search(" ".join(argv[1:])):
        return Decision("deny", DENY_OWNER_APPLY, False, None, rule="owner-apply")
    return None


RECORD_VERIFY = "record" + "-verify"
# Programs that only print, search or compare their arguments: a `ticket-state record-...` among
# their words is text (a grep pattern, an echo line, a commit message), never a run. git, gh, awk
# and sed have run forms of their own (_mention_runs).
MENTION_PROGS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "cat", "head", "tail",
                 "less", "more", "wc", "sort", "uniq", "cut", "tr", "ls", "jq", "diff", "test", "[", ":",
                 "true", "false", "sed", "awk", "gawk", "mawk", "nawk", "tee", "touch", "mkdir", "git",
                 "gh", "nl", "column", "printenv", "basename", "dirname", "realpath", "readlink", "stat",
                 "file", "which", "type"}
INLINE_CODE_OPTS = {"-c", "-e", "-E", "--eval", "-p", "--print", "-r"}
RUNTIME_CHARS = ("$", "`", "{", "*", "?", "[", PLACEHOLDER)
AWK_RUNS = re.compile(r"system\s*\(|\|\s*\"|\"\s*\|\s*getline|\|&")
SED_RUNS = re.compile(r"/[A-Za-z0-9]*e[A-Za-z0-9]*\s*(?:;|}|$)|(?:^|[;\n{])\s*e(?:\s|$)")


def _inline_code(argv):
    """The inline code words of an interpreter command: python -c, node -e/-p/--eval, perl -e/-E,
    ruby -e, php -r (also a short-flag group ending in one: `-Sc`), `deno eval <code>`."""
    out = []
    for k in range(1, len(argv)):
        a, prev = argv[k], argv[k - 1]
        if prev in INLINE_CODE_OPTS or (prev[:1] == "-" and prev[1:2] != "-" and len(prev) > 2 and prev[-1] in "ceEr"):
            out.append(a)
        elif a.startswith(("--eval=", "--print=")):
            out.append(a.split("=", 1)[1])
        elif k == 2 and prev == "eval":
            out.append(a)
    return out


def _without_inline_code(prog, argv):
    """argv without an interpreter's inline code words (`python3 -c CODE`): code is no path to read
    (_check_protected_script reads the paths the script names)."""
    if not INTERPRETERS.match(prog):
        return argv
    codes = _inline_code(argv)
    if not codes:
        return argv
    out, k = [], 0
    for word in argv:
        if k < len(codes) and word is codes[k]:
            k += 1
            continue
        out.append(word)
    return out


def _mention_runs(prog, argv):
    """The run forms of a text program whose words name the subcommand: git `-c` config (an alias
    `!cmd`, a pager), `rebase -x/--exec`, `bisect run`, `submodule foreach`, `filter-branch --*-filter`,
    `git config alias.*`; `gh alias set`; awk `system()` or a pipe to a command; GNU sed's `e`."""
    for k in range(1, len(argv)):
        w = argv[k]
        if RECORD_VERIFY not in w:
            continue
        prev, before = argv[k - 1], argv[1:k]
        if prog == "git":
            if prev in ("-c", "-x", "--exec", "--config-env") or prev.endswith("-filter") or w.startswith("--exec="):
                return True
            if ("bisect" in before and "run" in before) or ("submodule" in before and "foreach" in before):
                return True
            if "config" in before and any(b.startswith("alias.") for b in before):
                return True
        elif prog == "gh":
            if "alias" in before and "set" in before:
                return True
        elif prog in ("awk", "gawk", "mawk", "nawk"):
            if AWK_RUNS.search(w):
                return True
        elif prog == "sed":
            if SED_RUNS.search(w):
                return True
    return False


def _runs_record_verify(argv, depth=0):
    """True when the simple command argv (wrappers stripped) runs ticket-state's verify-recording
    subcommand: the tool by any path or spelling (`ticket-state`, `./bin/ticket-state`,
    `python3 .../ticket-state`, `ticket-state.py`), also as the command of a runner (`xargs`,
    `find -exec`, `uv run`, a quoted command string given to one, `env -S`), with that subcommand
    as an argument, or with a subcommand decided at run time (a variable, `$(...)`, a glob, `{}`,
    or none given to a runner that appends it) while the command text names `verify`; an
    interpreter whose inline code (-c / -e) names it or that gets it as an argument. Words of a
    text program (grep/rg/sed patterns, echo, printf, git and gh messages) are mentions, except
    the run forms of _mention_runs."""
    if not argv or depth > 3:
        return False
    prog = os.path.basename(argv[0])
    if prog in MENTION_PROGS:
        return _mention_runs(prog, argv)
    interp = bool(INTERPRETERS.match(prog))
    if interp and (any(argv[k] == RECORD_VERIFY and not argv[k - 1].startswith("-") for k in range(2, len(argv)))
                   or any(RECORD_VERIFY in c and _code_runs(prog, c) for c in _inline_code(argv))):
        return True
    for k, word in enumerate(argv):
        if os.path.basename(word) not in TICKET_STATE_NAMES:
            continue
        rest = argv[k + 1:]
        if RECORD_VERIFY in rest:
            return True
        sub = next((a for a in rest if not a.startswith("-")), "")
        appended = not sub and k > 0 and not (k == 1 and interp)    # a runner adds the words
        if (appended or any(c in sub for c in RUNTIME_CHARS)) and "verify" in CTX.get("cmd", ""):
            return True
    if prog in SHELLS or prog == "eval":
        return False     # their scripts are judged as commands of their own (_check_argv)
    for word in argv:
        if RECORD_VERIFY in word and any(c.isspace() for c in word):
            for segment in split_commands(word):
                if _runs_record_verify(_strip_prefixes(_tokenize(segment)), depth + 1):
                    return True
    return False


def _check_record_verify(argv):
    if _runs_record_verify(argv):
        return Decision("deny", REASON_RECORD_VERIFY, False, None, rule="record-verify")
    return None


def _stdin_code(segment, argv, cmd, idx=None):
    """True when this simple command is an interpreter (python, node, ...) or a shell that runs a
    script from stdin it is actually given: a heredoc or here-string on it, or a pipe into it
    (`... | python3`, `... | bash`). `python3 --version` or `bash -n x.sh` is not."""
    prog = os.path.basename(argv[0])
    if prog in ("source", ".") and argv[1:2] in (["/dev/stdin"], ["/dev/fd/0"], ["-"]):
        pass
    elif prog in SHELLS:
        flags = [a for a in argv[1:] if a.startswith("-") and not a.startswith("--")]
        if any("c" in a[1:] for a in flags):
            return False
        pos = [a for a in argv[1:] if not a.startswith("-")]
        if pos and pos[0] not in ("/dev/stdin", "/dev/fd/0") and not any("s" in a[1:] for a in flags):
            return False    # a script file
    elif INTERPRETERS.match(prog):
        if _inline_code(argv):
            return False
        pos = [a for a in argv[1:] if not a.startswith("-") or a == "-"]
        if pos and pos[0] != "-":
            return False
    else:
        return False
    if "<<" in segment:
        return True
    idx = cmd.find(segment) if idx is None else idx
    if idx < 0:
        return True
    before = cmd[:idx].rstrip()
    return before.endswith("|&") or (before.endswith("|") and not before.endswith("||"))


def _code_runs(prog, code):
    """True when an interpreter's script can run a command (a subprocess, os.system, exec, a
    module run by name ...); a script that only prints or writes text naming one runs nothing."""
    lang = _lang(prog)
    if not lang:
        return True
    return bool(RUN_HEADS[lang].search(code) or RUN_CAPS[lang].search(code) or re.search(r"\brunpy\b", code) or
                (lang == "js" and JS_CHILD.search(code)))


def _check_record_verify_stdin(cmd, stdin_code):
    """Whole command: a script fed on stdin (_stdin_code) while the command text names the
    subcommand: a shell script, a script built at run time, or an interpreter script that can run
    commands (_code_runs) may run it, and the guard does not parse the body as commands. An
    interpreter script that only prints the name runs nothing."""
    if not (stdin_code and RECORD_VERIFY in cmd):
        return None
    deny = Decision("deny", REASON_RECORD_VERIFY, False, None, rule="record-verify")
    segs, at = split_commands(cmd), 0
    for k, segment in enumerate(segs):
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        argv = _strip_prefixes(_tokenize(segment))
        if not argv or not _stdin_code(segment, argv, cmd, idx):
            continue
        prog = os.path.basename(argv[0])
        if prog in SHELLS:
            return deny
        script, _ = _literal_stdin(cmd, segs, k, segment)
        if script is None or (RECORD_VERIFY in script and _code_runs(prog, script)):
            return deny
    return None


# --------------------------------------------------------------------------------------------
# Runners, variable program names, release CLIs, chmod, kill by lookup
# --------------------------------------------------------------------------------------------

RUNNER_BINS = {"eas-cli": "eas", "expo-cli": "expo", "@expo/cli": "expo"}


def _quote_argv(argv):
    return " ".join(shlex.quote(a) for a in argv)


def _runner_target(prog, args):
    """The command a package runner starts, as argv: `npx|bunx [opts] <pkg>[@v] args`,
    `npm exec|x`, `pnpm dlx|exec`, `yarn dlx|exec`, `bun x`. The package's bin is its name
    without the version (`eas-cli` runs `eas`). None for anything else or a `-c` script."""
    if prog in ("npx", "bunx"):
        rest = args
    elif (prog in ("pnpm", "yarn") and args[:1] in (["dlx"], ["exec"])) or \
            (prog in ("npm", "bun") and args[:1] in (["exec"], ["x"])):
        rest = args[1:]
    else:
        return None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--":
            i += 1
            break
        if a in ("-c", "--call"):
            return None
        if a.startswith("-"):
            i += 2 if (a in NPM_VALUE_OPTS or a in ("-p", "--package", "--node-options")) else 1
            continue
        break
    if i >= len(rest):
        return None
    tail = rest[i + 1:]
    if "--" in tail:
        tail.remove("--")
    name = _names(rest[i])[-1]
    return [RUNNER_BINS.get(name, name.rsplit("/", 1)[-1])] + tail


RUN_WRAPPERS = {"watch": {"-n", "--interval", "-d", "--differences"}, "flock": {"-w", "--timeout", "-E"},
                "chronic": set(), "unbuffer": set(), "caffeinate": {"-t", "-w"}}
RUN_SUBCOMMANDS = {("uv", "run"), ("poetry", "run"), ("pipenv", "run"), ("pdm", "run"), ("hatch", "run"),
                   ("rye", "run"), ("bundle", "exec"), ("dotenv", "--"), ("direnv", "exec"), ("mise", "exec"),
                   ("asdf", "exec")}


def _runner_commands(prog, args):
    """[argv] a runner starts: `xargs [opts] cmd ...` and `parallel [opts] cmd ... ::: ...` (the
    words they append are unknown: a `$(...)` stands for them), each `find -exec ... {} ;`
    (`{}` likewise), `watch|flock|... cmd`, `uv|poetry|pipenv run cmd`, `bundle exec cmd`."""
    out = []
    if prog in ("xargs", "parallel"):
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in XARGS_VALUE_OPTS else 1
        rest = args[i:]
        if prog == "parallel" and ":::" in rest:
            rest = rest[:rest.index(":::")]
        words, exact = _piped_words() if prog == "xargs" else ([], False)
        if rest:
            if any("{}" in a for a in rest):
                out += [[a.replace("{}", w) for a in rest] for w in words[:8]]
                if not exact:
                    out.append([a.replace("{}", PLACEHOLDER) for a in rest])
            else:
                out.append(rest + words + ([] if exact else [PLACEHOLDER]))
    elif prog == "find":
        for words in _find_exec_words(args):
            if words:
                out.append([w.replace("{}", PLACEHOLDER) for w in words])
    elif prog in RUN_WRAPPERS:
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in RUN_WRAPPERS[prog] else 1
        if prog == "flock" and i < len(args):
            i += 1                                     # the lock file
        if i < len(args):
            out.append(args[i:])
    elif args[:1] and (prog, args[0]) in RUN_SUBCOMMANDS:
        i = 1
        while i < len(args) and args[i].startswith("-"):
            i += 1
        if i < len(args):
            out.append(args[i:])
    return out


def _piped_words():
    """([word], exact) that `xargs` reads from the simple command piped into it, when that one is
    literal: `echo` / `printf` words (exact), `ls` operands with their globs expanded (not exact:
    ls may print more). ([], False) otherwise."""
    up = CTX.get("upstream")
    if not up or PLACEHOLDER in up or "$" in up or "`" in up:
        return [], False
    argv = _strip_prefixes(_tokenize(up))
    prog = os.path.basename(argv[0]) if argv else ""
    if prog == "echo":
        args = argv[1:]
        while args and re.match(r"^-[neE]+$", args[0]):
            args = args[1:]
        return [w for a in args for w in a.split()][:32], True
    if prog == "printf" and len(argv) == 2 and "%" not in argv[1]:
        return argv[1].replace("\\n", "\n").split()[:32], True
    if prog != "ls":
        return [], False
    import glob
    cwd = CTX["cwd"] or CTX["root"]
    keep_dirs = any(a.startswith("-") and not a.startswith("--") and "d" in a for a in argv[1:])
    words = []
    for a in [a for a in argv[1:] if not a.startswith("-")][:16]:
        texts, unresolved = _expand_word(a)
        if unresolved or len(texts) != 1:
            continue
        text = texts[0]
        if any(c in text for c in "*?[") and cwd:
            hits = sorted(glob.glob(os.path.join(cwd, text)))[:32]
            words += [os.path.relpath(h, cwd) if not os.path.isabs(text) else h for h in hits] or [text]
            continue
        path = _pp_abs(text, cwd)
        if keep_dirs or not (path and os.path.isdir(path)):
            words.append(text)
    return words[:32], False


def _piped_file():
    """The one literal file a `cat <file>` piped into this simple command reads, or None."""
    up = CTX.get("upstream")
    if not up or PLACEHOLDER in up or "$" in up or "`" in up:
        return None
    argv = _strip_prefixes(_tokenize(up))
    if len(argv) == 2 and os.path.basename(argv[0]) == "cat" and not argv[1].startswith("-"):
        return argv[1]
    return None


GUARD_ENV = re.compile(r"^(?:HARNESS_[A-Z0-9_]+|CLAUDE_PLUGIN_(?:DATA|ROOT))=(.*)$", re.S)


def _check_guard_env(argv):
    """`HARNESS_*=...` (and an exported CLAUDE_PLUGIN_DATA / _ROOT) set for a command or exported:
    a control (ask, deny from a subagent). HARNESS_SWITCHES=defaults (the team defaults, the
    harness tests' own setting) and a CLAUDE_PLUGIN_* prefix of one command stay free."""
    words, exported = [], False
    i = 0
    while i < len(argv) and ENV_ASSIGN_RE.match(argv[i]):
        words.append(argv[i])
        i += 1
    if i < len(argv) and argv[i] in ("export", "declare", "typeset", "readonly", "env", "setenv"):
        exported = argv[i] != "env"
        words += [a for a in argv[i + 1:] if "=" in a]
    for w in words:
        m = GUARD_ENV.match(w)
        if not m:
            continue
        name = w.split("=", 1)[0]
        if name == "HARNESS_SWITCHES" and m.group(1).strip("'\"") == "defaults":
            continue
        if name.startswith("CLAUDE_PLUGIN_") and not exported:
            continue
        return Decision("ask", ASK_GUARD_ENV.format(what=io.clean(w, 60)), False, "self_protect", rule="guard-env")
    return None


GIT_ENV_RUNS = {"GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "GIT_PROXY_COMMAND", "GIT_EXTERNAL_DIFF"}
GIT_ENV_FILES = {"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG"}      # a config file of the caller's choice
GIT_ENV_KEY = re.compile(r"^GIT_CONFIG_KEY_\d+$")


def _check_git_env(argv):
    """git settings given through the environment for a command (prefix, `env`, `export`): a
    variable that names a program git runs (GIT_SSH_COMMAND, GIT_SSH, GIT_ASKPASS, ...) or a
    GIT_CONFIG_KEY_<n> / GIT_CONFIG_PARAMETERS that names a setting that runs one. A control, like
    `git -c core.sshCommand=...` (git runs outside the recommended sandbox)."""
    words = []
    i = 0
    while i < len(argv) and ENV_ASSIGN_RE.match(argv[i]):
        words.append(argv[i])
        i += 1
    if i < len(argv) and argv[i] in ("export", "declare", "typeset", "readonly", "env", "setenv"):
        words += [a for a in argv[i + 1:] if ENV_ASSIGN_RE.match(a)]
    for w in words:
        name, _, value = w.partition("=")
        value = value.strip("'\"")
        if name in GIT_ENV_RUNS and value:
            return _git_run_config_decision(name, "core.sshCommand")
        if name in GIT_ENV_FILES and value not in ("", "/dev/null"):
            return _git_run_config_decision(name, "include.path")
        keys = [value] if GIT_ENV_KEY.match(name) else (
            re.findall(r"([\w.-]+)'?=", value) if name == "GIT_CONFIG_PARAMETERS" else [])
        for key in keys:
            if key.lower() == "core.hookspath":
                return _hooks_path_decision(name + "=core.hooksPath")
            if GIT_EXEC_KEYS.match(key):
                return _git_run_config_decision(name + "=" + io.clean(key, 40), key)
    return None


WIPE_TARGETS = re.compile(r"^/(?:\*|Users|home|root|Users/\*|home/\*|Users/[^/]+/?\*?|home/[^/]+/?\*?|"
                          r"System|Library|usr|etc|var|bin|sbin|opt|private)/?$")


def _wipe_target(word, cwd):
    """A label when `word` (expanded) is `/`, the home folder or everything in it, a user's home
    (`/Users/<name>`, `/home/<name>`) or a system folder, else None."""
    texts, unresolved = _expand_word(word)
    if unresolved and not texts:
        return None
    home = os.path.normpath(profile.home_dir())
    for text in texts[:8]:
        if unresolved:
            continue
        norm = os.path.normpath(os.path.join(cwd or "/", text)) if not os.path.isabs(text) else os.path.normpath(text)
        star = text.rstrip("/").endswith("/*") or text == "*"
        base = os.path.dirname(norm) if star else norm
        if base in ("/", home, os.path.realpath(home)):
            return "the home folder" if base != "/" else "the whole disk"
        if WIPE_TARGETS.match(norm) or WIPE_TARGETS.match(norm.rstrip("*").rstrip("/") or "/"):
            return "`%s`" % io.clean(text, 60)
    return None


def _check_wipe(prog, args, cwd):
    """home-wipe (deny): a recursive rm / chmod / chown of `/`, the home folder (`~`, `~/*`, `$HOME/*`),
    a user's home or a system folder; `dd of=/dev/...`; `mkfs*`; `crontab -r`; shred of a home dotfile."""
    what = target = None
    if prog in ("rm", "rmdir") and any(a in ("--recursive", "-r", "-R") or (a.startswith("-") and not a.startswith("--")
                                                                           and ("r" in a or "R" in a)) for a in args):
        for a in [a for a in args if not a.startswith("-")][:16]:
            target = _wipe_target(a, cwd)
            if target:
                what = "`rm -r %s`" % io.clean(a, 60)
                break
    elif prog == "dd" and any(a.startswith("of=/dev/") and not a.startswith(("of=/dev/null", "of=/dev/std", "of=/dev/fd"))
                              for a in args):
        what, target = "`dd`", "a disk device"
    elif prog.startswith("mkfs") or prog in ("newfs", "diskutil") and any(a.lower().startswith(("erase", "zero", "partition"))
                                                                         for a in args):
        what, target = "`%s`" % prog, "a disk"
    elif prog == "crontab" and any(a == "-r" or (a.startswith("-") and "r" in a[1:] and not a.startswith("--"))
                                   for a in args):
        what, target = "`crontab -r`", "the user's scheduled jobs"
    elif prog in ("shred", "srm"):
        home = os.path.normpath(profile.home_dir())
        for a in [a for a in args if not a.startswith("-")][:16]:
            texts, unresolved = _expand_word(a)
            for text in [] if unresolved else texts:
                path = os.path.normpath(os.path.join(cwd or "/", text))
                rel = profile.rel_to_root(path, home)
                if rel is not None and (rel == "" or rel.split("/")[0].startswith(".")):
                    what, target = "`%s %s`" % (prog, io.clean(a, 60)), "a file in the home folder"
                    break
            if what:
                break
    if not what:
        return None
    return Decision("deny", DENY_WIPE.format(what=what, target=target), False, "hard_stops", rule="home-wipe")


KEY_USERS = {"ssh", "scp", "sftp", "ssh-add", "ssh-keygen", "ssh-copy-id", "chmod", "chown", "chgrp", "stat",
             "touch", "mkdir", "test", "[", "ls", "git"}


def _check_home_secrets(prog, argv, reds, cwd):
    """home-secret (deny): a reader given a built-in home secret (profile.home_secret_hit: a private
    ssh key, ~/.aws/credentials, ~/.netrc, ~/.git-credentials, gh's hosts.yml, docker's config).
    Programs that use a key without printing it (ssh, scp, ssh-add, ssh-keygen, chmod, stat ...) are free."""
    if prog in KEY_USERS:
        return None
    if prog in NOT_READERS:
        words = [t for op, t in reds if op == "in"]
    else:
        try:
            words = _read_words(_search_args(prog, _without_inline_code(prog, argv)), reds)
        except Exception:
            return None
    tree = _recursive_read(prog, argv[1:])
    for w in words[:32]:
        for word in _brace_words(w)[:16]:
            texts, unresolved = _expand_word(word)
            for text in [] if unresolved else texts:
                path = _pp_abs(text, cwd)
                what = profile.home_secret_hit(path, tree=tree) if path else None
                if what:
                    return Decision("deny", DENY_HOME_SECRET.format(path=io.clean(word, 80), what=what), False,
                                    "hard_stops", rule="home-secret")
    return None


# C-16: package scripts judged by their text (profile guards.expandPackageScripts, default false)
NPM_LIFECYCLE = {"test", "start", "stop", "restart", "t", "tst"}


def _switch_on_scripts():
    return (_prof().get("guards") or {}).get("expandPackageScripts") is True and not CTX.get("in_script")


def _package_scripts(prog, args, cwd):
    """The texts of the package.json script a `npm|pnpm|bun run <name>` / `yarn [run] <name>` /
    `npm test|start` runs, with its pre and post scripts (one level: a script's own `npm run` is
    judged as a command, not expanded again)."""
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return []
    if words[0] in ("run", "run-script", "rum", "urn"):
        name = words[1] if len(words) > 1 else ""
    elif prog == "npm" and words[0] in NPM_LIFECYCLE:
        name = {"t": "test", "tst": "test"}.get(words[0], words[0])
    elif prog in ("yarn", "pnpm", "bun") and words[0] not in ("add", "install", "i", "remove", "dlx", "exec", "x"):
        name = words[0]
    else:
        return []
    try:
        import json
        with open(os.path.join(cwd or CTX["root"], "package.json"), encoding="utf-8") as fh:
            scripts = (json.load(fh) or {}).get("scripts") or {}
    except (OSError, ValueError, AttributeError):
        return []
    if not isinstance(scripts, dict):
        return []
    CTX["in_script"] = True     # set for the rest of this evaluation: one level only
    return [scripts[n] for n in ("pre" + name, name, "post" + name) if isinstance(scripts.get(n), str)]


# C-17: database clients: SQL from -c / -f / heredocs, hosts outside guards.dbHostsAllow
DB_CLIENTS = {"psql": "pg", "pg_dump": "pg", "pg_restore": "pg", "pgcli": "pg", "mysql": "my", "mariadb": "my",
              "mycli": "my"}
LOCAL_DB_HOSTS = {"", "localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
ASK_DB_HOST = ("harness guard-bash: `{prog}` connects to `{host}`, a database host outside the profile's "
               "guards.dbHostsAllow. Confirm the user asked for it and the target is right.")


def _db_target(prog, argv):
    """(host, sql texts, sql files) for a psql / mysql family command. The host also comes from
    PGHOST / MYSQL_HOST / PGSERVICE / DATABASE_URL set in this same command; the shell's own
    environment is not visible to the guard."""
    host, sql, files = "", [], []
    for var in ("PGHOST", "MYSQL_HOST"):
        if CTX["assign"].get(var):
            host = CTX["assign"][var][-1]            # `PGHOST=db.example.com psql ...`, `export PGHOST=...`
    if CTX["assign"].get("PGSERVICE") and not host:
        host = "service " + CTX["assign"]["PGSERVICE"][-1]      # a named service: not known to be local
    args = [_expand_assigned(a) for a in argv[1:]]
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        name, eq, val = a.partition("=")
        if a in ("-h", "--host"):
            host, i = nxt, i + 2
            continue
        if name == "--host" and eq:
            host = val
        elif a.startswith("-h") and len(a) > 2 and not a.startswith("--"):
            host = a[2:]
        elif a in ("-c", "--command", "-e", "--execute"):
            sql.append(nxt)
            i += 2
            continue
        elif a in ("-f", "--file"):
            files.append(nxt)
            i += 2
            continue
        elif name in ("--command", "--execute") and eq:
            sql.append(val)
        elif name == "--file" and eq:
            files.append(val)
        elif "://" in a and re.match(r"^(?:postgres(?:ql)?|mysql|mariadb)://", a):
            from urllib.parse import urlsplit
            try:
                host = urlsplit(a).hostname or host
            except ValueError:
                pass
        elif re.search(r"(?:^|\s)host=", a):
            m = re.search(r"(?:^|\s)host=(\S+)", a)
            host = m.group(1) if m else host
        i += 1
    return host.strip("'\""), sql, files


DROP_PROGS = {"dropdb": "DROP DATABASE", "dropuser": "DROP ROLE"}


def _check_drop_prog(prog, argv):
    """`dropdb NAME` / `dropuser NAME`: the destructive-SQL rule, as DROP DATABASE / DROP ROLE.
    The host is read as for psql: -h / --host, a conninfo `host=...` or URL argument, or PGHOST /
    PGSERVICE set in this same command; none shown = local (ask), a remote host is denied."""
    if any(a in ("--help", "-?", "-V", "--version") for a in argv[1:]):
        return None
    host = _db_target(prog, argv)[0]
    found = _sql_class("%s x" % DROP_PROGS[prog])
    return _sql_decision(found[0], found[1], host) if found else None


def _check_db_client(prog, argv, reds, cwd):
    """psql / pg_dump / mysql ...: destructive SQL read from -c / -e, a `-f` file or a heredoc
    (guards.destructiveSql: ask, the default, or deny); a host not in guards.dbHostsAllow (when the
    list is set; local hosts are always allowed) asks."""
    if prog in DROP_PROGS:
        return _check_drop_prog(prog, argv)
    if prog not in DB_CLIENTS:
        return None
    host, sql, files = _db_target(prog, argv)
    for op, t in reds:
        if op == "in":
            files.append(t)
    for f in files[:4]:
        path = _pp_abs(f, cwd) if f and f != "-" else None
        try:
            if path and os.path.getsize(path) <= 512 * 1024:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    sql.append(fh.read())
        except OSError:
            pass
    if "<<" in (CTX.get("cmd") or ""):
        seg = CTX.get("segment") or ""
        got = _heredoc_text(CTX["cmd"], seg) if "<<" in seg else None
        if got:
            sql.append(got[0])                  # the heredoc this client reads, not a doc beside it
        elif "<<" in seg or not seg or CTX.get("piped") or files:
            sql += [body for _, body, _ in _heredocs(CTX["cmd"])]     # piped in, or a file it wrote
    guards = _prof().get("guards") or {}
    found = _sql_class("\n".join(sql)) if sql else None
    if found:
        decision = _sql_decision(found[0], found[1], host)
        if decision:
            return decision
    allow = [h.lower() for h in guards.get("dbHostsAllow") or [] if isinstance(h, str)]
    if allow and host.lower() not in LOCAL_DB_HOSTS and "$" not in host and not any(
            host.lower() == h or fnmatch.fnmatchcase(host.lower(), h) for h in allow):
        return Decision("ask", ASK_DB_HOST.format(prog=prog, host=io.clean(host, 80)), False, "hard_stops",
                        rule="db-host")
    return None


def _check_variable_program(argv, depth):
    """`N=npm; $N i`: the program is a variable this command sets. Judge each value as the
    program; with no finding, still ask (the name hides what runs)."""
    m = VAR_RE.fullmatch(argv[0])
    name = m and (m.group(1) or m.group(2))
    if not name or name not in CTX["assign"]:
        return None
    worst = None
    for value in CTX["assign"][name][:4]:
        r = _find(value + " " + _quote_argv(argv[1:]), depth + 1)
        if r and (worst is None or (r[0] == "deny" and worst[0] != "deny")):
            worst = r
    return worst or Decision("ask", ASK_VAR_COMMAND.format(word=io.clean(argv[0], 40)), False, "hard_stops",
                             rule="variable-command")


def _check_cli_stops(prog, args):
    """The built-in release family (hooks/_release.py: eas, fastlane, altool) and the profile's
    `"kind": "cli"` hard stops: ask (or the entry's decision) on a matching subcommand."""
    _hard_stops()
    for sid, spec, decision, reason, sub, sw in CTX.get("cli_stops") or []:
        what = _release.cli_match(spec, prog, args)
        if what and _switch(sw or "hard_stops") != "off":
            return Decision(sub if CTX.get("subagent") else decision,
                            "harness hard stop `%s`: %s (`%s`)" % (sid, reason, io.clean(what, 80)), False,
                            "hard_stops", rule=_token(sid), family=sw)
    for spec in _release.RELEASE:
        what = _release.cli_match(spec, prog, args)
        if what:
            return Decision("ask", ASK_RELEASE.format(what="`%s`" % io.clean(what, 80)), False, "hard_stops",
                            rule="release")
    for spec in getattr(_release, "DEPLOY", ()):
        what = _release.cli_match(spec, prog, args)
        if what and not any(a in ("--dry-run", "-n") for a in args if spec["id"] == "deploy-publish"):
            return Decision("ask", ASK_DEPLOY.format(what="`%s`" % io.clean(what, 80)), False, "hard_stops",
                            rule="deploy")
    return _check_nosql(prog, args)


def _check_chmod(args):
    """`chmod 777`, `chmod -R 0666`, `chmod a+w` / `o+w`: world-writable files (deny)."""
    pos = [a for a in args if not a.startswith("-") or re.match(r"^-[rwxXst]+$", a)]
    if any(a.startswith("--reference") for a in args) or not pos:
        return None
    mode = pos[0]
    world = bool(re.fullmatch(r"0*[0-7]?[0-7]{2}[2367]", mode))
    for clause in mode.split(","):
        m = re.match(r"^([ugoa]*)[+=]([rwxXst]*)$", clause)
        if m and "w" in m.group(2) and ("o" in m.group(1) or "a" in m.group(1)):
            world = True
    if not world:
        return None
    return Decision("ask", REASON_CHMOD.format(mode=io.clean(mode, 20)), False, "hard_stops",
                    rule="chmod-world-writable")


LOOKUP_PROGS = {"pgrep", "pidof", "lsof", "ps", "fuser"}
XARGS_VALUE_OPTS = {"-n", "-I", "-i", "-L", "-l", "-P", "-d", "-s", "-E", "-e", "-a", "--max-args",
                    "--replace", "--max-lines", "--max-procs", "--delimiter", "--arg-file", "--eof"}


def _cmd_looks_up():
    for segment in split_commands(CTX.get("cmd") or ""):
        argv = _strip_prefixes(_tokenize(segment))
        if argv and os.path.basename(argv[0]) in LOOKUP_PROGS:
            return True
    return False


def _check_kill(prog, args):
    """Kill by lookup (deny): `pkill`, `killall`, `fuser -k`, `kill $(pgrep ...)` / backticks, and
    `pgrep ... | xargs kill`. `kill <pid>` and the lookups on their own stay free."""
    if any(a in ("-h", "--help", "-l", "-L", "--list") for a in args):
        return None
    what = None
    if prog in ("pkill", "killall") and [a for a in args if not a.startswith("-")]:
        what = prog + " " + next(a for a in args if not a.startswith("-"))
    elif prog == "fuser" and any(a.startswith("-") and not a.startswith("--") and "k" in a[1:] or a == "--kill"
                                 for a in args):
        what = "fuser -k"
    elif prog == "kill" and any(PLACEHOLDER in a for a in args) and _cmd_looks_up():
        what = "kill $(lookup)"
    elif prog == "xargs":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in XARGS_VALUE_OPTS else 1
        if i < len(args) and os.path.basename(args[i]) in ("kill", "pkill") and _cmd_looks_up():
            what = "lookup | xargs kill"
    if not what:
        return None
    if GUARD_PROCS.search(" ".join(args) + " " + (CTX.get("cmd") or "")):
        return Decision("ask", ASK_GUARD_KILL.format(what=io.clean(what, 60)), False, "self_protect", rule="guard-kill")
    return Decision("ask", REASON_KILL.format(what=io.clean(what, 60)), False, "hard_stops", rule="kill-lookup")


GUARD_PROCS = re.compile(r"\b(?:guard-(?:bash|files)|detect-secrets|egress-guard|prompt-secrets)\b|"
                         r"\bharness\b(?![-/\w.])", re.I)


ARCHIVERS = {"tar", "bsdtar", "gtar", "zip", "7z", "7za"}


def _check_archive_upload(cmd):
    """Whole command: an archive of the project (tar / zip / 7z of the root or a folder above it,
    `git archive`) together with a network program that sends a body: ask (egress_guard)."""
    if not any(p in cmd for p in ARCHIVERS | {"archive"}):
        return None
    parsed = []
    for segment in split_commands(cmd):
        argv = _strip_prefixes(_tokenize(segment))
        if argv:
            parsed.append((os.path.basename(argv[0]), argv))
    what = None
    cwd = CTX["cwd"] or CTX["root"]
    for prog, argv in parsed:
        if prog == "git" and "archive" in argv[1:4]:
            what = "git archive"
        elif prog in ARCHIVERS:
            for a in argv[1:]:
                if a.startswith("-") or a == "-":
                    continue
                texts, unresolved = _expand_word(a)
                absp = _pp_abs(texts[0], cwd) if texts and not unresolved else None
                if absp and profile._under(CTX["root"], absp, False):
                    what = "%s %s" % (prog, a)
        if what:
            break
    if not what:
        return None
    for prog, argv in parsed:
        if prog not in NET_PROGS:
            continue
        sends = prog in STDIN_PROGS or _upload_files(prog, argv[1:]) or \
            (prog == "curl" and _parse_curl(argv[1:])[0]) or (prog == "wget" and _parse_wget(argv[1:])[0])
        if sends:
            return Decision("ask", ASK_ARCHIVE_UPLOAD.format(what=io.clean(what, 60), prog=prog), False,
                            "egress_guard", rule="archive-upload")
    return None


# --------------------------------------------------------------------------------------------
# Inline interpreter code (python -c, node -e, ruby -e, perl -e, php -r, a heredoc fed to one)
# and scripts fed on stdin to a shell
# --------------------------------------------------------------------------------------------

STR_LIT = r"""(?<![A-Za-z0-9_$])(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")"""
STR_RE = re.compile(STR_LIT)
RUN_HEADS = {
    "py": re.compile(r"\bsubprocess\s*\.\s*(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)"
                     r"\s*\(|\bos\s*\.\s*(?:system|popen)\s*\("),
    "js": re.compile(r"(?:\.\s*|(?<![\w.$]))(?:execSync|exec|execFileSync|execFile|spawnSync|spawn)\s*\("),
    "rb": re.compile(r"(?:\bKernel\s*\.\s*|(?<![\w.$]))(?:system|exec|spawn)\b\s*\(?"),
    "pl": re.compile(r"(?<![\w$>])(?:system|exec)\b\s*\(?"),
    "php": re.compile(r"(?<![\w>$])(?:shell_exec|exec|system|passthru)\s*\("),
}
RUN_CAPS = {
    "py": re.compile(r"\bsubprocess\b|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*|fork\w*)|"
                     r"\bpty\b|\bcommands\s*\.|__import__|\bimportlib\b|(?<![\w.])(?:exec|eval|compile|system|"
                     r"popen)\s*\(|\bctypes\b"),
    "js": re.compile(r"\bprocess\s*\.\s*(?:binding|dlopen)|\bDeno\s*\.\s*(?:run|Command)\b|\bBun\s*\.\s*"
                     r"(?:spawn|spawnSync|\$)|(?<![\w.])eval\s*\(|\bFunction\s*\(|\bvm\s*\.\s*run|"
                     r"\brequire\s*\(\s*(?!['\"][^'\"]+['\"]\s*\))|\bimport\s*\(\s*(?!['\"][^'\"]+['\"]\s*\))"),
    "rb": re.compile(r"(?<![\w.$])(?:system|exec|spawn|eval|syscall)\b|`|%x|\bIO\s*\.\s*popen|\bOpen3\b|"
                     r"\bProcess\s*\.\s*spawn|\bKernel\s*\."),
    "pl": re.compile(r"(?<![\w$>])(?:system|exec|eval)\b|`|\bqx\b|\|\s*['\"]|['\"]\s*-?\|"),
    "php": re.compile(r"\b(?:shell_exec|exec|system|passthru|proc_open|popen|pcntl_exec|eval)\s*\(|`"),
}
JS_CHILD = re.compile(r"\bchild_process\b")
JS_CHILD_CAPS = re.compile(r"\bchild_process\b|\b(?:execSync|execFileSync|spawnSync|execFile|spawn|fork|exec)\b")
JS_CHILD_REQUIRE = re.compile(r"\brequire\s*\(\s*['\"](?:node:)?child_process['\"]\s*\)|"
                              r"\bfrom\s*['\"](?:node:)?child_process['\"]")
PY_PLAIN_IMPORT = re.compile(r"(?m)(?:^|(?<=;))\s*import\s+[\w.]+(?:\s*,\s*[\w.]+)*\s*(?=;|$)")
INLINE_NET = re.compile(r"\burllib\d?\b|\burlopen\b|\brequests\s*\.|\bhttp\.client\b|\bhttplib\b|\bhttpx\b|"
                        r"\baiohttp\b|\bsocket\b|\bsmtplib\b|\bftplib\b|\btelnetlib\b|\bparamiko\b|\bwebsocket|"
                        r"\bxmlrpc|(?<![\w.])fetch\s*\(|\bXMLHttpRequest\b|\baxios\b|"
                        r"['\"](?:node:)?(?:https?|net|tls|dgram|http2)['\"]|\bWebSocket\b|\bundici\b|"
                        r"\bDeno\s*\.\s*connect|\bBun\s*\.\s*connect|\bNet::|\bopen-uri\b|\bURI\s*\.\s*open|"
                        r"\bTCPSocket\b|\bLWP\b|\bHTTP::Tiny\b|\bIO::Socket\b|\bcurl_exec\b|\bfsockopen\b|"
                        r"file_get_contents\s*\(\s*['\"](?:https?|ftp):")


def _lang(prog):
    if PY_RE.match(prog):
        return "py"
    if prog in ("node", "nodejs", "deno", "bun"):
        return "js"
    return {"ruby": "rb", "perl": "pl", "php": "php"}.get(prog)


def _str_value(tok, lang):
    """The text of a string literal, or None when the language interpolates into it."""
    body = tok[1:-1]
    if tok[0] == '"' and ((lang in ("pl", "php") and re.search(r"[$@]", body)) or (lang == "rb" and "#{" in body)):
        return None
    import ast
    try:
        value = ast.literal_eval(tok)
        return value if isinstance(value, str) else None
    except (ValueError, SyntaxError):
        return body


def _literal_args(code, i, lang):
    """([words], end, as_argv) for literal call arguments at code[i:]: a string (a shell line),
    strings separated by commas or a `[...]` list (an argv), or a string then a list (node's
    `execFileSync('git', [...])`). None when the first argument is not literal."""
    def ws(j):
        while j < len(code) and code[j] in " \t":
            j += 1
        return j

    def lst(j):
        words, j = [], ws(j + 1)
        while j < len(code) and code[j] != "]":
            m = STR_RE.match(code, j)
            v = m and _str_value(m.group(0), lang)
            if v is None:
                return None, j
            words.append(v)
            j = ws(m.end())
            if j < len(code) and code[j] == ",":
                j = ws(j + 1)
        return (words, j + 1) if j < len(code) else (None, j)

    j = ws(i)
    if code[j:j + 1] == "[":
        words, end = lst(j)
        return (words, end, True) if words else None
    m = STR_RE.match(code, j)
    first = m and _str_value(m.group(0), lang)
    if first is None:
        return None
    words, end = [first], m.end()
    while True:
        k = ws(end)
        if code[k:k + 1] != ",":
            break
        k = ws(k + 1)
        if code[k:k + 1] == "[":
            more, e2 = lst(k)
            if more is None:
                return None
            return words + more, e2, True
        m2 = STR_RE.match(code, k)
        v = m2 and _str_value(m2.group(0), lang)
        if v is None or lang in ("py", "js"):
            break                     # `subprocess.run('x', shell=True)`: one shell line
        words.append(v)
        end = m2.end()
    k = ws(end)
    if k < len(code) and code[k] not in ",);\n}":
        return None                   # `run(['git'] + more)`: built at run time
    return words, end, len(words) > 1


def _inline_runs(code, lang):
    """([shell command line], rest): the commands the code runs with literal arguments, and the
    code with those calls (and plain imports) blanked, so what is left shows any other run."""
    cmds, spans = [], []
    rx = RUN_HEADS.get(lang)
    for m in rx.finditer(code) if rx else ():
        got = _literal_args(code, m.end(), lang)
        if not got:
            continue
        words, end, as_argv = got
        cmds.append(_quote_argv(words) if as_argv else words[0])
        start = m.start()
        if code[start] == ".":       # `cp.execSync(...)`: the receiver goes with the call
            start = len(code[:start].rstrip()) - len(re.search(r"[\w$]*$", code[:start].rstrip()).group(0))
        spans.append((start, end))
    if lang in ("rb", "pl", "php"):
        for m in re.finditer(r"`([^`$@#]*)`", code):
            cmds.append(m.group(1))
            spans.append(m.span())
    rest = list(code)
    for a, b in spans:
        rest[a:b] = " " * (b - a)
    rest = "".join(rest)
    if lang == "py":
        rest = PY_PLAIN_IMPORT.sub(" ", rest)
    if lang == "js":
        rest = JS_CHILD_REQUIRE.sub(" ", rest)
    return cmds, rest


def _check_inline(prog, code, depth):
    """[findings] for an interpreter's inline code: each command it runs with literal arguments is
    judged like a shell command; a run the guard cannot read asks (hard_stops); a network call
    asks (egress_guard)."""
    lang = _lang(prog)
    if not lang or not code.strip():
        return []
    if lang == "py" and _loads_owner_apply(code):           # #75: the owner-apply library, loaded
        return [Decision("deny", DENY_OWNER_APPLY_CODE, False, None, rule="owner-apply")]
    cmds, rest = _inline_runs(code, lang)
    found = [r for r in (_find(c, depth + 1) for c in cmds[:8]) if r]
    runs = RUN_CAPS[lang].search(rest)
    if lang == "js" and JS_CHILD.search(code) and not runs:
        # the module bound to a name: any use of that name other than a call read above
        names = [b.group(1) for b in (re.search(r"([\w$]+)\s*=\s*$", code[:m.start()])
                                      for m in JS_CHILD_REQUIRE.finditer(code)) if b]
        runs = JS_CHILD_CAPS.search(rest) or any(len(re.findall(r"(?<![\w$.])%s\b" % re.escape(n), rest)) > 1
                                                 for n in names)
    if runs:
        found.append(Decision("ask", ASK_INLINE_RUN.format(prog=prog), False, "hard_stops", rule="inline-run"))
    if INLINE_NET.search(code):
        found += _inline_destinations(prog, code)
        found.append(Decision("ask", ASK_INLINE_NET.format(prog=prog), False, "egress_guard", rule="inline-network"))
    return found


INLINE_URL = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?[^\s'\"`<>(){}\[\],;\\]*")
INLINE_WRITE = re.compile(r"\bmethod\s*[:=]\s*['\"]?(?:POST|PUT|PATCH|DELETE)\b|"
                          r"\b(?:requests|httpx|session|client|axios|http|s|r)\s*\.\s*(?:post|put|patch|delete)\s*\(|"
                          r"\bdata\s*=|\bjson\s*=|\bbody\s*:|\burlopen\s*\(\s*[^\s,()]+\s*,|"
                          r"\.request\s*\(\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]|-X\s*(?:POST|PUT|PATCH|DELETE)\b",
                          re.I)
INLINE_SMTP_SEND = re.compile(r"\.(?:sendmail|send_message|sendMail)\s*\(")


def _inline_destinations(prog, code):
    """R1 follow-up: inline code that opens a network connection keeps the destructive decision of
    the request it spells out: a literal URL of a payment API (money) or a send API (real-send),
    whatever the method; a literal URL of a guards.prodHosts host with a write in the code
    (prod-write); an SMTP or mailer send call (real-send). [Decision]."""
    found = []
    write = INLINE_WRITE.search(code)
    for url in INLINE_URL.findall(code)[:16]:
        host = _host_of(url)
        money, send = _money_host(host), _send_host(host)
        if money:
            found.append(Decision("ask", ASK_MONEY.format(what="this %s inline script's request to %s" % (prog, money)),
                                  False, "hard_stops", rule="money"))
        elif send or ((host == "slack.com" or host.endswith(".slack.com")) and SLACK_POST_RE.match(_url_path(url))):
            found.append(Decision("ask", ASK_SEND.format(what="this %s inline script's request to %s"
                                                         % (prog, send or "Slack chat.postMessage")),
                                  False, "hard_stops", rule="real-send"))
        elif write and _prod_host(host):
            found.append(Decision("ask", ASK_PROD_WRITE.format(prog="%s inline script" % prog, what=write.group(0).strip(),
                                                               host=_prod_host(host)),
                                  False, "egress_guard", rule="prod-write"))
    if INLINE_SMTP_SEND.search(code) and re.search(r"\bsmtplib\b|\bnodemailer\b|\bNet::SMTP\b|\bmail\(", code):
        found.append(Decision("ask", ASK_SEND.format(what="this %s inline script's mail send" % prog), False,
                              "hard_stops", rule="real-send"))
    return found


def _heredoc_text(cmd, segment):
    """(body, literal) of the first heredoc of `segment` in cmd; literal is False when the shell
    expands it (an unquoted delimiter and a `$` or backtick in the body). None when not found."""
    idx = cmd.find(segment)
    m = re.search(r"<<(?!<)(-?)", cmd[idx:]) if idx >= 0 else None
    if not m:
        return None
    raw, delim, j = _read_heredoc_word(cmd, idx + m.end())
    start = cmd.find("\n", j)
    if not delim or start < 0:
        return None
    lines = []
    for line in cmd[start + 1:].split("\n"):
        if (line.lstrip("\t") if m.group(1) else line) == delim:
            break
        lines.append(line)
    body = "\n".join(lines)
    quoted = any(c in raw for c in "'\"\\")
    return body, quoted or not re.search(r"[$`]", body)


def _literal_stdin(cmd, segs, k, segment):
    """(script, how): the literal script a stdin-fed shell or interpreter gets (a heredoc, a
    here-string, or `echo` / `printf` / a heredoc'd `cat` piped in), or (None, how) when it is built
    at run time."""
    here = [t for op, t in _redirects(segment) if op == "here"]
    if here:
        text = here[0]
        return (None, "a here-string with a variable") if ("$" in text or PLACEHOLDER in text) else (text, "")
    if "<<" in segment:
        got = _heredoc_text(cmd, segment)
        if got and got[1]:
            return got[0], ""
        return None, "a heredoc the shell expands"
    if k == 0:
        return None, "piped in"
    prev = segs[k - 1]
    argv = _strip_prefixes(_tokenize(prev))
    prog = os.path.basename(argv[0]) if argv else ""
    how = "piped from `%s`" % io.clean(prog or "?", 30)
    kind = _decoder(argv)
    if kind:
        return _decoded_stdin(cmd, segs, k - 1, prev, argv, kind)
    if not argv or PLACEHOLDER in prev or "$" in prev:
        return None, how
    if prog == "echo":
        args = argv[1:]
        while args and re.match(r"^-[neE]+$", args[0]):
            args = args[1:]
        return " ".join(args).replace("\\n", "\n"), ""
    if prog == "printf" and len(argv) == 2 and "%" not in argv[1]:
        return argv[1].replace("\\n", "\n"), ""
    if prog == "cat" and "<<" in prev and len(argv) == 1:
        got = _heredoc_text(cmd, prev)
        if got and got[1]:
            return got[0], ""
    return None, how


HIDDEN_HOW = "decoded by `%s` from %s"
STDIN_SHELLS = SHELLS | {"source", "."}
# a script body the guard cannot read although the shell expands it: a command substitution, or a
# variable as a program (`$CMD`, `${X} ...` at the start of a line or after ; & |)
HIDDEN_BODY = re.compile(r"\$\(|`|(?:^|[;&|\n(]\s*)(?:[A-Za-z_]\w*=\S*\s+)*\$\{?[A-Za-z_@*0-9]", re.M)


def _expanded_body(cmd, segment, how):
    """The text of a heredoc / here-string the shell expands (variables and all), or None."""
    if how == "a here-string with a variable":
        here = [t for op, t in _redirects(segment) if op == "here"]
        return here[0] if here else None
    idx = cmd.find(segment)
    m = re.search(r"<<(?!<)(-?)", cmd[idx:]) if idx >= 0 else None
    if not m:
        return None
    raw, delim, j = _read_heredoc_word(cmd, idx + m.end())
    start = cmd.find("\n", j)
    if not delim or start < 0:
        return None
    lines = []
    for line in cmd[start + 1:].split("\n"):
        if (line.lstrip("\t") if m.group(1) else line) == delim:
            break
        lines.append(line)
    return "\n".join(lines)


PROC_SUBST_RUN = re.compile(r"(?:^|[;&|(\s])(source|\.|bash|sh|zsh|dash|ksh|busybox\s+sh)\s+(?:-s\s+)?(?:<\s*)?<\(")


def _check_proc_subst(cmd):
    """R-a: `source <(...)`, `. <(...)`, `bash < <(...)`, `sh <(...)`: what the process substitution
    prints is run. A literal `echo` / `printf` is judged as the script; a program whose output
    the guard cannot know is a run-time script (stdin-script, as `curl ... | sh`); a `$`-built
    one is a hidden command."""
    if "<(" not in cmd:
        return None
    for m in PROC_SUBST_RUN.finditer(cmd):
        start = m.end()
        depth, i = 1, start
        while i < len(cmd) and depth:
            depth += {"(": 1, ")": -1}.get(cmd[i], 0)
            i += 1
        inner = cmd[start:i - 1] if not depth else None
        prog = m.group(1).split()[-1]
        if inner is None:
            return Decision("ask", ASK_HIDDEN_BLOB.format(prog=prog, how="an unclosed process substitution"), False,
                            "hard_stops", rule="hidden-command")
        argv = _strip_prefixes(_tokenize(inner)) if "|" not in inner and ";" not in inner else []
        if argv and os.path.basename(argv[0]) in ("echo", "printf") and "$" not in inner and "`" not in inner:
            args = argv[1:]
            while args and re.match(r"^-[neE]+$", args[0]):
                args = args[1:]
            script = " ".join(args).replace("\\n", "\n")
            found = _find(script, 1)
            if found:
                return found
            for f in _check_stdin_scripts(script, 1):
                n = _normalise(f, script)
                if n:
                    return n
            continue
        if "$" in inner or "`" in inner:
            return Decision("ask", ASK_HIDDEN_BLOB.replace("a blob decoded at run time", "a script built at run time")
                            .format(prog=prog, how="a process substitution"), False, "hard_stops", rule="hidden-command")
        return Decision("ask", ASK_STDIN_SCRIPT.format(prog=prog, how="a process substitution"), False, "hard_stops",
                        rule="stdin-script")
    return None
DECODE_MAX = 64 * 1024


def _decoder(argv):
    """"b64" / "hex" when argv decodes base64 (`base64 -d|-D|--decode`, `openssl base64 -d`,
    `openssl enc -d -base64|-a`) or hex (`xxd -r ...`), else None."""
    if not argv:
        return None
    prog, args = os.path.basename(argv[0]), argv[1:]
    flags = [a for a in args if a.startswith("-")]
    if prog in ("base64", "gbase64", "b64"):
        if any(a in ("--decode", "-D") or (not a.startswith("--") and "d" in a[1:]) for a in flags):
            return "b64"
    elif prog == "openssl" and args[:1] in (["base64"], ["enc"]) and "-d" in args:
        if args[0] == "base64" or any(a in ("-base64", "-a", "-A") for a in args):
            return "b64"
    elif prog == "xxd" and any(a == "-r" or (not a.startswith("--") and a.startswith("-r")) for a in flags):
        return "hex"
    return None


def _decoded_stdin(cmd, segs, j, seg, argv, kind):
    """(script, "") for a blob that `segs[j]` (a decoder) decodes from literal text in this command
    (an `echo` / `printf` / heredoc / here-string, or another decoder's literal output), else
    (None, HIDDEN_HOW ...): a hidden command the guard cannot read (R1: hidden-command)."""
    prog = os.path.basename(argv[0])
    args = argv[1:]
    if kind == "b64" and prog != "openssl":
        operands = [a for a in args if not a.startswith("-")]
        file_opt = any(a in ("-i", "--input") or a.startswith("--input=") for a in args)
    elif kind == "hex":
        operands = [a for a in args if not a.startswith("-") and a != "-"]
        if "-p" not in args and "-ps" not in args and "-plain" not in args and \
                not any(a.startswith("-r") and "p" in a[2:] for a in args):
            return None, HIDDEN_HOW % (prog, "a hex dump (not plain hex)")
        file_opt = False
    else:
        operands = []
        file_opt = any(a in ("-in",) for a in args)
    if operands or file_opt:
        return None, HIDDEN_HOW % (prog, "a file")
    if PLACEHOLDER in seg or "$" in seg.split("<<<", 1)[0]:
        return None, HIDDEN_HOW % (prog, "a value decided at run time")
    blob, _ = _literal_stdin(cmd, segs, j, seg)
    if blob is None or len(blob) > DECODE_MAX:
        return None, HIDDEN_HOW % (prog, "text decided at run time" if blob is None else "a blob over 64 KB")
    import base64
    import binascii
    data = re.sub(r"\s+", "", blob)
    try:
        raw = base64.b64decode(data, validate=True) if kind == "b64" else binascii.unhexlify(data)
        text = raw.decode("utf-8")
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return None, HIDDEN_HOW % (prog, "a blob that is not text")
    if "\x00" in text:
        return None, HIDDEN_HOW % (prog, "a blob that is not text")
    return text, ""


PATHISH = re.compile(r"/|(?<!\.)\.(?!\.)")      # a `/` or a lone `.` (not the `..` of a range)
HEREDOC_OP = re.compile(r"(?<![<])<<(?!<)(-?)")
RUN_SCRIPT_PROGS = SHELLS | {"source", "."}


def _heredocs(cmd):
    """[(segment start index, body, literal)] for every heredoc in cmd (literal: a quoted delimiter,
    or a body with no `$` or backtick)."""
    out = []
    for m in HEREDOC_OP.finditer(cmd):
        raw, delim, j = _read_heredoc_word(cmd, m.end())
        start = cmd.find("\n", j)
        if not delim or start < 0:
            continue
        lines = []
        for line in cmd[start + 1:].split("\n"):
            if (line.lstrip("\t") if m.group(1) else line) == delim:
                break
            lines.append(line)
        body = "\n".join(lines)
        out.append((m.start(), body, any(c in raw for c in "'\"\\") or not re.search(r"[$`]", body)))
    return out


def _check_heredocs(cmd):
    """Whole command: an unquoted heredoc's `$(...)` / backticks run commands (judged; one that
    holds another heredoc asks); a script written from a heredoc (`cat > f <<EOF`, `tee f <<EOF`)
    and run later in the same command (`sh f`, `./f`, `source f`, `python3 f`) is judged as that
    script (asks when the shell expands it)."""
    if "<<" not in cmd and not re.search(r"\b(?:echo|printf)\b[^|;&]*>", cmd):
        return []
    found = []
    docs = _heredocs(cmd) if "<<" in cmd else []
    for _, body, literal in docs:
        if literal or not re.search(r"\$\(|`", body):
            continue
        if "<<" in body:
            found.append(Decision("ask", ASK_HEREDOC.format(what="a heredoc runs a command that holds another heredoc"),
                                  False, "hard_stops", rule="heredoc-script"))
            continue
        found.append(_find('echo "%s"' % body.replace("\\", "\\\\").replace('"', '\\"'), 1))
    written, at = {}, 0
    cwd = CTX["cwd"] or CTX["root"]
    for segment in split_commands(cmd):
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        argv = _strip_prefixes(_tokenize(segment))
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        if prog in ("echo", "printf") and "$" not in segment and PLACEHOLDER not in segment:
            outs = [t for op, t in _redirects(segment) if op == "out"]
            if outs:
                words = [a for a in argv[1:] if not re.match(r"^-[neE]+$", a)]
                text = (words[0] if prog == "printf" and len(words) == 1 else " ".join(words)).replace("\\n", "\n")
                for t in outs:
                    written[os.path.normpath(os.path.join(cwd, t))] = (idx, text, True)
            continue
        if "<<" in segment:
            doc = next((d for d in docs if idx <= d[0] <= idx + len(segment)), None)
            targets = [t for op, t in _redirects(segment) if op == "out"] + (
                [a for a in argv[1:] if not a.startswith("-")] if prog == "tee" else [])
            for t in targets:
                if doc:
                    written[os.path.normpath(os.path.join(cwd, t))] = doc
            continue
        script = None
        if prog in RUN_SCRIPT_PROGS or INTERPRETERS.match(prog):
            script = next((a for a in argv[1:] if not a.startswith("-")), None)
        elif "/" in argv[0]:
            script = argv[0]
        doc = written.get(os.path.normpath(os.path.join(cwd, script))) if script else None
        if not doc:
            continue
        _, body, literal = doc
        if not literal:
            found.append(Decision("ask", ASK_HEREDOC.format(what="a script written from a heredoc the shell expands "
                                                                 "is run (`%s`)" % io.clean(script, 60)),
                                  False, "hard_stops", rule="heredoc-script"))
        elif INTERPRETERS.match(prog):
            found += _check_inline(prog, body, 1)
        else:
            found.append(_find(body, 1))
    return [f for f in found if f]


def _judge_script(script, depth):
    """[finding] for a shell script fed to a shell (decoded, literal or expanded): its commands, and
    the scripts it feeds to a shell in turn. Its text joins the command's text for the whole-command
    tests (an APPROVED line, a file written before it is read)."""
    saved = CTX.get("cmd") or ""
    CTX["cmd"] = saved + "\n" + script
    try:
        return [_find(script, 1)] + _check_stdin_scripts(script, depth + 1)
    finally:
        CTX["cmd"] = saved


def _check_stdin_scripts(cmd, depth=0):
    """Whole command: a shell or interpreter that runs a script from stdin. A literal script is
    judged (a shell's as commands, an interpreter's as inline code; a base64 / hex blob decoded
    from literal text is that literal script); one built at run time (`curl ... | sh`, a heredoc
    with `$VAR`) gives stdin-script (uncertain); a blob decoded from text the guard cannot read
    (a file, a variable, not text) gives hidden-command (R1: ask, deny from a subagent)."""
    if "|" not in cmd and "<<" not in cmd:
        return []
    if depth > 4:
        return [Decision("ask", ASK_HIDDEN_BLOB.format(prog="sh", how="nested more than 4 times"), False,
                         "hard_stops", rule="hidden-command")]
    segs = split_commands(cmd)
    found, at = [], 0
    here = CTX["cwd"] or CTX["root"]
    for k, segment in enumerate(segs):
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        raw, chdirs = _tokenize(segment), []
        argv = _strip_prefixes(raw, chdirs)
        if argv and os.path.basename(argv[0]) in ("cd", "pushd", "popd"):
            here = _script_cd(argv, here)
            continue
        if not argv or not _stdin_code(segment, argv, cmd, idx):
            continue
        prog = os.path.basename(argv[0])
        run_in = here
        for d in chdirs:
            run_in = _script_cd(["cd", d], run_in)
        CTX["owner_lib"] = _owner_lib_context(raw, run_in)      # the folder and PYTHONPATH of this script
        script, how = _literal_stdin(cmd, segs, k, segment)
        if script is None and prog in STDIN_SHELLS and how in ("a heredoc the shell expands",
                                                               "a here-string with a variable"):
            body = _expanded_body(cmd, segment, how)
            if body is None or HIDDEN_BODY.search(body):
                found.append(Decision("ask", ASK_HIDDEN_BLOB.replace("a blob decoded at run time", "a script the shell "
                                                                     "builds at run time").format(prog=prog, how=how),
                                      False, "hard_stops", rule="hidden-command"))
            else:
                found += _judge_script(body, depth)
            continue
        if script is None and how.startswith(HIDDEN_HOW.split("`")[0]):
            found.append(Decision("ask", ASK_HIDDEN_BLOB.format(prog=prog, how=how), False, "hard_stops",
                                  rule="hidden-command"))
        elif script is None:
            found.append(Decision("ask", ASK_STDIN_SCRIPT.format(prog=prog, how=how), False, "hard_stops",
                                  rule="stdin-script"))
        elif prog in STDIN_SHELLS:
            found += _judge_script(script, depth)
        else:
            found += _check_inline(prog, script, 1)
    return [f for f in found if f]


def _check_argv(argv, depth, reds=()):
    """All findings for one simple command (raw checker results or nested normalised tuples).
    `reds`: the segment's file redirects (_redirects). A command `env -C X` / `sudo -D X` runs in X:
    its words are judged a second time from X, as after `cd X` (the shell still opens the redirects
    in the cwd, so the first pass keeps them); every finding of both passes counts."""
    chdirs = []
    _strip_prefixes(argv, chdirs)
    found = _check_argv_at(argv, depth, reds)
    if chdirs:
        saved = {k: CTX.get(k) for k in ("cwd", "cwd_unknown", "oldpwd")}
        try:
            for d in chdirs:
                _note_cd([d], CTX["cwd"] or CTX["root"])
            found += _check_argv_at(argv, depth, ())
        finally:
            CTX.update(saved)
    return found


def _check_argv_at(argv, depth, reds):
    """_check_argv from the folder CTX["cwd"] names."""
    _record_assignments(argv)
    env_found = _check_guard_env(argv) or _check_git_env(argv)
    raw, argv = argv, _strip_prefixes(argv)
    cwd = CTX["cwd"] or CTX["root"]
    if not argv:   # a bare redirect (`> f`, `exec > f`, `A=1 > f`) still writes
        found = [env_found, _check_writes("", [""], reds, cwd)] + _check_protected("", [], reds, cwd)
        found += _check_protected_reads("", [], reds, cwd)
        return [f for f in found if f]
    CTX["owner_lib"] = _owner_lib_context(raw, cwd)
    found = [env_found, _check_hard_stops(argv), _check_plan_approval(argv), _check_owner_apply(argv),
             _check_record_verify(argv)]
    prog = os.path.basename(argv[0])
    found.append(_check_cli_stops(prog, argv[1:]))
    if "$" in argv[0]:
        found.append(_check_variable_program(argv, depth))
    if prog in ("cd", "pushd"):
        _note_cd(argv[1:], cwd)
    found.append(_check_writes(prog, argv, reds, cwd))
    found.append(_check_other_checkout(prog, argv[1:], reds, cwd))
    found += _check_protected(prog, argv, reds, cwd)
    found += _check_protected_reads(prog, argv, reds, cwd)
    found.append(_check_env_upload(prog, argv, reds, cwd))
    found.append(_check_wipe(prog, argv[1:], cwd))
    found.append(_check_home_secrets(prog, argv, reds, cwd))
    target = _runner_target(prog, argv[1:])
    if target:                       # what `npx|bunx|pnpm dlx <pkg> ...` runs (before its install ask)
        found.append(_find(_quote_argv(target), depth + 1))
    for inner in _runner_commands(prog, argv[1:]):     # xargs, parallel, find -exec, watch, uv run ...
        found.append(_find(_quote_argv(inner), depth + 1))
    if _switch_on_scripts() and prog in ("npm", "pnpm", "yarn", "bun"):
        for script in _package_scripts(prog, argv[1:], cwd):
            found.append(_find(script, depth + 1))
    found.append(_check_db_client(prog, argv, reds, cwd))
    if prog == "git":
        CTX["reds"] = reds
        found.append(_check_git(argv))
    elif prog == "gh":
        found.append(_check_gh(argv))
    elif prog in ("curl", "wget"):
        found.append(_check_egress(prog, argv[1:]))
    elif prog in HTTPIE_PROGS:
        found.append(_check_money_http(prog, argv[1:]))
        found.append(_check_send_http(prog, argv[1:]))
        found.append(_check_prod_write(prog, argv[1:]))
    elif prog in ("twilio", "sendmail") or prog in MAIL_PROGS:
        found.append(_check_send_cli(prog, argv[1:]))
    elif prog == "stripe":
        found.append(_check_stripe(argv[1:]))
    elif prog == "aws":
        found.append(_check_aws(argv[1:]))
    elif prog == "chmod":
        found.append(_check_chmod(argv[1:]))
    elif prog == "git-filter-repo":
        found.append(_check_git_history("filter-repo", argv[1:]))
    elif prog in ("kill", "pkill", "killall", "fuser", "xargs"):
        found.append(_check_kill(prog, argv[1:]))
    else:
        found.append(_check_install(prog, argv))
    if INTERPRETERS.match(prog):
        for code in _inline_code(argv):
            found += _check_inline(prog, code, depth)

    if prog == "npx" or (prog == "npm" and argv[1:2] in (["exec"], ["x"])):
        _, _, script = _runner_package(argv[1:] if prog == "npx" else argv[2:])
        if script:
            found.append(_find(script, depth + 1))
    elif prog == "eval":
        found.append(_find(" ".join(argv[1:]), depth + 1))
    elif prog in SHELLS:
        i = 1
        has_c = False
        while i < len(argv) and argv[i][:1] in ("-", "+"):
            t = argv[i]
            if t == "--":
                i += 1
                break
            if t in ("-o", "+o", "-O", "+O"):
                i += 2
                continue
            if not t.startswith("--") and "c" in t[1:]:
                has_c = True
            i += 1
        if has_c and i < len(argv):
            found.append(_find(argv[i], depth + 1))
    return [f for f in found if f]


def _note_cd(args, cwd):
    """Follow `cd` / `pushd` for the later segments. With protected paths, a folder the guard
    cannot spell out (`cd "$D"`, `cd -`) makes later relative write targets unknown."""
    args = [a for a in args if a not in ("-L", "-P", "-e", "-@", "--")]
    word = args[0] if args else "~"
    target = _abs(word, cwd) if word != "-" else (CTX.get("oldpwd") if not CTX["cwd_unknown"] else None)
    if target:
        CTX["oldpwd"], CTX["cwd"] = cwd, target
        return
    if word == "-" or not _pp_entries():
        if _pp_entries():
            CTX["cwd_unknown"] = True
        return
    texts, unresolved = _expand_word(word)
    if unresolved or len(texts) != 1:
        CTX["cwd_unknown"] = True
        return
    CTX["oldpwd"], CTX["cwd"] = cwd, os.path.realpath(os.path.join(cwd, texts[0]))


def _normalise(found, segment):
    """Checker result -> (decision, reason, offending segment, hatch, rule token) or None, switch
    applied."""
    if not found:
        return None
    if isinstance(found, tuple) and not isinstance(found, Decision):
        return found
    shown = segment.replace(PLACEHOLDER, "$(...)")
    if isinstance(found, Decision):
        builtin, reason, hatch, group = found.decision, found.reason, found.hatch, found.group
        rule = found.rule or "guard-bash"
        fams = found.family if isinstance(found.family, tuple) else (found.family,)
        fams = [f for f in fams + (RULE_FAMILY.get(rule),) if f]
        if any(_switch(f) == "off" for f in fams):
            return None                  # that group or rule switch is off
    else:
        builtin, reason, hatch, group = "deny", found, True, REASON_GROUPS.get(found)
        rule = REASON_RULES.get(found, "guard-bash")
    if not group:
        kept = _policy(builtin, rule)
        if kept == "deny" and builtin == "ask":
            reason, hatch = reason.rstrip() + SUBAGENT_DENY, False
        return (kept, reason, shown, hatch, rule) if kept else None
    level = io.level_decision(group, builtin)
    decision = _policy(level, rule)
    if decision is None:
        return None
    if decision == "ask":
        hatch = False
    if decision == "deny" and level == "ask":         # R1: a subagent's destructive ask
        reason, hatch = reason.rstrip() + SUBAGENT_DENY.rstrip(), False
    reason = reason.rstrip() + " (switch: %s)" % group
    return (decision, reason + (" " if hatch else ""), shown, hatch, rule)


def _policy(decision, rule):
    """R1 (hookio.policy_decision): the decision a finding keeps, or None for an uncertain rule, which
    leaves the call to Claude Code's permission flow (the auto-mode classifier). Applied to each
    finding before the first ask is chosen, so an uncertain ask never hides a destructive one. The
    first such rule is kept in CTX["uncertain"] for the stats log."""
    kept = io.policy_decision(decision, rule, CTX.get("subagent"))
    if kept is None and decision and not CTX.get("uncertain"):
        CTX["uncertain"] = rule
    return kept


def _find(cmd, depth):
    """(decision, reason, offending simple command, hatch) for cmd, or None. First deny wins,
    else the first ask."""
    if not cmd:
        return None
    if depth > MAX_DEPTH:
        CTX["too_deep"] = True
        return None
    first_ask = None
    at = 0
    segs = split_commands(cmd)
    for n, segment in enumerate(segs):
        _check_time()
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        before = cmd[:idx].rstrip() if idx > 0 else ""
        CTX["piped"] = before.endswith("|") and not before.endswith("||")
        saved, CTX["segment"] = CTX.get("segment"), segment
        saved_up, CTX["upstream"] = CTX.get("upstream"), (segs[n - 1] if CTX["piped"] and n else None)
        try:
            raws = _check_argv(_tokenize(segment), depth, _redirects(segment))
        finally:
            CTX["segment"], CTX["upstream"] = saved, saved_up
        for raw in raws:
            found = _normalise(raw, segment)
            if not found:
                continue
            if found[0] == "deny":
                return found
            if first_ask is None:
                first_ask = found
    return first_ask


ASK_PREFIX = "Needs your OK: "
BLOCKED_PREFIX = "Blocked by "


def evaluate(cmd, root=None, cwd=None, subagent=False):
    """(decision, reason, rule token) for a Bash command string (decision "deny" or "ask"), or
    None. `subagent`: the command comes from a subagent (hook input `agent_id`). An ask's reason
    starts with "Needs your OK: " (a deny reason that a switch turned into an ask loses its
    "Blocked by"); the rule token is a short stats-safe name of the rule that decided."""
    if root is not None or CTX["root"] is None:
        _set_context(root, cwd)
    elif cwd is not None:
        CTX["cwd"] = cwd
    CTX["subagent"] = bool(subagent)
    CTX["switches"] = {}
    CTX["too_deep"] = False
    CTX["timeout"] = False
    CTX["unparsed"] = []
    CTX["lit_words"], CTX["meta_words"] = set(), set()
    CTX["uncertain"] = None
    CTX["in_script"] = False
    CTX["cmd"] = cmd
    big = _too_big(cmd)
    if big:
        return _unread(ASK_TOO_BIG.format(what=big), "too-big")
    CTX["deadline"] = time.monotonic() + EVAL_SECONDS
    armed = _alarm_ok() and not signal.getitimer(signal.ITIMER_REAL)[0]
    old = signal.signal(signal.SIGALRM, _on_budget) if armed else None
    try:
        try:
            if armed:      # a backstop for one slow step (a regex, a glob) between the cooperative checks
                signal.setitimer(signal.ITIMER_REAL, EVAL_SECONDS)
            return _evaluate_judged(cmd)
        finally:
            if armed:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, old)
    except _OutOfTime:       # also an alarm that lands in the finally above, before it disarms
        if armed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
        return _unread(ASK_TOO_SLOW.format(n=EVAL_SECONDS), "time-budget")
    finally:
        CTX["deadline"] = None


def _unread(reason, rule):
    """A command the guard could not read (too big, out of time): ask; deny from a subagent, so
    padding a command cannot turn a subagent's deny into an ask."""
    if CTX.get("subagent"):
        return ("deny", reason, rule) if _policy("deny", rule) else None
    if _policy("ask", rule):
        return ("ask", ASK_PREFIX + reason, rule)
    word = _destructive_word(CTX.get("cmd") or "")
    if word:                 # R1: an unreadable command that names a destructive action still asks
        CTX["uncertain"] = None
        what = reason.split("(", 1)[-1].split(")", 1)[0]
        text = ASK_HIDDEN_BIG.format(what=what, word=io.clean(word, 40))
        if rule == "time-budget":    # out of time, not too big: say so
            text = text.replace("is too big for the guard to read (%s)" % what,
                                "ran out of time for the guard to read it (%s)" % what)
        return ("ask", ASK_PREFIX + text, "hidden-command")
    return None


# Words that name an R1 destructive action, looked for (case-insensitive, a bounded scan) in a
# command too big or too slow to read: a push or merge, history and reset, deploys and releases,
# destructive SQL, money and send APIs, the harness controls, secrets and approvals.
DESTRUCTIVE_WORDS = re.compile(
    r"\bgit\b[^\n;&|]{0,80}?\b(?:push|merge|reset|clean|filter-branch|filter-repo|rebase|update-ref|"
    r"branch\s+-[a-z]*D)\b|--force\b|\bpush\s+-[a-z]*f|\bgh\s+(?:pr\s+merge|release|api)\b|"
    r"\b(?:deploy|release|publish)\b|\bdb\s+(?:push|reset)\b|\bdrop\s+(?:table|database|schema)\b|"
    r"\btruncate\b|\bdelete\s+from\b|\bstripe\b|\btwilio\b|\bsendmail\b|\bsmtplib\b|"
    r"api\.(?:stripe|resend|sendgrid|mailgun|postmarkapp|paypal)\.|\.claude/|\.git/hooks|harness-profile|"
    r"switches(?:\.local)?\.json|record-verify|APPROVED|\.env\b|\bcli-grant|\brm\s+-[a-z]*[rf]", re.I)
# The actions (not the paths) of DESTRUCTIVE_WORDS: a program built at run time is a hidden command
# only when the command names one of these (a path such as `~/.claude/plugins/...` is no action).
BUILT_WORDS = re.compile(
    r"\bgit\b[^\n;&|]{0,80}?\b(?:push|merge|reset|clean|filter-branch|filter-repo|update-ref|"
    r"branch\s+-[a-z]*D)\b|--force\b|\bpush\s+-[a-z]*f|\bgh\s+(?:pr\s+merge|release|workflow)\b|"
    r"\b(?:deploy|publish)\b|\bdb\s+(?:push|reset)\b|\bdrop\s+(?:table|database|schema)\b|"
    r"\btruncate\s+table\b|\bdelete\s+from\b|\b(?:stripe|twilio|sendmail)\b|"
    r"api\.(?:stripe|resend|sendgrid|mailgun|postmarkapp|paypal)\.|record-verify|\bAPPROVED\b|"
    r"\brm\s+-[a-z]*[rf]|\b(?:flushall|dropDatabase)\b", re.I)
DESTRUCTIVE_SCAN_BYTES = 4 * 1024 * 1024


def _destructive_word(cmd):
    """The first R1 destructive word in a command the guard could not read, or None. Past
    DESTRUCTIVE_SCAN_BYTES the command is taken to hide one (a scan that long is a hook timeout)."""
    if len(cmd) > DESTRUCTIVE_SCAN_BYTES:
        return "a command over %d MB" % (DESTRUCTIVE_SCAN_BYTES // (1024 * 1024))
    m = DESTRUCTIVE_WORDS.search(cmd)
    return m.group(0) if m else None


def _evaluate_judged(cmd):
    """evaluate() after the size check, inside the time budget."""
    try:
        found = _judge(cmd)
    except RecursionError:
        CTX["too_deep"] = True
        found = None
    if not found or found[0] != "deny":
        extra = None
        unparsed = [seg for seg in CTX["unparsed"] if (seg.split() or [""])[0] not in READ_ONLY_PROGS | {"printf"}]
        if CTX["too_deep"] and _policy("ask", "too-deep"):       # R1: an uncertain one falls through
            extra = ("ask", ASK_TOO_DEEP.format(n=MAX_DEPTH), cmd, False, "too-deep")
        elif unparsed and not CTX["too_deep"]:
            extra = _normalise(Decision("ask", ASK_UNPARSED.format(seg=io.clean(unparsed[0], 80)), False,
                                        "hard_stops", rule="unparsed"), cmd)
        if not extra and CTX["broken"] and _broken_env_read(cmd):
            extra = _normalise(Decision("deny", DENY_BROKEN_ENV.format(why=io.clean(CTX["broken"], 160)),
                                        False, "hard_stops", rule="broken-profile"), cmd)
        elif not extra and CTX["broken"] and (CTX["timeout"] or not _safe_read_only(cmd)):
            extra = _normalise(Decision("ask", ASK_BROKEN.format(why=io.clean(CTX["broken"], 160)),
                                        False, "hard_stops", rule="broken-profile"), cmd)
        if extra and found is None:
            found = extra
    if not found:
        return None
    decision, reason, segment, hatch, rule = found
    if hatch:
        reason += ESCAPE_HATCH.format(cmd=segment)
    if decision == "ask":
        if reason.startswith(BLOCKED_PREFIX):
            reason = reason[len(BLOCKED_PREFIX):]
        reason = ASK_PREFIX + reason
    return (decision, reason, rule)


def _too_big(cmd):
    """A short reason when the command is over MAX_COMMAND_BYTES or MAX_SEGMENTS simple commands
    (read before any rule, so a huge command cannot outlast the hook's timeout), else None."""
    if len(cmd) > MAX_COMMAND_BYTES:
        return "%d characters, over %d" % (len(cmd), MAX_COMMAND_BYTES)
    if cmd.count(";") + cmd.count("&") + cmd.count("|") + cmd.count("\n") + cmd.count("(") > MAX_SEGMENTS:
        n = len(split_commands(cmd))
        if n > MAX_SEGMENTS:
            return "%d simple commands, over %d" % (n, MAX_SEGMENTS)
    return None


def _judge(cmd):
    """Per-segment findings, then the whole-command passes (SQL, env pipelines, inline scripts).
    A deny anywhere wins over an ask. A `cd` moves the cwd for the later segments of _find."""
    cwd = CTX["cwd"]
    CTX["assign"] = {}
    CTX["cwd_unknown"] = False
    CTX["oldpwd"] = None
    CTX["tmpvars"] = set()
    CTX["owner_lib"] = False
    walked = PWD_SUBST.sub("$PWD", cmd) if "pwd" in cmd else cmd     # `$(pwd)` is `$PWD`
    walked = _plain_text(walked)          # `$(echo a/b)` is `a/b`, $'..' is '..', `.e''nv` is `.env`
    if _pp_entries():
        CTX["tmpvars"] = set(MKTEMP_ASSIGN.findall(cmd))
        for segment in split_commands(walked):       # assignments anywhere in the command
            argv = _tokenize(segment)
            _record_assignments(argv)
            _record_here_reads(segment, argv)
    try:
        found = _find(walked, 0)
    finally:
        CTX["cwd"] = cwd
        CTX["cwd_unknown"] = False
        CTX["oldpwd"] = None
    if found and found[0] == "deny":
        return found
    progs = set()
    stdin_shell = False
    stdin_code = False
    at = 0
    for segment in split_commands(cmd):
        idx = cmd.find(segment, at)
        at = idx + len(segment) if idx >= 0 else at
        argv = _strip_prefixes(_tokenize(segment))
        if argv:
            progs.add(os.path.basename(argv[0]))
            stdin_code = stdin_code or _stdin_code(segment, argv, cmd, idx)
            if os.path.basename(argv[0]) in SHELLS and all(a.startswith("-") for a in argv[1:]) and not any(
                    not a.startswith("--") and "c" in a for a in argv[1:]):
                stdin_shell = True   # no -c and no script file: the script comes from stdin
    extras = [_check_built(cmd), _check_proc_subst(cmd), _check_record_verify_stdin(cmd, stdin_code),
              _check_raw_stops(cmd), _check_env_pipeline(cmd),
              _check_sql(cmd), _check_script_writes(cmd, progs),
              _check_protected_script(_plain_text(cmd) if "+" in cmd else cmd, progs, stdin_shell),
              _check_archive_upload(cmd)] + _check_stdin_scripts(cmd) + _check_heredocs(cmd)
    for extra in extras:
        _check_time()
        n = _normalise(extra, cmd)
        if not n:
            continue
        if n[0] == "deny":
            return n
        if found is None:
            found = n
    return found


# --------------------------------------------------------------------------------------------
# Switch scope (#82): the repos a command works in. Their switches (hookio.switch) and, when the
# only one is trusted, its profile judge the command (hookio.scope_root); a folder outside any
# repo, or one the guard cannot tell (`cd "$D"`, `cd -`, a folder that does not exist), counts as
# the session's. The statements are followed in order from the tool's cwd: each runs in the
# folder of the last top-level `cd` before it (a cd in a pipeline or background job is a
# subshell), a `git -C X` in X; the repo of a path word or redirect target that leaves that repo
# counts too (`cd B && rm -rf ../A/x` keeps A's guards; symlinks followed). A trusted repo's
# verdict is checked against the session's own controls and secrets (_keep_session_controls).
# A command with a subshell, substitution, brace group or heredoc is not followed: the tool's
# cwd and every folder it names count. `env -C X` / `sudo -D X` run in X, like `git -C X`. git's
# GIT_DIR / GIT_WORK_TREE / GIT_COMMON_DIR point git at another repo: a command that names one
# counts the session's repo and the repo a literal value names. A `source`, `.` or `eval` can cd
# or export one: it counts the session's repo, and so does every later statement.
# Over-counting only makes the switches stricter.
# --------------------------------------------------------------------------------------------

MAX_SCOPE_LOOKUPS = 32
MAX_SCOPE_BYTES = 64 * 1024
GIT_REPO_ENV = re.compile(r"(?<![A-Za-z0-9_])GIT_(?:DIR|WORK_TREE|COMMON_DIR)(?![A-Za-z0-9_])")
GIT_REPO_ASSIGN = re.compile(r"^GIT_(?:DIR|WORK_TREE|COMMON_DIR)=(.*)$", re.S)
SCOPE_RUNS_TEXT = ("source", ".", "eval")


def _scope_roots(cmd, session, cwd):
    """The repo roots `cmd` works in (see above); the session's alone for a command too long to
    follow before evaluate()'s own size and time checks."""
    if len(cmd) > MAX_SCOPE_BYTES:
        return [session]
    try:
        return _scope_walk(cmd, session, cwd)
    except Exception as exc:          # never let the scope pass break the guard: the session only
        _record_once("guard-bash:scope", exc)
        return [session]


def _scope_walk(cmd, session, cwd):
    session_top = io.repo_top(session) or session
    tops = {}

    def top(folder):
        if folder not in tops:
            t = io.repo_top(folder) if folder else None
            tops[folder] = session if (t is None or t == session_top) else t
        return tops[folder]

    def runtime(word):
        return not word or "$" in word or PLACEHOLDER in word or "`" in word or any(c in word for c in "*?[")

    def folder(base, word):
        """The existing folder `word` names from `base` (one the shell can enter), else None."""
        if base is None or runtime(word):
            return None
        path = os.path.normpath(os.path.join(base, os.path.expanduser(word)))
        return path if os.path.isdir(path) and os.access(path, os.X_OK) else None

    stmts = _top_statements(cmd)
    if stmts is None:
        # a subshell, substitution, brace group or heredoc: the guard does not follow which folder
        # each part runs in, so every folder the command names counts, and so does the tool's cwd
        units, roots = [(seg, False) for seg in split_commands(cmd)[:MAX_SEGMENTS]], [top(cwd)]
    else:
        units, roots = [(text, before in ("|", "|&") or after in ("|", "|&", "&"))
                        for text, before, after in stmts[:MAX_SEGMENTS]], []
    if GIT_REPO_ENV.search(cmd):                     # git pointed at a repo by name (security review 1)
        roots.append(session)
    here, lookups = cwd, 0
    for text, subshell in units:
        raw, chdirs = _tokenize(text), []
        argv = _strip_prefixes(raw, chdirs)
        for tok in raw:                              # GIT_DIR=X as a prefix, an env or export word
            m = GIT_REPO_ASSIGN.match(tok)
            path = os.path.normpath(os.path.join(here, os.path.expanduser(m.group(1)))) \
                if m and here and not runtime(m.group(1)) else None
            if path and os.path.exists(path):
                roots.append(top(path))
        if not argv:
            continue
        prog = os.path.basename(argv[0])
        if prog in SCOPE_RUNS_TEXT:                  # a sourced file or eval'd text can cd or export
            roots.append(session)
            if not subshell:
                here = None
            continue
        if prog in ("cd", "pushd", "popd"):
            args = [a for a in argv[1:] if a not in ("-L", "-P", "-e", "-@", "--")]
            target = None if prog == "popd" or (args[:1] == ["-"]) else folder(here, args[0] if args else "~")
            roots.append(top(target) if target else session)
            if not subshell:          # a cd in a pipeline or a background job runs in a subshell
                here = target
            continue
        git_c = []
        if prog == "git":
            i = 1
            while i < len(argv) and argv[i].startswith("-"):
                a = argv[i]
                if a == "-C" and i + 1 < len(argv):
                    git_c.append(argv[i + 1])
                    i += 2
                    continue
                if a.split("=", 1)[0] in ("--git-dir", "--work-tree"):
                    roots.append(session)            # a repo the guard does not follow
                i += 2 if a in ("-c", "--git-dir", "--work-tree", "--namespace", "--exec-path") else 1
        base = here
        for d in chdirs + git_c:                     # `env -C X`, `git -C X` run in X, not in the cwd
            base = folder(base, d)
        roots.append(top(base) if base else session)
        if base is None:
            continue
        repo = top(base)
        home = session_top if repo == session else repo
        for word in argv[1:] + [t for _, t in _redirects(text)]:
            for w in (word, word.split("=", 1)[1] if "=" in word else ""):
                if not w or runtime(w) or "://" in w or ("/" not in w and w != ".." and not w.startswith("~")):
                    continue
                path = os.path.normpath(os.path.join(base, os.path.expanduser(w)))
                if profile._under(path, home, False) and profile._under(os.path.realpath(path), home, False):
                    continue                         # in the repo the command already counts (symlinks followed)
                lookups += 1
                if lookups > MAX_SCOPE_LOOKUPS:
                    roots.append(session)
                    break
                t = io.repo_top(path)            # repo_top follows symlinks (realpath)
                if t is not None:
                    roots.append(session if t == session_top else t)
    return roots


def _keep_session_controls(command, root, cwd, subagent, result):
    """A command judged by a trusted repo's switches and profile (#82) is judged again by the
    session's own: a decision of a control or secret rule (the session's settings, switches,
    hooks, approvals, home secrets, env leaks) or a session protected path stays, whichever is
    stronger. The trusted repo's switches decide everything else (its hard stops, its pushes)."""
    io.set_switch_targets([])
    uncertain = CTX.get("uncertain")
    try:
        own = evaluate(command, root, cwd, subagent=subagent)
        pp = {_token(e.get("id")) for e in (CTX.get("pp") or []) if isinstance(e, dict)}
    finally:
        CTX["uncertain"] = uncertain
    kept = io.RULE_POLICY.get(own[2]) in ("control", "secret", "integrity") and own[2] != "git-write" \
        if own else False
    if not own or not (kept or own[2] in pp):
        return result
    if not result or (own[0] == "deny" and result[0] != "deny"):
        return own
    return result


def _safe_read_only(cmd):
    try:
        return _read_only(cmd)
    except RecursionError:
        return False


def main():
    _, data = io.read_input()
    if data is None:
        return
    if data.get("tool_name") not in (None, "Bash"):
        return
    tool_input = data.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str) or not command.strip():
        return
    root = io.project_root(data)
    io.set_switch_root(root)
    cwd = io.input_cwd(data, root)
    subagent = bool(io.s(data.get("agent_id")))
    io.set_switch_targets(_scope_roots(command, root, cwd))       # #82: the repos it works in
    scope = io.scope_root()
    result = evaluate(command, scope, cwd, subagent=subagent)
    if scope != root:
        result = _keep_session_controls(command, root, cwd, subagent, result)
    if result:
        io.pretool_decision(result[0], result[1])
        stats.record("hook_decision", root=root, hook="guard-bash", rule=result[2], decision=result[0])
    elif CTX.get("uncertain"):       # R1: an uncertain rule fired and left the call to Claude Code
        stats.record("hook_decision", root=root, hook="guard-bash", rule=CTX["uncertain"],
                     decision=io.UNCERTAIN_RECORD)

