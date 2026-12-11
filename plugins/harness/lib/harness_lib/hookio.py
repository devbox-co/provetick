"""Shared helpers for the harness plugin hooks and bin tools (stdlib only, Python 3.9).

    from harness_lib import hookio as io
    raw, data = io.read_input()            # data is a dict, or None when stdin is not a JSON object
    root = io.project_root(data)           # CLAUDE_PROJECT_DIR, else git toplevel of cwd, else cwd
    io.pretool_decision("deny", "reason")  # PreToolUse deny/ask: prints JSON, the caller then exits 0
    io.policy_decision("ask", "install")   # R1: None for an uncertain rule (no output, the classifier decides)
    io.block("reason")                     # Stop / SubagentStop block: prints JSON, the caller exits 0
    io.additional_context("note")          # PreToolUse note, no decision: prints JSON, caller exits 0

Contract (Claude Code hooks): JSON on stdin. A PreToolUse decision is exit 0 plus
{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny"|"ask",
"permissionDecisionReason": "..."}}. A Stop/SubagentStop block is exit 0 plus
{"decision": "block", "reason": "..."}. "No opinion" is exit 0 with no output. These hooks never
emit "allow" (that would skip the user's permission rules).

Reasons are chosen by the hook: never put file content, env values or secrets in them.
"""

import json
import os
import re
import subprocess
import sys
import time

CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
HOOK_CONTEXT = {}   # read_input() keeps hook_event_name and tool_name here; errors.record validates them


def read_input(stream=None, limit=4 * 1024 * 1024):
    """Return (raw text, dict or None)."""
    stream = stream or sys.stdin
    try:
        raw = stream.read(limit)
    except Exception:
        return "", None
    try:
        data = json.loads(raw)
    except Exception:
        return raw, None
    if isinstance(data, dict):
        # For crash reports (errors.record): the event and tool name only, never the input.
        HOOK_CONTEXT.clear()
        HOOK_CONTEXT.update(event=data.get("hook_event_name"), tool=data.get("tool_name"))
    return raw, data if isinstance(data, dict) else None


def s(value):
    """A string field, or '' for anything else."""
    return value if isinstance(value, str) else ""


def clean(text, limit=None):
    """Drop control characters (keeps newlines and tabs); optionally truncate."""
    text = CONTROL_RE.sub("", s(text))
    if limit is not None and len(text) > limit:
        text = text[: max(0, limit - 3)] + "..."
    return text


def run(argv, cwd=None, timeout=5.0, stdin_text=None, env=None):
    """Run argv; return (returncode, stdout, stderr). returncode is None on timeout or OSError."""
    try:
        proc = subprocess.run(
            argv, cwd=cwd, input=stdin_text if stdin_text is not None else "",
            capture_output=True, text=True, timeout=timeout, env=env,
            errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return None, "", "timeout"
    except OSError as exc:
        return None, "", str(exc)


def project_root(data=None):
    """CLAUDE_PROJECT_DIR, else the git toplevel of the input cwd (or os.getcwd()), else that cwd."""
    env_root = os.environ.get("CLAUDE_PROJECT_DIR", "")
    if env_root:
        return os.path.realpath(env_root)
    cwd = s((data or {}).get("cwd")) or os.getcwd()
    rc, out, _ = run(["git", "-C", cwd, "rev-parse", "--show-toplevel"], timeout=3)
    if rc == 0 and out.strip():
        return os.path.realpath(out.strip())
    return os.path.realpath(cwd)


PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def ticket_state_cli(root=None):
    """Path of the plugin's ticket-state tool (env HARNESS_TICKET_STATE overrides it, for tests)."""
    return os.environ.get("HARNESS_TICKET_STATE") or os.path.join(PLUGIN_ROOT, "bin", "ticket-state")


def input_cwd(data, root):
    cwd = s((data or {}).get("cwd"))
    return os.path.realpath(cwd) if cwd else root


def resolve(path, base):
    """Absolute, normalised, symlink-resolved path of `path` (relative paths join `base`)."""
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(base, path)
    return os.path.realpath(path)


def rel_to_root(abspath, root):
    """POSIX path of abspath relative to root, or None when it is outside root."""
    try:
        rel = os.path.relpath(abspath, root)
    except ValueError:
        return None
    if rel == os.curdir:
        return ""
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return None
    return rel.replace(os.sep, "/")


# --------------------------------------------------------------------------------------------
# Glob matching for .claude/doc-locations.json
#   Paths are POSIX and relative to the repo root (no leading "./").
#   "**" as a whole segment matches zero or more segments; "*" matches within one segment
#   (never "/"); "?" one character except "/"; "[...]" a character class. Case-sensitive.
#   Python's re backtracks: `a*a*a*...b` costs O(n^k) on a long name. So a run of `*` is one `*`,
#   repeated `**` segments are one, and a segment with more than MAX_STAR_RUNS `*`s keeps only its
#   text before the first and after the last `*` (a wider match, never a narrower one: a protected
#   path stays protected). profile.protected_paths rejects such a glob in a profile.
# --------------------------------------------------------------------------------------------

MAX_STAR_RUNS = 3


def star_runs(part):
    return len(re.findall(r"\*+", part))


def glob_to_regex(pattern):
    pattern = pattern.strip().lstrip("/")
    if pattern.startswith("./"):
        pattern = pattern[2:]
    parts = pattern.split("/")
    out = []
    for idx, part in enumerate(parts):
        last = idx == len(parts) - 1
        if part == "**":
            if idx and parts[idx - 1] == "**":      # `**/**` is `**`
                if last:
                    out[-1] = ".*"
                continue
            out.append(".*" if last else "(?:[^/]+/)*")
            continue
        part = re.sub(r"\*+", "*", part)
        if star_runs(part) > MAX_STAR_RUNS:
            part = part[:part.index("*")] + "*" + part[part.rindex("*") + 1:]
        seg = []
        i = 0
        while i < len(part):
            c = part[i]
            if c == "*":
                seg.append("[^/]*")
            elif c == "?":
                seg.append("[^/]")
            elif c == "[":
                j = part.find("]", i + 1)
                if j < 0:
                    seg.append(re.escape(c))
                else:
                    body = part[i + 1:j]
                    if body.startswith("!"):
                        body = "^" + body[1:]
                    seg.append("[" + body.replace("\\", "\\\\") + "]")
                    i = j
            else:
                seg.append(re.escape(c))
            i += 1
        out.append("".join(seg) + ("" if last else "/"))
    return re.compile("^" + "".join(out) + "$")


def glob_match(path, pattern):
    return bool(glob_to_regex(pattern).match(path))


# --------------------------------------------------------------------------------------------
# Switches: <project>/.claude/switches.json (tracked team defaults), then
# <project>/.claude/switches.local.json (gitignored, this machine only), key by key. In a git
# worktree the local file is not checked out, so the main checkout's copy is used (found through
# `git rev-parse --git-common-dir`). Values: on | off | ask | deny. "on" means the check's
# built-in decision; "ask"/"deny" replace it; "off" means no opinion.
# HARNESS_SWITCHES=defaults ignores the local file (tests set it). Plugin defaults come from
# DEFAULT_SWITCHES when no file sets a key. A broken file is skipped.
# --------------------------------------------------------------------------------------------

SWITCH_LEVELS = ("on", "off", "ask", "deny")

# Plugin defaults: guard the irreversible, not the routine (see README "Hard stops").
DEFAULT_SWITCHES = {
    "autonomy": "off",
    "ask_uncertain": "off",
    "git_write_prompts": "off",
    "git_destructive": "on",
    "hard_stops": "on",
    "install_guard": "on",
    "egress_guard": "on",
    "prompt_secrets": "on",
    "self_protect": "on",
    "secret_scan_writes": "on",
    "secret_scan_commits": "on",
    "docs_location": "on",
    "completion_gate": "on",
    "verifier_format": "on",
    "stats": "on",
    "auto_post_feedback": "on",
}

_ROOT_OVERRIDE = []
_TARGETS = []             # the repos one tool call works in (set_switch_targets); [] = the session only


def set_switch_root(root):
    """Pin the project root used for switch lookup (hooks call this once with project_root()).
    It also drops the targets an earlier call named (set_switch_targets)."""
    del _ROOT_OVERRIDE[:]
    _ROOT_OVERRIDE.append(root)
    del _TARGETS[:]


def _session_root():
    return _ROOT_OVERRIDE[0] if _ROOT_OVERRIDE else project_root()


def _claude_dir():
    return os.path.join(_session_root(), ".claude")


def main_checkout_file(rel, root=None):
    """Absolute path of `rel` in this checkout, or in the main checkout when this is a git
    worktree that lacks the (gitignored) file; None when neither has it."""
    root = root or (_ROOT_OVERRIDE[0] if _ROOT_OVERRIDE else project_root())
    path = os.path.join(root, rel)
    if os.path.isfile(path):
        return path
    rc, out, _ = run(["git", "-C", root, "rev-parse", "--path-format=absolute",
                      "--git-common-dir"], timeout=2)
    if rc == 0 and out.strip():
        main = os.path.join(os.path.dirname(out.strip()), rel)
        if os.path.isfile(main):
            return main
    return None


_LOCAL_SWITCHES = {}      # root -> its main checkout folder (one git call per root and process)
_SWITCH_DATA = {}         # (path, mtime, size) -> parsed switches file


def _switch_files(root=None):
    root = root or _session_root()
    files = [os.path.join(root, ".claude", "switches.json")]
    if os.environ.get("HARNESS_SWITCHES", "").strip().lower() != "defaults":
        rel = os.path.join(".claude", "switches.local.json")
        local = os.path.join(root, rel) if os.path.isfile(os.path.join(root, rel)) else None
        if local is None:
            if root not in _LOCAL_SWITCHES:      # a worktree: the main checkout's copy (git, once)
                rc, out, _ = run(["git", "-C", root, "rev-parse", "--path-format=absolute",
                                  "--git-common-dir"], timeout=2)
                _LOCAL_SWITCHES[root] = os.path.dirname(out.strip()) if rc == 0 and out.strip() else None
            main = _LOCAL_SWITCHES[root]
            local = os.path.join(main, rel) if main and os.path.isfile(os.path.join(main, rel)) else None
        if local:
            files.append(local)
    return files


# Group switches: one built-in guard family each, default on, turned off one at a time ("off" in
# .claude/switches.json or the personal switches.local.json; agents cannot write either file, see
# self_protect). They sit on top of the main switch (hard_stops, egress_guard): off here = no opinion
# for that family only. A profile hardStops / protectedPaths entry may name one of these (or its own
# name) in "switch". They are also in DEFAULT_SWITCHES (on), so stats.SWITCHES accepts a panel
# change of one and harness-doctor lists them; a rule's own switch name is read as "on" when unset.
GROUP_SWITCHES = {
    "prod_db": "Production database (writes to prodHosts, destructive SQL, database hosts)",
    "prod_remote": "Production servers (profile rules for ssh, remote docker, cloud CLIs)",
    "deploys": "Deploys (pushes and merges to main, releases to users)",
    "sends_money": "Real sends and money (email, SMS, chat, payments)",
    "secret_files": "Secret files (reading read-protected files)",
}
DEFAULT_SWITCHES.update((name, "on") for name in GROUP_SWITCHES)

# Decision policy (owner decision R1, 0.3.1). A hook "ask" always prompts, even in auto mode, so the
# built-in rules ask (main session) or deny (subagent) only for the destructive and control families.
# An UNCERTAIN rule (the guard could not read the command, or the action is usually routine) gives no
# decision instead: exit 0 with no output, which the hooks reference defines as "no decision to
# report, so the tool call continues through the normal permission flow" (in auto mode: the
# classifier, which can still block). Never "defer": that ends the turn and works only with `-p`.
#   "uncertain"       an ask becomes no decision, main session and subagent; a deny stays a deny.
#   "uncertain-main"  main session only: its ask or deny becomes no decision; a subagent keeps the
#                     0.3.0 decision (too-big / time-budget / git-stash deny, unparsed / too-deep ask).
#   "destructive", "control", "secret", "integrity"   keep the rule's decision; a subagent's ask
#                     on a destructive or control rule is a deny (R1: the destructive list is deny,
#                     not ask, for a subagent; git-write, an explicit opt-in to commit prompts, keeps ask).
# A rule not in this table (a profile hardStops / protectedPaths / cli stop id) keeps its decision:
# a profile entry is the project's explicit choice. The switch `ask_uncertain` (default off) set to
# anything but "off" brings back the 0.3.0 asks. Every built-in rule token is listed (a unit test
# checks the hook sources against this table).
RULE_POLICY = {
    # pushes, merges, deploys and releases (a push or delete of a main branch is push-main)
    "push-main": "destructive", "merge-main": "destructive", "gh-pr-merge": "destructive",
    "gh-api-write": "destructive", "push-variable-ref": "destructive", "push-wide": "destructive",
    "release": "destructive",
    # production writes and databases
    "prod-write": "destructive", "db-write": "destructive", "db-host": "destructive",
    "destructive-sql": "destructive",
    # real sends and money
    "real-send": "destructive", "money": "destructive",
    # history and work that cannot be undone (branch-main: reset, overwrite or -D of a main branch)
    "force-push": "destructive", "reset-hard": "destructive", "clean-force": "destructive",
    "discard-changes": "destructive", "history-rewrite": "destructive", "prune-now": "destructive",
    "branch-main": "destructive",
    # the project's own controls and the owner's approvals
    "self-protect": "control", "setup-write": "control", "hooks-path": "control",
    "plan-approval": "control", "ticket-approval": "control",
    "owner-apply": "control",               # #75: harness-propose apply is the person's own step
    "git-write": "control",                 # git_write_prompts: an explicit opt-in (default off)
    # a command the guard cannot read that may hide a destructive one: a blob decoded into a shell
    # the guard cannot decode, a command too big to read that names a destructive action
    "hidden-command": "destructive",
    # security review 0.3.1: home or disk wipes; deploy / release / infrastructure CLIs
    "home-wipe": "destructive", "deploy": "destructive",
    # security review 0.3.1: git settings that run a command (an `!` alias, fsmonitor, sshCommand,
    # a credential helper, a filter driver); HARNESS_* settings in a command; killing a guard
    "git-exec-config": "control", "guard-env": "control", "guard-kill": "control",
    # security review 0.3.1: built-in home secrets (~/.ssh keys, ~/.aws/credentials, ~/.netrc ...)
    "home-secret": "secret",
    # the guard itself cannot work: fail closed
    "record-verify": "integrity", "broken-profile": "integrity", "scan-unavailable": "integrity",
    # secrets: reads and leaks stay denied
    "env-upload": "secret", "egress-secret": "secret", "egress-env-value": "secret", "secret": "secret",
    "protected-script": "secret",           # guard-files: a written script names a read-protected file
    "brace-cap": "secret",                  # too many brace alternatives to check against protected paths
    # the guard could not read the command (main session only)
    "unparsed": "uncertain-main", "too-deep": "uncertain-main", "too-big": "uncertain-main",
    "time-budget": "uncertain-main", "git-stash": "uncertain-main",
    # routine work the classifier can judge (a feature branch delete; a main one is push-main / branch-main)
    "push-delete": "uncertain", "branch-force-delete": "uncertain",
    "protected-path-unresolved": "uncertain", "inline-run": "uncertain",
    "inline-network": "uncertain", "variable-command": "uncertain", "heredoc-script": "uncertain",
    "stdin-script": "uncertain", "git-run-config": "uncertain", "install": "uncertain",
    "kill-lookup": "uncertain", "chmod-world-writable": "uncertain", "patch-unread": "uncertain",
    "archive-upload": "uncertain",
}
UNCERTAIN_RECORD = "none-uncertain"      # stats hook_decision.decision for a rule that gave no decision


def policy_decision(decision, rule, subagent=False):
    """R1: the decision a built-in rule's finding keeps (`decision`), or None when the rule is
    uncertain and Claude Code's own permission flow (the auto-mode classifier) should decide."""
    kind = RULE_POLICY.get(rule)
    if subagent and decision == "ask" and kind in ("destructive", "control") and rule != "git-write":
        return "deny"
    if decision not in ("ask", "deny") or kind not in ("uncertain", "uncertain-main"):
        return decision
    if subagent and (kind == "uncertain-main" or decision == "deny"):
        return decision
    if decision == "deny" and kind != "uncertain-main":
        return decision
    if switch("ask_uncertain", default="off") != "off":
        return decision
    return None


def _switch_value(root, name, default=None, explicit=False):
    """Switch `name` as `root`'s files set it (local file, team file), else the default; with
    explicit=True, None when no file sets it."""
    value = None if explicit else (default if default is not None else DEFAULT_SWITCHES.get(name, "on"))
    for path in _switch_files(root):
        try:
            st = os.stat(path)
            key = (path, st.st_mtime_ns, st.st_size)
            if key not in _SWITCH_DATA:
                with open(path, encoding="utf-8") as fh:
                    _SWITCH_DATA[key] = json.load(fh)
            data = _SWITCH_DATA[key]
        except Exception:
            continue
        v = data.get(name) if isinstance(data, dict) else None
        if isinstance(v, str) and v.strip().lower() in SWITCH_LEVELS:
            value = v.strip().lower()
    return value


def switch(name, default=None):
    """The level of switch `name` (on/off/ask/deny): local file, team file, plugin default, read
    from the session's project; with targets named (set_switch_targets), from the repos the call
    works in, as the "Switch scope" section below says."""
    base = _switch_value(_session_root(), name, default)
    if not _TARGETS:
        return base
    session = _session_root()
    value = None
    for target in _TARGETS:
        if target == session:
            v = base
        elif trusted_repo(target):
            v = _switch_value(target, name, default)
        else:                  # an untrusted repo's value counts only where it is stricter
            v = stricter(name, base, _switch_value(target, name, explicit=True) or base)
        value = v if value is None else stricter(name, value, v)
    return value


# --------------------------------------------------------------------------------------------
# Switch scope (#82): a guard names the repos one tool call works in (the command's cwd, `cd X`,
# `git -C X`; the folder of the file a Write targets) with set_switch_targets. One trusted repo:
# its own switches (and, in the guard, its profile) replace the session's. A repo is trusted when
# its .claude/harness-profile.json is in its git HEAD and that profile, its switch files and their
# folder last changed (modified, or their inode changed: a backdated `touch -t`, a copy, a link, a
# switch file added or deleted counts as a change) before this Claude Code session started
# (session_start). Any other repo can only tighten: its value counts where it is stricter than
# the session's, so an agent that makes or edits a repo whose switches turn a guard off
# (`git init /tmp/x`, a switches file with hard_stops off) gets the session's guard there.
# Several repos (or the session's repo among them): the strictest value of all. A folder outside
# any repo counts as the session's.
# --------------------------------------------------------------------------------------------

SWITCH_ORDER = ("off", "ask", "on", "deny")     # loose to strict: "on" is the built-in ask or deny
INVERTED_SWITCHES = ("autonomy",)               # "on" is the loose value (a plan approval without asking)
SHELL_NAMES = ("sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "tcsh", "csh")
WRAPPER_SECONDS = 10      # an ancestor younger than this is a wrapper the hook runs under, not the session
_TRUST = {}               # root -> trusted_repo() (one answer per process)
_START = []               # [session_start()] once computed


def stricter(name, a, b):
    """The stricter of two levels of switch `name` (a when they are as strict)."""
    def rank(v):
        if name in INVERTED_SWITCHES:
            return 0 if v == "on" else 1
        return SWITCH_ORDER.index(v) if v in SWITCH_ORDER else len(SWITCH_ORDER)
    return b if rank(b) > rank(a) else a


def repo_top(path):
    """The folder at or above `path` that holds a `.git` (a folder, or a worktree's file), or None.
    No git call: a few stat calls per folder level."""
    if not path:
        return None
    p = os.path.realpath(path)
    while True:
        if os.path.lexists(os.path.join(p, ".git")):
            return p
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent


def set_switch_targets(roots):
    """Name the repos (each a repo_top, or the session root) this tool call works in. The session
    root alone, or none, is the same as not calling this."""
    session = _session_root()
    del _TARGETS[:]
    for r in roots:
        if r and r not in _TARGETS:
            _TARGETS.append(r)
    if _TARGETS == [session]:
        del _TARGETS[:]


def scope_root():
    """The root whose profile a guard judges this call by: the one trusted target repo, else the
    session's project root."""
    session = _session_root()
    if len(_TARGETS) == 1 and _TARGETS[0] != session and trusted_repo(_TARGETS[0]):
        return _TARGETS[0]
    return session


def _etime_seconds(text):
    """ps `etime` ([[dd-]hh:]mm:ss) in seconds, or None."""
    days, _, rest = text.strip().rpartition("-")
    try:
        parts = [int(p) for p in rest.split(":")]
        secs = int(days) * 86400 if days else 0
    except ValueError:
        return None
    if not 2 <= len(parts) <= 3:
        return None
    clock = 0
    for p in parts:
        clock = clock * 60 + p
    return secs + clock


def session_start():
    """When this Claude Code session started (epoch seconds), or None when it cannot be told: the
    start of the first process above this hook that is neither a shell nor a wrapper younger than
    WRAPPER_SECONDS (Claude Code runs hooks through a shell). One `ps` call per process. An agent
    cannot move this later: it cannot restart the process that runs its hooks."""
    if _START:
        return _START[0]
    value = None
    rc, out, _ = run(["ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "etime=", "-o", "comm="], timeout=3)
    if rc == 0:
        now = time.time()
        table = {}
        for line in out.splitlines():
            parts = line.split(None, 3)
            if len(parts) == 4 and parts[0].isdigit() and parts[1].isdigit():
                table[int(parts[0])] = (int(parts[1]), parts[2], parts[3].strip())
        pid, seen = os.getppid(), set()
        while pid > 1 and pid in table and pid not in seen:
            seen.add(pid)
            ppid, etime, comm = table[pid]
            age = _etime_seconds(etime)
            if age is None:
                break
            if os.path.basename(comm).lstrip("-") in SHELL_NAMES or age < WRAPPER_SECONDS:
                pid = ppid
                continue
            value = now - age - 1          # etime is whole seconds: count the start a second early
            break
    _START.append(value)
    return value


def _changed_at(path):
    """The latest of a file's modification and inode change times (the link and what it names)."""
    times = []
    for stat in (os.lstat, os.stat):
        st = stat(path)
        times += [st.st_mtime, st.st_ctime]
    return max(times)


def trusted_repo(root):
    """True when `root` (a repo_top) may set its own switch values (see the section comment)."""
    if root in _TRUST:
        return _TRUST[root]
    ok = False
    try:
        start = session_start()
        claude = os.path.join(root, ".claude")
        prof = os.path.join(claude, "harness-profile.json")
        if start is not None and os.path.isfile(prof) and not os.path.islink(claude):
            rc, _, _ = run(["git", "-C", root, "cat-file", "-e", "HEAD:.claude/harness-profile.json"], timeout=3)
            files = [prof] + [p for p in _switch_files(root) if os.path.lexists(p)]
            main = _LOCAL_SWITCHES.get(root)
            # the folders too: a switch file deleted, added or renamed changes its folder
            folders = {os.path.dirname(p) for p in files} | {claude} | (
                {os.path.join(main, ".claude")} if main and os.path.isdir(os.path.join(main, ".claude")) else set())
            ok = rc == 0 and all(_changed_at(p) < start for p in files + sorted(folders))
    except Exception:
        ok = False
    _TRUST[root] = ok
    return ok


def level_decision(name, builtin):
    """A check's decision under its switch: None when off, ask/deny when set, else builtin."""
    level = switch(name)
    if level == "off":
        return None
    if level in ("ask", "deny"):
        return level
    return builtin


def load_doc_locations(root):
    """Return the parsed doc-locations file (profile paths.docLocations, default
    .claude/doc-locations.json), or None when it is missing or invalid."""
    from harness_lib import profile as _profile
    rel = _profile.load(root).get("paths", {}).get("docLocations") or ".claude/doc-locations.json"
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    for key in ("allow_new_md", "frozen_ask"):
        if not isinstance(data.get(key, []), list):
            return None
    return data


# --------------------------------------------------------------------------------------------
# Transcripts (JSONL): the last assistant message's text
# --------------------------------------------------------------------------------------------

def _entry_text(entry):
    msg = entry.get("message")
    role = ""
    if isinstance(msg, dict):
        role = s(msg.get("role"))
    role = role or s(entry.get("role")) or s(entry.get("type"))
    if role != "assistant":
        return None
    content = msg.get("content") if isinstance(msg, dict) else entry.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        texts = [s(b.get("text")) for b in content
                 if isinstance(b, dict) and b.get("type") == "text" and s(b.get("text"))]
        return "\n".join(texts)
    return None


def last_assistant_text(path, max_bytes=2 * 1024 * 1024):
    """Text of the last assistant entry with text in a JSONL transcript, or None."""
    path = s(path)
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            blob = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    last = None
    for line in blob.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        text = _entry_text(entry)
        if text:
            last = text
    return last


# --------------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------------

def pretool_decision(decision, reason, context=""):
    """PreToolUse deny/ask; `context` (optional) also goes to Claude as additionalContext and to
    the user as a systemMessage."""
    if decision not in ("deny", "ask"):
        raise ValueError("refusing to emit %r" % decision)
    hso = {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
    }
    payload = {"hookSpecificOutput": hso}
    if context:
        hso["additionalContext"] = context
        payload["systemMessage"] = context
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def additional_context(text, system_message=True):
    """A non-blocking PreToolUse note: hookSpecificOutput.additionalContext for Claude (no
    permission decision, so the user's permission rules still apply), plus a systemMessage for
    the user unless system_message is False. Empty text: no output."""
    if not text:
        return
    payload = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": text}}
    if system_message:
        payload["systemMessage"] = text
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def block(reason):
    sys.stdout.write(json.dumps({"decision": "block", "reason": reason}) + "\n")
    sys.stdout.flush()


# --------------------------------------------------------------------------------------------
# Base64 runs in a text, decoded (the secret hooks scan the decoded text too, so a key written
# as `echo <base64> | base64 -d` is still seen). Only runs that decode to mostly printable UTF-8
# count: lockfile integrity hashes, image data and git ids decode to binary and are dropped.
# --------------------------------------------------------------------------------------------

B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,4096}={0,2}")
B64_MAX_RUNS = 200


def b64_decoded(text):
    """[decoded text] for the base64 (standard or URL-safe) runs of 16+ characters in `text` that
    decode to printable UTF-8 of 8+ characters; at most B64_MAX_RUNS runs are tried."""
    import base64
    import binascii
    out = []
    for n, m in enumerate(B64_RUN.finditer(text or "")):
        if n >= B64_MAX_RUNS:
            break
        run = m.group(0).rstrip("=")
        run += "=" * (-len(run) % 4)
        decode = base64.urlsafe_b64decode if ("-" in run or "_" in run) else base64.b64decode
        try:
            raw = decode(run)
            dec = raw.decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        shown = sum(1 for c in dec if c.isprintable() or c in "\n\r\t")
        if len(dec) >= 8 and shown >= 0.95 * len(dec) and dec not in out:
            out.append(dec)
    return out
