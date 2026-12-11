#!/usr/bin/env python3
"""harness PreToolUse hook (Edit|MultiEdit|Write|NotebookEdit, and Read|Grep|Glob): protect the
harness and the profile's protected paths, note docs.

Rules
    1. self_protect (ask): an edit to the project's harness controls asks the user first:
       .claude/settings*.json, .claude/switches*.json, .claude/harness-profile.json and
       .claude/hooks/**. These decide what the guards do, so a change needs a person. Names
       compare after NFKC + casefold (`.CLAUDE/`, a long s), and an existing file that IS a
       control (os.path.samefile) counts.
    2. docs_location (note only, never blocks): writing a NEW `.md` file whose path matches no
       `allow_new_md` glob of the doc-locations file (profile paths.docLocations, default
       .claude/doc-locations.json) adds a one-line note to Claude's context.
    3. docs_location (note only): an edit under a `frozen_ask` glob adds a one-line note that the
       path is frozen.
    4. self_protect (ask; deny when the hook input carries `agent_id`, i.e. from a subagent): an
       Edit/MultiEdit/Write to a Markdown file under the profile's paths.work that ADDS or CHANGES a
       plan-approval line (APPROVAL_RE, the regex bin/ticket-state's approved_items() reads). The
       edit is applied to the file's current text in memory and the sets of approval lines before
       and after are compared, so ordinary ticket edits (status, evidence) and removals get no
       opinion. Approvals are recorded only by `ticket-state approve <id> plan --user-quote` (and an
       owner's tier waiver by `approve <id> waive-<tier> --user-quote ... --reason ...`).
    5. hard_stops (the entry's decision, deny or ask): an edit whose target, as written or through
       realpath (symlinks), falls in a profile `guards.protectedPaths` glob (`~`, `$HOME`, `${HOME}`
       or absolute or root-relative; case-insensitive on macOS and Windows), or IS a protected
       folder. A glob relative to the project root also matches under any folder (`anywhere`,
       default true for relative globs: a sibling checkout's `.env`, the main checkout seen from a
       linked worktree); names in the entry's `except` list (default `*.example`, `*.sample`,
       `*.template`) stay free (profile.protected_paths).
       Checked first, for paths inside and outside the project. A malformed list asks on
       every edit (fail closed), and so does a wrong type under guards.* or mainBranches
       (profile.guard_errors; that key uses its default). Same rule as guard-bash rule 18.
    6. hard_stops, reads: for an entry with "read": true, Read (file_path), Grep (path, default the
       cwd) and Glob (path, or path + pattern when the pattern could name the protected path) get
       the entry's decision when the target IS the protected file or folder. A Grep or Glob of a
       folder above it (no path, the project root, ~/.config) counts only when a file the entry
       protects exists there and git does not ignore it (one `git check-ignore` call; outside a
       repo nothing is ignored): Grep honours .gitignore, so an absent or ignored file is not
       read. No other rule runs for these tools, and with no read-protected entry the hook
       returns at once. A broken profile (unreadable, a guards / mainBranches type error, a
       malformed protectedPaths list) could be hiding a read entry: a Read of a path under
       ~/.config, ~/.ssh, ~/.aws or ~/.gnupg or of a `.env*` template, and a Grep / Glob there or
       of a folder holding one, ask; a Read of an env file itself (`.env`, `.env.local`) is denied.
    7. self_protect (ask; deny from a subagent), security F5: a write to a Claude Code or harness
       control outside rule 1's list: ~/.claude/settings*.json, ~/.claude/plugins/** (installed
       plugin code, data and keys), the repo's git hooks folder (`.git/hooks`, a worktree's common
       hooks, core.hooksPath), $CLAUDE_PLUGIN_DATA/stats/consent.json, **/switches*.json and
       baselines/** (verify's main-branch baselines and their signing key), and
       a worktree's main checkout .claude/settings*.json / switches*.json
       (profile.self_protect_hit). Checked right after rule 5's deny.
    8. hard_stops (ask, or the switch level): a Write / Edit / MultiEdit / NotebookEdit whose new
       text names a read-protected path (any spelling; for a file, its name together with its
       folder's name; for a wildcard entry such as `.env*`, any path-like word it matches) is a
       script that could read it later. Docs (.md, .mdx, .markdown, .txt, .rst) are not scripts
       and get no opinion here (rule protected-script; a secret rule, R1 keeps its ask).
    Switch scope (#82, 0.3.2): a write is judged by the switches of the repo the file is in
    (hookio.set_switch_targets), and by that repo's profile when it is trusted (its profile is in
    its git HEAD and its controls predate the session); any other repo can only tighten a switch.
    Reads keep the session's profile and switches. See docs/GUARDRAILS.md.
    R1 (0.3.1): the time budget below is uncertain in the main session: no decision (Claude Code's
    permission flow decides) unless the switch ask_uncertain is on; a subagent keeps the ask. The
    stats log records it with decision "none-uncertain" (hookio.policy_decision).
    Start-up: harness_lib.stats is imported only when a decision is recorded.
    The notes go out through hookio.additional_context: PreToolUse
    `hookSpecificOutput.additionalContext` (no permission decision, so the user's permission
    rules still apply) plus a `systemMessage` for the user. When rule 1 asks and a note applies,
    both go in the same JSON object (hookio.pretool_decision(..., context=notes)).
    Paths may be absolute or relative (to the input cwd, else the project root). Paths outside
    the project root get no opinion. No doc-locations file: no notes.

Switches: self_protect (on = ask; deny = refuse; off = no opinion), docs_location (off = no
notes; any other level = notes), hard_stops (protected paths: on = the entry's decision; ask/deny
= that decision; off = no opinion).
Failure: errors.guarded(fail="closed"): a crash is logged to CLAUDE_PLUGIN_DATA/errors.jsonl and
the edit is asked. A decision that takes longer than EVAL_SECONDS (6 s, under the hook's 10 s
timeout, after which the hook would decide nothing) asks.
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_guard_decisions.py' -v
"""

import os
import re
import signal
import sys
import threading

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from harness_lib import hookio as io, errors, profile  # noqa: E402

WRITE_TOOLS = {"Edit", "MultiEdit", "Write", "NotebookEdit"}
READ_TOOLS = {"Read", "Grep", "Glob"}
PROTECTED = [".claude/settings*.json", ".claude/switches*.json", ".claude/harness-profile.json",
             ".claude/hooks/**", ".claude/consent.json", ".mcp.json", ".git/config", ".git/config.worktree"]

REASON_SELF = ("harness guard-files: `{rel}` controls the harness guards (settings, switches, "
               "profile, hooks or a check baseline). Confirm the user asked for this change. (switch: self_protect)")
NOTE_NEW_MD = ("harness docs note: `{rel}` would be a new Markdown file outside the allowed doc "
               "locations ({cfg} allow_new_md). Prefer updating an existing doc; reports go in chat.")
NOTE_FROZEN = "harness docs note: `{rel}` is in a frozen location ({cfg} frozen_ask); prefer current docs."
REASON_APPROVAL = ("harness guard-files: this edit adds or changes a plan approval line in ticket "
                   "`{rel}`. The approval is the owner's go and is recorded only with `ticket-state "
                   "approve <id> plan --user-quote \"...\"`. Confirm the owner said go. (switch: self_protect)")
DENY_APPROVAL = ("harness guard-files: a subagent cannot write a plan approval line into ticket `{rel}`; "
                 "the approval is the owner's go. Return to the main session.")
REASON_RECORD = ("harness guard-files: this edit changes a line of ticket `{rel}` that only ticket-state writes "
                 "(the `kind:` / `parent:` frontmatter, the create record, the scope history or a SCOPE "
                 "approval); the done gate reads them. Use `ticket-state set` / `create`. (switch: self_protect)")
DENY_RECORD = ("harness guard-files: a subagent cannot change the kind, parent, create record or scope history "
               "of ticket `{rel}`; only ticket-state writes them. Return to the main session.")
REASON_PROTECTED = ("harness protected path `{id}`: {reason} This edit writes `{path}` (protected: `{glob}`). "
                    "(switch: hard_stops)")
REASON_PROTECTED_READ = ("harness protected path `{id}`: {reason} This {tool} reads `{path}` (protected for reads "
                         "too: `{glob}`). (switch: hard_stops)")
REASON_PROTECTED_BROKEN = ("harness guard-files: harness profile is broken: fix .claude/harness-profile.json "
                           "({why}). Until then every edit asks. (switch: hard_stops)")
REASON_BROKEN_READ = ("harness guard-files: harness profile is broken: fix .claude/harness-profile.json ({why}). "
                      "Until then this {tool} of `{path}` asks: a broken profile could be hiding a "
                      "read-protected entry (`.env*` files and ~/.config). (switch: hard_stops)")
REASON_SCRIPT = ("harness protected path `{id}`: {reason} This {tool} writes `{rel}` with text that names "
                 "a protected file (`{glob}`), so the script could read it. Confirm the user asked for "
                 "this. (switch: hard_stops)")
REASON_SELF_HOME = ("harness guard-files: `{path}` is {what}, which controls Claude Code or the harness "
                    "outside the project. Confirm the user asked for this change. (switch: self_protect)")
DENY_SELF_PROJECT = ("harness guard-files: a subagent cannot edit `{rel}`; it controls the harness guards "
                     "(settings, switches, profile or hooks). Return to the main session.")
DENY_SELF_HOME = ("harness guard-files: a subagent cannot write `{path}` ({what}); it controls Claude Code "
                  "or the harness. Return to the main session.")
ENV_NAME = re.compile(r"^\.env", re.I if profile.CASE_FOLD else 0)
ENV_FILE = re.compile(r"^\.env(?:\.(?!(?:example|sample|template)$)[\w.-]+)?$", re.I if profile.CASE_FOLD else 0)
DOC_EXTS = (".md", ".mdx", ".markdown", ".txt", ".rst")
# Same regex as bin/ticket-state approved_items() (tests assert the two stay equal).
APPROVAL_RE = r"^- \S+ APPROVED ([A-Za-z0-9._-]+): user said \".+\"(?: — reason: .+)?$"


def target_path(tool, tool_input):
    if tool == "NotebookEdit":
        return io.s(tool_input.get("notebook_path")) or io.s(tool_input.get("file_path"))
    return io.s(tool_input.get("file_path"))


def _doc_notes(tool, rel, abspath, root):
    if io.switch("docs_location") == "off":
        return []
    config = io.load_doc_locations(root)
    if config is None:
        return []
    from harness_lib import profile
    cfg = profile.load(root).get("paths", {}).get("docLocations") or ".claude/doc-locations.json"
    allow = [g for g in config.get("allow_new_md", []) if isinstance(g, str)]
    frozen = [g for g in config.get("frozen_ask", []) if isinstance(g, str)]
    notes = []
    if tool == "Write" and rel.lower().endswith(".md") and not os.path.exists(abspath):
        if not any(io.glob_match(rel, g) for g in allow):
            notes.append(NOTE_NEW_MD.format(rel=rel, cfg=cfg))
    if any(io.glob_match(rel, g) for g in frozen):
        notes.append(NOTE_FROZEN.format(rel=rel, cfg=cfg))
    return notes


def _approval_lines(text):
    rx = re.compile(APPROVAL_RE)
    return {ln.rstrip("\r") for ln in (text or "").split("\n") if rx.match(ln.rstrip("\r"))}


# The lines bin/ticket-state's done gate reads to tell a container (a spec or map: its children carry
# the code) from a task: the frontmatter `kind:` and `parent:` lines, the create record, the scope
# history (`set scope_paths:`) and the owner's SCOPE approvals. Only ticket-state writes them.
RECORD_LOG_RE = re.compile(r"^- \S+ (?:created \(|set scope_paths: |SCOPE .* user said \")")
RECORD_FM_RE = re.compile(r"^(?:kind|parent):")


def _record_lines(text):
    lines = [ln.rstrip("\r") for ln in (text or "").split("\n")]
    out = set()
    if lines and lines[0] == "---":
        end = next((i for i, ln in enumerate(lines[1:], 1) if ln == "---"), 0)
        out |= {"fm " + ln.replace(" ", "") for ln in lines[1:end] if RECORD_FM_RE.match(ln)}
    return out | {ln for ln in lines if RECORD_LOG_RE.match(ln)}


def _apply_edit(tool, tool_input, before):
    """The file text after the edit (in memory), or None when it cannot be applied."""
    if tool == "Write":
        return io.s(tool_input.get("content"))
    edits = [tool_input] if tool == "Edit" else tool_input.get("edits")
    if not isinstance(edits, list):
        return None
    text = before
    for e in edits:
        if not isinstance(e, dict):
            return None
        old, new = io.s(e.get("old_string")), io.s(e.get("new_string"))
        if old == "":
            if text:
                return None
            text = new
            continue
        if old not in text:
            return None
        text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
    return text


def _approval_change(tool, tool_input, rel, abspath, root):
    """"approval" when the edit adds or changes an approval line in a ticket under paths.work,
    "record" when it changes a line the done gate reads (_record_lines), else False."""
    if tool not in ("Edit", "MultiEdit", "Write") or not rel.endswith(".md"):
        return False
    from harness_lib import profile
    work = (io.s(profile.load(root).get("paths", {}).get("work")) or "docs/work").strip("/")
    if not (rel + "/").startswith(work + "/"):
        return False
    try:
        with open(abspath, encoding="utf-8", errors="replace") as fh:
            before = fh.read()
    except OSError:
        before = ""
    after = _apply_edit(tool, tool_input, before)
    if after is None:
        return False
    if _record_lines(after) != _record_lines(before):      # added, changed or removed: the gate reads them
        return "record"
    return "approval" if _approval_lines(after) - _approval_lines(before) else False


def _switched_on(entry):
    """False when the entry names a switch that is off (switches.json / switches.local.json)."""
    return not entry.get("switch") or io.switch(entry["switch"]) != "off"


def _protected(raw_path, cwd, root, subagent=False):
    """(decision, reason, rule) for a target in guards.protectedPaths, or None."""
    entries, err = profile.protected_paths(profile.load(root), root)
    entries = [e for e in entries if e.get("write", True) and _switched_on(e)]
    err = profile.guard_errors(root) or err      # an unreadable profile could be hiding protected paths
    if err:
        decision = io.level_decision("hard_stops", "ask")
        return (decision, REASON_PROTECTED_BROKEN.format(why=io.clean(err, 120)), "broken-profile") if decision else None
    if not entries:
        return None
    text = profile.expand_home(raw_path)
    text = os.path.normpath(os.path.join(cwd, os.path.expanduser(text)))
    entry = profile.protected_hit(entries, text)
    if not entry:
        return None
    decision = io.level_decision("hard_stops", entry["subagentDecision"] if subagent else entry["decision"])
    if not decision:
        return None
    reason = REASON_PROTECTED.format(id=entry["id"], reason=entry["reason"].rstrip(".") + ".",
                                     path=io.clean(raw_path, 160), glob=io.clean(entry["glob"], 120))
    return decision, reason, entry["id"]


def _other_checkout(raw_path, target, root, tool, tool_input):
    """(decision, reason, [], rule) for a subagent's write outside the project into another git
    checkout (#70), or None: a worktree of the project's repo (`<repo>-wt/*`, `.claude/worktrees/*`,
    the main checkout) or a checkout of a different repo. The write itself gets no decision (R1:
    uncertain, the auto-mode classifier judges it); that checkout's harness controls
    (self_protect), a plan approval line in one of its tickets and the paths the project's
    protectedPaths name there are judged as in the project."""
    from harness_lib import checkouts
    top = checkouts.checkout_of(target)
    shown = io.clean(raw_path, 160)
    rel = checkouts.rel_in(target, top) if top else None
    if not rel:
        return None
    if profile.control_hit(rel, PROTECTED, profile.load(root)):
        if io.switch("self_protect") != "off":
            return "deny", DENY_SELF_PROJECT.format(rel=io.clean(rel, 160)), [], "self-protect"
        decision = io.level_decision("self_protect", "ask")
        return (decision, REASON_SELF.format(rel=io.clean(rel, 160)), [], "self-protect") if decision else None
    change = io.switch("self_protect") != "off" and _approval_change(tool, tool_input, rel, target, root)
    if change:
        return "deny", (DENY_RECORD if change == "record" else DENY_APPROVAL).format(rel=io.clean(rel, 160)), [], \
            "ticket-approval"
    entries, _ = profile.protected_paths(profile.load(root), root)
    entries = [e for e in entries if e.get("write", True) and _switched_on(e)]
    entry = profile.protected_hit(entries, os.path.join(root, rel)) if entries else None
    decision = io.level_decision("hard_stops", entry["subagentDecision"]) if entry else None
    if not decision:
        return None
    return decision, REASON_PROTECTED.format(id=entry["id"], reason=entry["reason"].rstrip(".") + ".", path=shown,
                                             glob=io.clean(entry["glob"], 120)), [], _rule_token(entry["id"])


def _self_protect_home(raw_path, cwd, root, data):
    """(decision, reason, [], rule) for a write to a harness control outside the project's own list
    (~/.claude/settings*.json, ~/.claude/plugins/**, the git hooks folder, the plugin data's stats
    consent and switches, the main checkout's settings/switches): ask, deny from a subagent."""
    target = os.path.normpath(os.path.join(cwd, os.path.expanduser(profile.expand_home(raw_path))))
    what = profile.self_protect_hit(root, target)
    if not what or io.switch("self_protect") == "off":
        return None
    shown = io.clean(raw_path, 160)
    if io.s(data.get("agent_id")):
        return "deny", DENY_SELF_HOME.format(path=shown, what=what), [], "self-protect"
    decision = io.level_decision("self_protect", "ask")
    return (decision, REASON_SELF_HOME.format(path=shown, what=what), [], "self-protect") if decision else None


def _new_text(tool, tool_input):
    if tool == "Write":
        return io.s(tool_input.get("content"))
    if tool == "Edit":
        return io.s(tool_input.get("new_string"))
    if tool == "MultiEdit":
        edits = tool_input.get("edits") if isinstance(tool_input.get("edits"), list) else []
        return "\n".join(io.s(e.get("new_string")) for e in edits if isinstance(e, dict))
    return io.s(tool_input.get("new_source"))


UNCERTAIN = []     # R1: the rule that gave no decision in this call (for the stats log), at most one


def _policy(decision, rule, data):
    """R1 (hookio.policy_decision): the decision kept, or None for an uncertain rule (Claude Code's
    permission flow decides; in auto mode the classifier). The rule is kept for the stats log."""
    kept = io.policy_decision(decision, rule, bool(io.s(data.get("agent_id"))))
    if kept is None and decision and not UNCERTAIN:
        UNCERTAIN.append(rule)
    return kept


def _script_names(tool, tool_input, raw_path, cwd, root, data=None):
    """(decision, reason, rule) when the written text names a read-protected file (a script that
    could read it later): ask, or the switch level (rule protected-script, a secret rule: R1 keeps
    it). Docs (.md, .txt, ...) are not scripts."""
    if raw_path.lower().endswith(DOC_EXTS):
        return None
    entries, _ = profile.protected_paths(profile.load(root), root)
    entries = [e for e in profile.read_protected(entries) if _switched_on(e)]
    if not entries:
        return None
    text = _new_text(tool, tool_input)
    entry = profile.script_mentions(entries, text, root) if text.strip() else None
    if not entry or io.switch("secret_files") == "off":
        return None
    decision = _policy(io.level_decision("hard_stops", "ask"), "protected-script", data or {})
    if not decision:
        return None
    return decision, REASON_SCRIPT.format(id=entry["id"], reason=entry["reason"].rstrip(".") + ".", tool=tool,
                                          rel=io.clean(raw_path, 160), glob=io.clean(entry["glob"], 120)), \
        "protected-script"


def decide(data):
    """(decision or None, reason or "", notes list), or None for no opinion."""
    result = decide_full(data)
    return result[:3] if result else None


def _broken_read(tool, tool_input, cwd, why):
    """A broken profile could be hiding a read-protected entry: a Read of a `.env*` file or of a path
    under ~/.config, or a Grep / Glob there (or of a folder that holds ~/.config), asks."""
    shown = io.s(tool_input.get("file_path" if tool == "Read" else "path")) or ("" if tool == "Read" else cwd)
    if not shown:
        return None
    target = os.path.normpath(os.path.join(cwd, os.path.expanduser(profile.expand_home(shown))))
    hit = False
    for name in (".config", ".ssh", ".aws", ".gnupg"):
        config = os.path.join(profile.home_dir(), name)
        hit = hit or profile._under(target, config, tree=tool != "Read") or \
            profile._under(os.path.realpath(target), os.path.realpath(config), tree=tool != "Read")
    if not hit and not ENV_NAME.match(os.path.basename(target)):
        return None
    # an env file itself (not .example / .sample / .template) is refused, the rest asks
    env = tool == "Read" and ENV_FILE.match(os.path.basename(target))
    decision = io.level_decision("hard_stops", "deny" if env else "ask")
    if not decision:
        return None
    return decision, REASON_BROKEN_READ.format(why=io.clean(why, 120), tool=tool, path=io.clean(shown, 160)), [], \
        "broken-profile"


REASON_HOME_SECRET = ("harness guard-files: `{path}` is {what}, a credential in the home folder; no tool reads "
                      "it ({tool}). Ask the user to run what needs it themselves.")


def _home_secret_read(tool, tool_input, data, root):
    """(deny, reason, [], "home-secret") for a Read / Grep / Glob of a built-in home secret
    (profile.home_secret_hit: a private ssh key, ~/.aws/credentials, ~/.netrc, ...), else None."""
    if tool == "Glob":               # names only, no contents
        return None
    shown = io.s(tool_input.get("file_path") if tool == "Read" else tool_input.get("path"))
    if not shown:
        return None
    cwd = io.input_cwd(data, root)
    target = os.path.normpath(os.path.join(cwd, os.path.expanduser(profile.expand_home(shown))))
    what = profile.home_secret_hit(target, tree=tool != "Read")
    if not what:
        return None
    return "deny", REASON_HOME_SECRET.format(path=io.clean(shown, 160), what=what, tool=tool), [], "home-secret"


def _protected_read(tool, tool_input, data):
    """(decision, reason, [], rule) for a Read / Grep / Glob of a read-protected path, or None."""
    root = io.project_root(data)
    secret = _home_secret_read(tool, tool_input, data, root)
    if secret:
        return secret
    entries, err = profile.protected_paths(profile.load(root), root)
    broken = profile.guard_errors(root) or err
    io.set_switch_root(root)
    entries = [e for e in profile.read_protected(entries) if _switched_on(e)]
    if not entries and not broken:
        return None
    cwd = io.input_cwd(data, root)
    if broken:
        return _broken_read(tool, tool_input, cwd, broken)

    def absolute(p):
        return os.path.normpath(os.path.join(cwd, os.path.expanduser(profile.expand_home(p))))

    entry, shown, folder = None, "", None
    if tool == "Read":
        shown = io.s(tool_input.get("file_path"))
        entry = profile.protected_hit(entries, absolute(shown)) if shown else None
    elif tool == "Grep":
        shown = io.s(tool_input.get("path")) or cwd
        target = absolute(shown)
        only = io.s(tool_input.get("glob"))
        if profile.GLOB_CHARS.search(shown):
            entry = profile.protected_glob_hit(entries, target, tree=True)
            folder = profile._literal_prefix(target)[0]
        else:
            entry = profile.protected_hit(entries, target)
            if not entry and only:
                # the Grep `glob` filter decides which files under the folder are read: a name it
                # could match. ripgrep's --glob overrides ignore rules, so an ignored file counts too.
                pattern = os.path.join(target, only if "/" in only else "**/" + only)
                entry = profile.protected_glob_hit(entries, pattern) or profile.protected_glob_hit(
                    entries, os.path.join(target, only))
                if entry and not profile.exposed(entry, target, root, ignored_too=True):
                    entry = None
            elif not entry:
                entry, folder = profile.protected_hit(entries, target, tree=True), target
            if not entry and io.rel_to_root(target, root) is None:
                entry = next((e for e in entries if profile.checkout_hit(e, target, root)), None)
                if not entry and not profile._under(root, target, False):
                    entry = next((e for e in entries if profile.found_below(e, target) is True), None)
    else:
        base = io.s(tool_input.get("path")) or cwd
        pattern = io.s(tool_input.get("pattern"))
        shown = os.path.join(base, pattern) if pattern else base
        entry = profile.protected_hit(entries, absolute(base))
        if not entry and pattern:
            entry = profile.protected_glob_hit(entries, absolute(shown))
            folder = profile._literal_prefix(absolute(shown))[0]
    if entry and folder and not profile.exposed(entry, folder, root):
        entry = None      # a search above it: the file is absent or gitignored
    if not entry or io.switch("secret_files") == "off":     # the group switch, read only on a hit
        return None
    decision = io.level_decision("hard_stops", entry["subagentDecision"] if io.s(data.get("agent_id"))
                                 else entry["decision"])
    if not decision:
        return None
    reason = REASON_PROTECTED_READ.format(id=entry["id"], reason=entry["reason"].rstrip(".") + ".", tool=tool,
                                          path=io.clean(shown, 160), glob=io.clean(entry["glob"], 120))
    return decision, reason, [], _rule_token(entry["id"])


def _write_scope(raw_path, cwd, session):
    """#82: the repo of the file a write targets names the switch scope (hookio.set_switch_targets:
    its own switches when it is trusted, else only where they are stricter than the session's);
    returns the root whose profile judges the write (that repo when trusted, else the session's).
    A file outside any repo counts as the session's. A symlink counts both repos: the one of its
    own folder and the one of the file it points to (0.3.2 security review 7)."""
    target = os.path.normpath(os.path.join(cwd, os.path.expanduser(profile.expand_home(raw_path))))
    session_top = io.repo_top(session) or session
    targets = []
    for folder in (os.path.dirname(target), os.path.dirname(os.path.realpath(target))):
        top = io.repo_top(folder)              # repo_top follows a symlinked folder (realpath)
        targets.append(session if top is None or top == session_top else top)
    io.set_switch_targets(targets)
    return io.scope_root()


def decide_full(data):
    """decide() plus the stats rule token: (decision or None, reason, notes, rule) or None."""
    tool = io.s(data.get("tool_name"))
    if tool in READ_TOOLS:
        tool_input = data.get("tool_input")
        return _protected_read(tool, tool_input, data) if isinstance(tool_input, dict) else None
    if tool not in WRITE_TOOLS:
        return None
    tool_input = data.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    raw_path = target_path(tool, tool_input)
    if not raw_path:
        return None
    root = io.project_root(data)
    io.set_switch_root(root)
    cwd = io.input_cwd(data, root)
    root = _write_scope(raw_path, cwd, root)
    subagent = bool(io.s(data.get("agent_id")))
    prot = _protected(raw_path, cwd, root, subagent)
    if prot and prot[0] == "deny":
        return prot[0], prot[1], [], _rule_token(prot[2])
    if subagent:
        target = os.path.normpath(os.path.join(cwd, os.path.expanduser(profile.expand_home(raw_path))))
        outside = io.rel_to_root(target, root) is None or \
            io.rel_to_root(os.path.realpath(target), os.path.realpath(root)) is None   # a symlink out
        other = _other_checkout(raw_path, target, root, tool, tool_input) if outside else None
        if other:
            return other
    home = _self_protect_home(raw_path, cwd, root, data)
    if home:
        return home
    abspath = io.resolve(raw_path, cwd)
    rel = profile.rel_to_root(abspath, root)
    if not prot:
        prot = _script_names(tool, tool_input, raw_path, cwd, root, data)
    if not rel:
        return (prot[0], prot[1], [], _rule_token(prot[2])) if prot else None
    decision, reason = None, ""
    if profile.control_hit(rel, PROTECTED, profile.load(root)) or \
            profile.control_same_file(root, abspath, PROTECTED):          # `.CLAUDE/`, long s ... too
        if subagent and io.switch("self_protect") != "off":
            decision, reason = "deny", DENY_SELF_PROJECT.format(rel=rel)
        else:
            decision = io.level_decision("self_protect", "ask")
            if decision:
                reason = REASON_SELF.format(rel=rel)
    change = not decision and io.switch("self_protect") != "off" and \
        _approval_change(tool, tool_input, rel, abspath, root)
    if change:
        if io.s(data.get("agent_id")):
            decision, reason = "deny", (DENY_RECORD if change == "record" else DENY_APPROVAL).format(rel=rel)
        else:
            decision = io.level_decision("self_protect", "ask")
            reason = (REASON_RECORD if change == "record" else REASON_APPROVAL).format(rel=rel)
    rule = "ticket-approval" if change and decision else "self-protect"
    if prot and not decision:
        decision, reason, rule = prot[0], prot[1], _rule_token(prot[2])
    notes = _doc_notes(tool, rel, abspath, root)
    if not decision and not notes:
        return None
    return decision, reason, notes, rule


def _rule_of(reason):
    """The stats rule token for a decision reason (never the path)."""
    m = re.match(r"harness protected path `([^`]*)`", reason)
    if m:
        return _rule_token(m.group(1))
    if "profile is broken" in reason:
        return "broken-profile"
    if "ran out of time" in reason:
        return "time-budget"
    return "ticket-approval" if "plan approval" in reason or "only ticket-state writes" in reason else "self-protect"


def _rule_token(text):
    """stats.rule_token: lowercase [a-z0-9_-], at most 41 characters (stats' RULE_RE)."""
    from harness_lib import stats   # imported only when there is a decision (start-up time)
    return stats.rule_token(io.s(text), "protected-path")


EVAL_SECONDS = 6.0     # well under the hook's 10 s timeout: a hook killed by its timeout decides nothing
REASON_SLOW = ("harness guard-files: the guard ran out of time ({n:g} s) checking this {tool}, so it cannot tell "
               "whether it touches a protected path. Confirm the user asked for it.")


class _OutOfTime(BaseException):
    """The evaluation budget ran out (BaseException: no `except Exception` swallows it)."""


def _on_budget(signum, frame):
    raise _OutOfTime()


def _timed_decide(data):
    """decide(data) under EVAL_SECONDS (SIGALRM, main thread, POSIX); out of time -> ask."""
    if not hasattr(signal, "setitimer") or threading.current_thread() is not threading.main_thread():
        return decide(data)
    old = signal.signal(signal.SIGALRM, _on_budget)
    signal.setitimer(signal.ITIMER_REAL, EVAL_SECONDS)
    try:
        return decide(data)
    except _OutOfTime:      # R1: time-budget is uncertain in the main session (a subagent keeps the ask)
        if not _policy("ask", "time-budget", data):
            return None
        return "ask", REASON_SLOW.format(n=EVAL_SECONDS, tool=io.clean(io.s(data.get("tool_name")), 20)), []
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def main():
    _, data = io.read_input()
    if data is None:
        return
    del UNCERTAIN[:]
    result = _timed_decide(data)
    if not result or not result[0]:
        if UNCERTAIN:            # R1: an uncertain rule fired and left the call to Claude Code
            from harness_lib import stats
            stats.record("hook_decision", hook="guard-files", decision=io.UNCERTAIN_RECORD, rule=UNCERTAIN[0])
    if not result:
        return
    decision, reason, notes = result
    text = " ".join(notes)
    if decision:
        io.pretool_decision(decision, reason, context=text)
        from harness_lib import stats
        stats.record("hook_decision", hook="guard-files", decision=decision, rule=_rule_of(reason))
    else:
        io.additional_context(text)


def entry():
    """The hook's entry point: a crash is logged and ASKS (fail closed)."""
    errors.guarded("guard-files", main, fail="closed")
    sys.exit(0)


if __name__ == "__main__":
    entry()
