#!/usr/bin/env python3
"""harness SessionStart hook (startup|resume|compact): a short banner, a few lines at most.

Prints, as plain stdout that Claude Code adds to the context:
    1. `[harness] <branch>@<short sha>`, plus ` (N commits behind origin/<b>)` when HEAD lacks commits
       of the first profile mainBranches name that has an origin/<b> ref (as of the last fetch; no
       network);
    2. up to 3 lines of MY active tickets (`ticket-state list --json --mine`; falls back to
       `summary --max 3` without the other-developers line); nothing when there are none;
    3. `AUTONOMY: on` or `AUTONOMY: off` (switch autonomy);
    4. when the harness logged errors since the last session start:
       `harness: N hook error(s) since the last session ...: run /harness:report`
       (errors.jsonl in CLAUDE_PLUGIN_DATA; the "last session" marker is moved on `startup`
       only, so resume/compact keep counting this session's errors);
    5. when the installed plugin is older than the profile's minVersion:
       `harness plugin X is older than the profile's minVersion Y: run
       `claude plugin update harness@<marketplace>``;
       when this project's installed_plugins.json record (here, else the main checkout's, else
       user scope; harness_lib.pluginversion) is newer than the copy this session runs (#60):
       `harness X is installed for this project, this session runs Y: restart Claude Code
       (VS Code: run Reload Window) to use it`; the running version is also noted (hashed
       session id, session-version.json in the data folder) for the status line;
    6. with no profile: `no .claude/harness-profile.json: run harness-init`; a broken profile
       says so in one line;
    7. the resume point: `NEXT EXACT ACTION: ...` (at most 300 characters), the first line that
       starts with the profile's records.handoff `line` label and a colon inside its `section`
       heading of its `file` (default: paths.systemTruth, "## Session handoff", "NEXT EXACT
       ACTION"); the section runs to the next heading of the same or a higher level, so a
       `### RESUME POINT` subsection inside it is read; the line may sit in a blockquote
       (`> - **NEXT EXACT ACTION:** ...`); nothing when the file or line is missing. A line older
       than records.handoff.maxAgeDays (default 3; 0 = no limit) is not printed. Age: from a
       YYYY-MM-DD date in the nearest heading above the line (`### RESUME POINT (2026-11-30)`),
       which a mass edit of the line does not refresh; else `git blame` of that line (an
       uncommitted line is new). Instead one line says it is hidden, how old it is and
       which file to read, so a stale hand-off is never acted on as an instruction;
    8. when `harness-check layout` would find problems (missing standard folders, `.harness/` not
       gitignored): one line `harness layout: N problem(s) (...): run harness-check layout`
       (harness_lib.layout, in process, no subprocess);
    9. at most once a day (stats-notice.json in the data folder), with the `stats` switch on, one
       line from `harness-report status` (its status_line(), loaded in process, 300 ms budget;
       skipped on timeout or error) when stats are not being shared: consent no or stale, or the
       admin key mismatch or bad. It names the command to type; Claude never consents.
   10. at most once a day (feedback-notice.json in the data folder), with the `stats` switch on,
       when queued feedback was refused by the privacy check at posting time (kept in
       stats/feedback-outbox/refused/ by harness-report): one line naming
       `harness-report feedback --list` to review, edit or delete it.
   11. the profile's `session` checks (all off when the key is absent; lib/harness_lib/watch.py):
       session.minClaudeCode "X.Y.Z": one line when the running Claude Code is older (version from
       `$CLAUDE_CODE_EXECPATH --version`, `claude --version` or AI_AGENT; unknown = nothing);
       session.warnIfSandboxOff true: on Linux only, one line when no settings file (managed,
       .claude/settings.local.json, .claude/settings.json, ~/.claude/settings.json, highest
       first) sets sandbox.enabled true;
       session.show ["dirty", "openLessons"]: `working tree: N uncommitted file(s)` (git status)
       and `open lessons: N (cap M)` (project lessons with status open; brain.openLessonCap),
       each only when N > 0;
       session.checks [{"name", "cmd": [argv], "timeout": s}]: read-only probes the profile
       defines, at most 8. They start first and run in parallel with everything above, no
       shell, stdin closed, each in its own process group, timeout min(its own, 2 s) and the
       3 s budget; one that times out or cannot start is skipped silently (its group killed).
       Exit 0 with output: `<name>: <first line>`; exit 0 without output: nothing; another
       exit: `<name>: failed (exit N)[: <first line>]`. Lines are cut to 200 characters, and
       output with a secret-looking word (stats.looks_secret) is replaced by "(output hidden)".
   12. once per plugin version, on the first session that runs a version newer than one this
       machine ran before (newer than all of them; #84): at most 3 lines from the lead paragraph of that version's
       `## X.Y.Z` section in the plugin's CHANGELOG.md, the first starting `harness updated to
       X.Y.Z: `. "Ran before" is a version in changelog-notice.json (the versions already shown,
       in the data folder) or in session-version.json (the running versions noted per session,
       harness_lib.pluginversion). A fresh install (neither file) records the version silently.
   The whole banner is cut to the profile's budgets.sessionStartChars.
Stats: one `session_start` event (plugin version, outdated against minVersion); then it runs
`harness-report auto` (timeout 5 s; with consent it starts one detached run for whatever is due:
the daily encrypted report, crash issues when a new crash was logged (at most once an hour), and
the daily batch of queued feedback (feedback queued inside the sandbox is first moved from the
project's .harness/feedback-outbox/ into the data folder); it reads and moves local files only and
returns at once).
Never lists switches or other developers' tickets. Budget about 3 s: git calls 1 s each,
ticket-state 1.5 s, all under one deadline; a step that runs out of time is skipped.
Always exits 0 (SessionStart cannot block; errors.guarded(fail="open") logs a crash).
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_hooks_runtime.py' -v
"""

import datetime
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from harness_lib import hookio as io, profile, errors, stats, layout  # noqa: E402

BUDGET = 3.0
MAX_TICKET_LINES = 3
MARKER = "session-start.json"
HANDOFF_MAX = 300
HANDOFF_READ = 512 * 1024
REPORT_TIMEOUT = 5.0
STATUS_BUDGET = 0.3
NOTICE = "stats-notice.json"
FEEDBACK_NOTICE = "feedback-notice.json"
REFUSED_FEEDBACK = ("stats", "feedback-outbox", "refused")   # bin/harness-report OUTBOX/REFUSED
STATUS_RE = re.compile(r"^harness stats: consent (yes|no|stale), last sent \S+, key ([a-z]+)$")
OPT_IN = ("in a terminal (VS Code: Ctrl+` opens one): "
          'H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | tail -1); '
          '"${H}bin/harness-report" consent --yes'
          " (terminal Claude Code: `! harness-report consent --yes`)")
HEADING_RE = re.compile(r"^(#{1,6})\s")
PROBE_MAX = 8
PROBE_TIMEOUT = 2.0
PROBE_LINE = 200
PROBE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
SETTINGS_SCOPES = (".claude/settings.local.json", ".claude/settings.json")
CHANGELOG_NOTICE = "changelog-notice.json"
CHANGELOG_MAX_LINES = 3
CHANGELOG_LINE = 200
CHANGELOG_READ = 256 * 1024
CHANGELOG_KEEP = 20
SENTENCE_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z`(\[])")


class Clock(object):
    def __init__(self):
        self.start = time.time()

    def left(self, cap):
        return max(0.0, min(cap, BUDGET - (time.time() - self.start)))


def git_line(root, clock):
    t = clock.left(1.0)
    if t < 0.2:
        return []
    _, branch, _ = io.run(["git", "-C", root, "rev-parse", "--abbrev-ref", "HEAD"], timeout=t)
    t = clock.left(1.0)
    head = ""
    if t >= 0.2:
        _, head, _ = io.run(["git", "-C", root, "rev-parse", "--short", "HEAD"], timeout=t)
    line = "[harness] %s@%s" % (io.clean(branch.strip(), 80) or "?", io.clean(head.strip(), 20) or "?")
    return [line + behind_text(root, clock)]


def behind_text(root, clock):
    """' (N commits behind origin/<b>)' for the first mainBranches name with an origin ref, else ''."""
    try:
        mains = profile.load(root).get("mainBranches") or []
    except Exception:
        return ""
    for b in mains[:3]:
        if not isinstance(b, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$", b):
            continue
        t = clock.left(0.8)
        if t < 0.2:
            return ""
        rc, out, _ = io.run(["git", "-C", root, "rev-list", "--count", "HEAD..refs/remotes/origin/" + b], timeout=t)
        if rc != 0:
            continue
        n = int(out.strip() or 0) if out.strip().isdigit() else 0
        return " (%d commit%s behind origin/%s)" % (n, "" if n == 1 else "s", b) if n else ""
    return ""


def ticket_lines(root, clock):
    cli = io.ticket_state_cli(root)
    if not os.path.isfile(cli):
        return []
    t = clock.left(1.5)
    if t < 0.3:
        return []
    rc, out, _ = io.run([sys.executable, cli, "list", "--json", "--mine"], cwd=root, timeout=t)
    if rc == 0:
        try:
            rows = json.loads(out)
        except ValueError:
            rows = None
        if isinstance(rows, list):
            rows = [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)]
            lines = []
            for r in rows:
                nxt = io.s(r.get("next_action")) or "-"
                lines.append(io.clean("%s %s/%s: next: %s" % (
                    r["id"], io.s(r.get("status")) or "?", io.s(r.get("phase")) or "?", nxt), 200))
            if len(lines) > MAX_TICKET_LINES:
                more = len(lines) - (MAX_TICKET_LINES - 1)
                lines = lines[:MAX_TICKET_LINES - 1] + ["... and %d more (ticket-state list --mine)" % more]
            return lines
    t = clock.left(1.5)
    if t < 0.3:
        return []
    rc, out, _ = io.run([sys.executable, cli, "summary", "--max", str(MAX_TICKET_LINES)],
                        cwd=root, timeout=t)
    if rc != 0:
        return []
    keep = [io.clean(l, 200) for l in out.splitlines()
            if l.strip() and "other developers" not in l and not l.startswith("no active tickets")]
    return keep[:MAX_TICKET_LINES]


def autonomy_line():
    return ["AUTONOMY: %s" % ("on" if io.switch("autonomy") == "on" else "off")]


def _marker_path():
    return os.path.join(errors.data_dir(), MARKER)


def error_line(source):
    try:
        with open(_marker_path(), encoding="utf-8") as fh:
            since = io.s(json.load(fh).get("seen_at"))
    except Exception:
        since = ""
    count = sum(1 for e in errors.recent(500) if isinstance(e, dict) and io.s(e.get("at")) > since)
    if source == "startup":
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            with open(_marker_path(), "w", encoding="utf-8") as fh:
                json.dump({"seen_at": now}, fh)
        except OSError:
            pass
    if not count:
        return []
    return ["harness: %d hook error%s since the last session (%s): run /harness:report"
            % (count, "" if count == 1 else "s", errors.log_path())]


def marketplace_name():
    root = os.environ.get("CLAUDE_PLUGIN_ROOT") or io.PLUGIN_ROOT
    parts = os.path.normpath(root).split(os.sep)
    # ~/.claude/plugins/cache/<marketplace>/<plugin>/<version>
    if len(parts) >= 4 and parts[-4] == "cache" and parts[-2] == "harness":
        return parts[-3]
    return "<marketplace>"


def outdated(root):
    """(installed version, minVersion, True when installed < minVersion)."""
    prof = profile.load(root)
    want = io.s(str(prof.get("minVersion") or "0.0.0"))
    have = profile.plugin_version()
    return have, want, profile.version_tuple(have) < profile.version_tuple(want)


def profile_lines(root):
    if not profile.exists(root):
        return ["no .claude/harness-profile.json: run harness-init"]
    return _profile_problem(root) + unknown_keys_line(root)


def _profile_problem(root):
    problem = profile.errors(root)
    if problem:
        return [".claude/harness-profile.json: %s (defaults in use)" % problem]
    have, want, old = outdated(root)
    if old:
        return ["harness plugin %s is older than the profile's minVersion %s: run "
                "`claude plugin update harness@%s`" % (io.clean(have, 20), io.clean(want, 20),
                                                       marketplace_name())]
    return []


def restart_line(root, data):
    """Issue 60: a newer harness is installed for this project than the copy this session runs
    (an update landed after the session started). Also notes this session's version (hashed
    session id) so the status line, which runs the newest copy, can say the same."""
    from harness_lib import pluginversion
    have = pluginversion.running_version()
    pluginversion.note_session(io.s(data.get("session_id")), have, errors.data_dir())
    text = pluginversion.restart_text(have, pluginversion.installed_version(root))
    return [text] if text else []


def changelog_summary(version, path=None):
    """The sentences of the lead paragraph under `## <version>` in the plugin's CHANGELOG.md (the
    lines up to the first blank line or heading; a `Fixes #..` line is left out), or []."""
    path = path or os.path.join(io.PLUGIN_ROOT, "CHANGELOG.md")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read(CHANGELOG_READ).splitlines()
    except OSError:
        return []
    head = re.compile(r"^##\s+v?%s(?:\s|$)" % re.escape(version))
    for i, line in enumerate(lines):
        if head.match(line):
            para = []
            for nxt in lines[i + 1:]:
                if not nxt.strip():
                    if para:
                        break
                    continue
                if nxt.startswith("#") or nxt.lstrip().startswith(("- ", "* ")):
                    break
                if not nxt.startswith("Fixes "):
                    para.append(nxt.strip())
            text = " ".join(para)
            return [x for x in SENTENCE_RE.split(text) if x.strip()] if text else []
    return []


def _earlier_versions(data_dir):
    """Versions this machine ran before: shown already (changelog-notice.json) and noted per
    session (session-version.json)."""
    from harness_lib import pluginversion
    shown, noted = [], []
    try:
        with open(os.path.join(data_dir, CHANGELOG_NOTICE), encoding="utf-8") as fh:
            got = json.load(fh).get("shown")
        shown = [v for v in got if isinstance(v, str)] if isinstance(got, list) else []
    except Exception:
        pass
    try:
        with open(os.path.join(data_dir, pluginversion.SESSION_FILE), encoding="utf-8") as fh:
            got = json.load(fh)
        noted = [e.get("version") for e in got.values() if isinstance(e, dict)
                 and isinstance(e.get("version"), str)] if isinstance(got, dict) else []
    except Exception:
        pass
    return shown, noted


def changelog_lines(data_dir=None, version=None, path=None):
    """Item 12: what is new in this plugin version, once per version, only after an update."""
    from harness_lib import pluginversion
    data_dir = data_dir or errors.data_dir()
    version = version or pluginversion.running_version()
    if not pluginversion.VERSION_RE.match(version or "") or version == "0.0.0":
        return []
    shown, noted = _earlier_versions(data_dir)
    if version in shown:
        return []
    known = [pluginversion.version_tuple(v) for v in shown + noted if v != version]
    newer = bool(known) and max(known) < pluginversion.version_tuple(version)   # an update only
    try:
        os.makedirs(data_dir, exist_ok=True)
        with open(os.path.join(data_dir, CHANGELOG_NOTICE), "w", encoding="utf-8") as fh:
            json.dump({"shown": (shown + [version])[-CHANGELOG_KEEP:]}, fh)
    except OSError:
        return []                  # cannot remember it: say nothing rather than every session
    if not newer:
        return []
    sentences = changelog_summary(version, path)
    if not sentences:
        return []
    out = []
    for k, sentence in enumerate(sentences[:CHANGELOG_MAX_LINES]):
        text = ("harness updated to %s: %s" % (version, sentence)) if k == 0 else "  " + sentence
        if k == CHANGELOG_MAX_LINES - 1 and len(sentences) > CHANGELOG_MAX_LINES:
            text += " (more: the plugin's CHANGELOG.md)"
        out.append(io.clean(text, CHANGELOG_LINE))
    return out


def unknown_keys_line(root):
    """One line naming profile keys the plugin does not know, with the nearest known key (#31)."""
    from harness_lib import profilekeys
    text = profilekeys.text(root)
    return [io.clean(".claude/harness-profile.json: %s" % text, 400)] if text else []


def handoff_age_days(root, rel, lineno, clock):
    """Days since the commit that last changed line `lineno` of rel (git blame), 0 when the line
    is not committed yet, None when unknown (no git, timeout)."""
    t = clock.left(1.0)
    if t < 0.2:
        return None
    rc, out, _ = io.run(["git", "-C", root, "blame", "--porcelain", "-L", "%d,%d" % (lineno, lineno), "--", rel],
                        timeout=t)
    if rc != 0 or not out:
        return None
    if re.match(r"^0{40} ", out):
        return 0
    m = re.search(r"^committer-time (\d+)$", out, re.M)
    if not m:
        return None
    return max(0, int((time.time() - int(m.group(1))) // 86400))


def heading_age_days(heading):
    """Days since a YYYY-MM-DD date written in the heading, None when it has none."""
    m = re.search(r"\b(20\d\d)-(\d\d)-(\d\d)\b", heading or "")
    if not m:
        return None
    try:
        then = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    return max(0, (datetime.date.today() - then).days)


def handoff_line(root, clock=None):
    """The resume point from records.handoff (see the module doc), or nothing."""
    clock = clock or Clock()
    prof = profile.load(root)
    rel, section, label = profile.handoff_spec(prof)
    max_age = profile.handoff_max_age(prof)
    path = os.path.join(root, rel)
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.read(HANDOFF_READ).splitlines()
    want = section.strip()
    m = HEADING_RE.match(want)
    level = len(m.group(1)) if m else 2
    label_re = re.compile(r"^\s*(?:>\s*)*(?:[-*]\s+)?(?:\*\*|__)?%s(?:\*\*|__)?\s*:(?:\*\*|__)?\s*(\S.*)$"
                          % re.escape(label))
    inside = False
    heading = ""
    for n, ln in enumerate(lines, 1):
        h = HEADING_RE.match(ln)
        if h:
            if inside and len(h.group(1)) <= level:
                break
            if ln.strip() == want:
                inside = True
            heading = ln
            continue
        if inside:
            hit = label_re.match(ln)
            if hit:
                age = None
                if max_age:
                    age = heading_age_days(heading)
                    if age is None:
                        age = handoff_age_days(root, rel, n, clock)
                if age is not None and age > max_age:
                    return [io.clean("%s: hidden, written %d days ago (%d days old, over the %d-day limit); "
                                     "read %s and confirm it still holds before acting on it"
                                     % (label, age, age, max_age, rel), HANDOFF_MAX)]
                return [io.clean("%s: %s" % (label, hit.group(1).strip()), HANDOFF_MAX)]
    return []


def layout_line(root):
    if not profile.exists(root) or profile.errors(root):
        return []
    problems = layout.layout_problems(root, profile.resolved(root), cheap=True)
    if not problems:
        return []
    shown = "; ".join(problems[:3]) + ("; ..." if len(problems) > 3 else "")
    return [io.clean("harness layout: %d problem%s (%s): run harness-check layout (harness-init "
                     "--write scaffolds the folders)" % (len(problems), "" if len(problems) == 1 else "s",
                                                         shown), 300)]


def _status_text():
    """`harness-report status`'s line, from its status_line() in this process (no interpreter
    start-up, no network)."""
    import importlib.machinery
    import importlib.util
    path = os.path.join(io.PLUGIN_ROOT, "bin", "harness-report")
    loader = importlib.machinery.SourceFileLoader("harness_report_status", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(mod)
    return mod.status_line()


def stats_status(budget=STATUS_BUDGET):
    """The status line, or None when it is not ready within `budget` seconds or fails."""
    import threading
    box = {}

    def work():
        try:
            box["line"] = _status_text()
        except Exception as exc:
            box["exc"] = exc

    t = threading.Thread(target=work, name="harness-stats-status", daemon=True)
    t.start()
    t.join(budget)
    if t.is_alive():
        return None
    if "exc" in box:
        errors.record("session-start:stats-status", box["exc"])
        return None
    return box.get("line")


def stats_notice_line(status):
    """The one line for a status line that means "not shared", else None."""
    m = STATUS_RE.match((status or "").strip())
    if not m:
        return None
    consent, key = m.groups()
    if key in ("mismatch", "bad"):
        return ("harness stats: the admin key does not match its pinned fingerprint (%s), so nothing "
                "is sent; tell the harness admin." % key)
    if key in ("missing", "unpinned"):
        return None  # nothing can be sent until the admin installs the key: don't ask anyone yet
    if consent == "no":
        return "harness stats: not sharing; to opt in, %s." % OPT_IN
    if consent == "stale":
        return "harness stats: consent out of date, nothing sent; renew %s." % OPT_IN
    return None


def stats_line(clock=None, today=None):
    """Item 9: at most one line a day, only with the stats switch on; within the hook's budget."""
    if io.switch("stats") == "off":
        return []
    today = today or datetime.date.today().isoformat()
    path = os.path.join(errors.data_dir(), NOTICE)
    try:
        with open(path, encoding="utf-8") as fh:
            if io.s(json.load(fh).get("shown_on")) == today:
                return []
    except Exception:
        pass
    cap = STATUS_BUDGET
    if stats.test_mode():   # tests on a loaded machine: HARNESS_TEST_MODE=1 and a temp data folder
        try:
            cap = float(os.environ.get("HARNESS_STATUS_BUDGET") or cap)
        except ValueError:
            pass
    budget = clock.left(cap) if clock else cap
    if budget < 0.05:
        return []
    line = stats_notice_line(stats_status(budget))
    if not line:
        return []
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"shown_on": today}, fh)
    except OSError:
        pass
    return [line]


def record_and_report(root):
    """session_start in the stats log, then `harness-report auto` (it returns at once; with
    consent, a due report, new crash issues and queued feedback run detached)."""
    _, _, old = outdated(root)
    stats.record("session_start", root=root, version=stats.plugin_version(),
                 outdated=bool(old))
    report = os.path.join(io.PLUGIN_ROOT, "bin", "harness-report")
    if os.path.isfile(report):
        io.run([sys.executable, report, "auto"], cwd=root, timeout=REPORT_TIMEOUT)
    return []


def refused_feedback_line(today=None):
    """Item 10: queued feedback the privacy check refused (kept, not posted), once a day."""
    if io.switch("stats") == "off":
        return []
    try:
        names = os.listdir(os.path.join(errors.data_dir(), *REFUSED_FEEDBACK))
    except OSError:
        return []
    n = len([x for x in names if x.endswith(".json")])
    if not n:
        return []
    today = today or datetime.date.today().isoformat()
    path = os.path.join(errors.data_dir(), FEEDBACK_NOTICE)
    try:
        with open(path, encoding="utf-8") as fh:
            if io.s(json.load(fh).get("shown_on")) == today:
                return []
    except Exception:
        pass
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"shown_on": today}, fh)
    except OSError:
        pass
    return ["harness feedback: %d queued item(s) refused by the privacy check and kept, not "
            "posted; review, edit or delete them: harness-report feedback --list" % n]


# ------------------------------------------------------------------------------ item 11: session.*

def session_cfg(root):
    cfg = profile.load(root).get("session") if profile.exists(root) else None
    return cfg if isinstance(cfg, dict) else {}


class Probe(object):
    """One session.checks probe, started now and collected under the banner's deadline."""

    def __init__(self, name, argv, cwd, timeout):
        import subprocess
        import threading
        self.name, self.timeout = name, timeout
        self.rc, self.out, self.proc = None, "", None
        try:
            self.proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, start_new_session=True)
        except (OSError, ValueError):
            return
        self.thread = threading.Thread(target=self._wait, name="harness-probe", daemon=True)
        self.thread.start()

    def _wait(self):
        import subprocess
        try:
            out, _ = self.proc.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            return
        except Exception:
            return
        self.out = out.decode("utf-8", "replace")
        self.rc = self.proc.returncode

    def done(self, budget):
        if self.proc is None:
            return False
        self.thread.join(max(0.0, budget))
        return not self.thread.is_alive() and self.rc is not None

    def kill(self):
        import signal
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except OSError:
                pass


def start_probes(root, cfg):
    items = cfg.get("checks")
    probes = []
    for item in items if isinstance(items, list) else []:
        if len(probes) >= PROBE_MAX:
            break
        if not isinstance(item, dict):
            continue
        name, cmd, tmo = item.get("name"), item.get("cmd"), item.get("timeout", PROBE_TIMEOUT)
        if not (isinstance(name, str) and PROBE_NAME_RE.match(name)):
            continue
        if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) for c in cmd) and cmd[0].strip()):
            continue
        if isinstance(tmo, bool) or not isinstance(tmo, (int, float)) or not tmo > 0:
            tmo = PROBE_TIMEOUT
        probes.append(Probe(name, cmd, root, min(float(tmo), PROBE_TIMEOUT)))
    return probes


def _shown(text):
    """The first non-empty line of text, cleaned and cut, or "(output hidden)" when a word in it
    looks like a secret."""
    first = next((l.strip() for l in text.splitlines() if l.strip()), "")
    if not first:
        return ""
    if any(stats.looks_secret(w) for w in re.split(r"[\s,;:=()\[\]{}'\"]+", first) if w):
        return "(output hidden)"
    return first


def probe_lines(probes, clock):
    out = []
    for p in probes:
        if not p.done(clock.left(PROBE_TIMEOUT + 0.5)):
            p.kill()
            continue
        first = _shown(p.out)
        if p.rc == 0:
            line = "%s: %s" % (p.name, first) if first else ""
        else:
            line = "%s: failed (exit %d)%s" % (p.name, p.rc, ": " + first if first else "")
        if line:
            out.append(io.clean(line, PROBE_LINE))
    return out


def claude_version_line(cfg, clock):
    want = cfg.get("minClaudeCode")
    if not isinstance(want, str) or not re.match(r"^\d+\.\d+\.\d+$", want.strip()):
        return []
    t = clock.left(1.0)
    if t < 0.2:
        return []
    from harness_lib import watch
    have = watch.claude_code_version(timeout=t)
    if not have or profile.version_tuple(have) >= profile.version_tuple(want.strip()):
        return []
    return ["Claude Code %s is older than the profile's session.minClaudeCode %s: update Claude Code "
            "(`claude update`, or update the IDE extension)" % (have, want.strip())]


def sandbox_enabled(root):
    """sandbox.enabled from the highest settings scope that sets it (managed first), else False."""
    managed = os.environ.get("HARNESS_MANAGED_SETTINGS") or (
        "/Library/Application Support/ClaudeCode/managed-settings.json" if sys.platform == "darwin"
        else "/etc/claude-code/managed-settings.json")
    paths = [managed] + [os.path.join(root, rel) for rel in SETTINGS_SCOPES] + [
        os.path.join(os.path.expanduser("~"), ".claude", "settings.json")]
    for path in paths:
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        box = data.get("sandbox") if isinstance(data, dict) else None
        if isinstance(box, dict) and isinstance(box.get("enabled"), bool):
            return box["enabled"]
    return False


def sandbox_line(root, cfg, platform=None):
    if cfg.get("warnIfSandboxOff") is not True:
        return []
    if not (platform or sys.platform).startswith("linux") or sandbox_enabled(root):
        return []
    return ["Claude Code sandbox is off on this Linux machine: turn it on with /sandbox "
            "(settings sandbox.enabled; needs bubblewrap and socat)"]


def dirty_line(root, clock):
    t = clock.left(1.0)
    if t < 0.2:
        return []
    rc, out, _ = io.run(["git", "-C", root, "status", "--porcelain"], timeout=t)
    n = len([l for l in out.splitlines() if l.strip()]) if rc == 0 else 0
    return ["working tree: %d uncommitted file%s" % (n, "" if n == 1 else "s")] if n else []


def open_lessons_line(root):
    from harness_lib import lessons
    d = lessons.lessons_dir(root)
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    n = 0
    for fn in names:
        if fn.endswith(".md") and fn not in lessons.SKIP_FILES:
            meta = lessons.parse(os.path.join(d, fn))
            if meta and meta.get("status") == "open":
                n += 1
    if not n:
        return []
    cap = (profile.load(root).get("brain") or {}).get("openLessonCap", 25)
    return ["open lessons: %d (cap %s)" % (n, io.clean(str(cap), 10))]


def session_lines(root, clock, cfg, probes, version=None):
    """version: claude_version_line's result, computed first in main() (before the slow banner
    parts can use the time budget up); None = compute it here."""
    if not cfg and not probes:
        return []
    out = []
    for part in (lambda: version if version is not None else claude_version_line(cfg, clock),
                 lambda: sandbox_line(root, cfg),
                 lambda: dirty_line(root, clock) if "dirty" in _show(cfg) else [],
                 lambda: open_lessons_line(root) if "openLessons" in _show(cfg) else []):
        try:
            out.extend(part())
        except Exception as exc:
            errors.record("session-start:session", exc)
    return out + probe_lines(probes, clock)


def _show(cfg):
    show = cfg.get("show")
    return [x for x in show if isinstance(x, str)] if isinstance(show, list) else []


def capped(lines, limit):
    """The banner text cut to `limit` characters (whole lines; the last one cut with "...")."""
    text = "\n".join(lines)
    if len(text) <= limit:
        return text
    return text[:max(0, limit - 3)] + "..."


def main():
    clock = Clock()
    _, data = io.read_input()
    data = data or {}
    root = io.project_root(data)
    io.set_switch_root(root)
    source = io.s(data.get("source")) or "startup"
    cfg, probes, version = {}, [], []
    try:
        cfg = session_cfg(root)
        probes = start_probes(root, cfg)
        version = claude_version_line(cfg, clock)     # first: a loaded machine must not drop it
    except Exception as exc:
        errors.record("session-start:session", exc)
    out = []
    try:
        for part in (lambda: git_line(root, clock), lambda: ticket_lines(root, clock),
                     lambda: handoff_line(root, clock), autonomy_line, lambda: error_line(source),
                     changelog_lines, lambda: restart_line(root, data),
                     lambda: profile_lines(root), lambda: layout_line(root),
                     lambda: session_lines(root, clock, cfg, probes, version), lambda: stats_line(clock),
                     refused_feedback_line):
            try:
                out.extend(part())
            except Exception as exc:
                errors.record("session-start", exc)
    finally:
        for p in probes:
            p.kill()
    if out:
        try:
            limit = profile.budget(profile.load(root), "sessionStartChars")
        except Exception as exc:
            errors.record("session-start", exc)
            limit = profile.DEFAULTS["budgets"]["sessionStartChars"]
        sys.stdout.write(capped(out, limit) + "\n")
        sys.stdout.flush()
    try:
        record_and_report(root)
    except Exception as exc:
        errors.record("session-start", exc)


if __name__ == "__main__":
    errors.guarded("session-start", main, fail="open")
    sys.exit(0)
