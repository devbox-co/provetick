"""Self-healing support: a hook or tool that crashes records one line here instead of breaking
the session, and session-start reports the count so the next person can fix it
(/harness:report files it). The log lives in CLAUDE_PLUGIN_DATA. Bin tools run through the Bash
tool do not get that variable, so data_dir() then derives the same directory Claude Code gives the
hooks: <plugins root>/data/<id>, where <id> is the plugin id (<name>@<marketplace>, or
<name>@inline for --plugin-dir) with every character other than a letter, digit, _ or - turned
into - (plugins-reference, "Path variables").

A line holds only allowlisted fields (clean_crash checks them on write and again on read): at,
component, error (the exception class), where (file:line of the last plugin frame; it feeds the
problem fingerprint), version (plugin), python, os + os_release (platform.system/release), event + tool
(the hook event and tool name, e.g. PreToolUse/Bash, from hookio.HOOK_CONTEXT), rule (a rule token,
when the caller knows it), decision (what the hook did because of the crash: allow / ask / deny /
block), cc_version (Claude Code's version: env AI_AGENT, else the one the last transcript named),
duration_ms (from the hook process start to the crash), timeout_ms and exit_code (a hook that
Claude Code cut off or that exited non-zero, read from the transcript: record_fault), frames (the traceback's PLUGIN frames only: path relative to the plugin
root, line, function; a frame outside the plugin is dropped; never locals or arguments) and
message (the exception text only when it passes a strict filter: letters, digits, spaces and
_.,;()- only, at most 80 characters, no secret-looking token; else it is left out). Never tool
input, file content, paths outside the plugin or env values.

    from harness_lib import errors
    errors.guarded("guard-bash", main, fail="open")   # fail="closed" (ask) or a callable for security checks
"""

import datetime
import json
import os
import platform
import re
import sys
import time
import traceback

_STARTED = time.time()      # about when this hook or tool process started (crash duration_ms)

PLUGIN_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")


def _plugins_root():
    """Claude Code's plugins root: CLAUDE_CODE_PLUGIN_CACHE_DIR, else ~/.claude/plugins."""
    return os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or os.path.join(
        os.path.expanduser("~"), ".claude", "plugins")


def _safe_id(plugin_id):
    return re.sub(r"[^A-Za-z0-9_-]", "-", plugin_id)


def _manifest_name(root):
    try:
        with open(os.path.join(root, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
            name = json.load(fh).get("name")
    except (OSError, ValueError, AttributeError):
        name = None
    return name if isinstance(name, str) and name.strip() else "harness"


def _installed_id(plugins_root, root):
    """The installed_plugins.json key whose installPath is this plugin root (a plugin loaded in
    place from a local marketplace), else None."""
    try:
        with open(os.path.join(plugins_root, "installed_plugins.json"), encoding="utf-8") as fh:
            plugins = json.load(fh).get("plugins")
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(plugins, dict):
        return None
    for key, records in plugins.items():
        for rec in records if isinstance(records, list) else [records]:
            path = rec.get("installPath") if isinstance(rec, dict) else None
            if isinstance(key, str) and isinstance(path, str) and os.path.realpath(path) == root:
                return key
    return None


def derived_data_dir(plugin_root=None):
    """The CLAUDE_PLUGIN_DATA directory Claude Code would give this plugin's hooks.
    1. root is <plugins root>/cache/<marketplace>/<plugin>/<version>: <that root>/data/<plugin>-<marketplace>;
    2. installed_plugins.json names this root: <plugins root>/data/<that key, made safe>;
    3. else (--plugin-dir): <plugins root>/data/<manifest name>-inline."""
    root = plugin_root or PLUGIN_ROOT
    for cand in (os.path.normpath(os.path.abspath(root)), os.path.realpath(root)):
        version_dir = cand
        plugin_dir = os.path.dirname(version_dir)
        market_dir = os.path.dirname(plugin_dir)
        cache_dir = os.path.dirname(market_dir)
        if os.path.basename(cache_dir) == "cache" and os.path.basename(version_dir):
            plugin_id = "%s@%s" % (os.path.basename(plugin_dir), os.path.basename(market_dir))
            return os.path.join(os.path.dirname(cache_dir), "data", _safe_id(plugin_id))
    plugins_root = _plugins_root()
    real = os.path.realpath(root)
    plugin_id = _installed_id(plugins_root, real) or "%s@inline" % _manifest_name(real)
    return os.path.join(plugins_root, "data", _safe_id(plugin_id))


def data_dir():
    d = os.environ.get("CLAUDE_PLUGIN_DATA") or derived_data_dir()
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        pass
    return d


def log_path():
    return os.path.join(data_dir(), "errors.jsonl")


HOOK_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "UserPromptSubmit", "Stop",
               "SubagentStop", "SubagentStart", "SessionStart", "SessionEnd", "Notification",
               "PreCompact", "PermissionRequest")
TOOL_NAMES = ("Bash", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Glob", "Grep",
              "WebFetch", "WebSearch", "Task", "Agent", "TodoWrite", "Skill", "LS",
              "ExitPlanMode", "BashOutput", "KillShell", "SlashCommand")
MAX_FRAMES = 12
MESSAGE_RE = re.compile(r"^[A-Za-z0-9 _.,;()-]{1,80}$")
PYTHON_RE = re.compile(r"^\d{1,2}\.\d{1,3}\.\d{1,3}$")
OS_RE = re.compile(r"^[A-Za-z]{1,20}$")
OS_RELEASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,47}$")
FRAME_FILE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}){0,5}$")
FUNC_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]{0,63}|<module>|<lambda>|<listcomp>|<dictcomp>|<setcomp>|<genexpr>)$")
WHERE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}:\d{1,6}$")
AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
DECISIONS = ("allow", "ask", "deny", "block")
AI_AGENT_RE = re.compile(r"^claude-code_(\d{1,4})-(\d{1,4})-(\d{1,4})(?:_|$)")
CC_VERSION_FILE = "cc-version.json"


def remember_cc_version(version):
    """Keep the Claude Code version a transcript named (stats.observe_stop) for crash lines of
    processes whose env has no AI_AGENT. Never raises."""
    try:
        if not isinstance(version, str) or not VERSION_RE.match(version):
            return
        path = os.path.join(data_dir(), CC_VERSION_FILE)
        try:
            with open(path, encoding="utf-8") as fh:
                if json.load(fh).get("version") == version:
                    return
        except (OSError, ValueError, AttributeError):
            pass
        tmp = "%s.%d.tmp" % (path, os.getpid())
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"version": version}, fh)
        os.replace(tmp, path)
    except Exception:
        pass


def cc_version():
    """Claude Code's version "X.Y.Z", or None: the claude-code_X-Y-Z form of env AI_AGENT (Claude
    Code sets it for the processes it starts), else the version the newest transcript named
    (remember_cc_version). Never runs the claude binary."""
    m = AI_AGENT_RE.match(os.environ.get("AI_AGENT", ""))
    if m:
        return ".".join(str(int(x)) for x in m.groups())
    try:
        with open(os.path.join(data_dir(), CC_VERSION_FILE), encoding="utf-8") as fh:
            v = json.load(fh).get("version")
        return v if isinstance(v, str) and VERSION_RE.match(v) else None
    except Exception:
        return None


def _int_in(lo, hi):
    def check(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None
    return check


def _digit_run(text):
    run = best = 0
    for ch in text:
        run = run + 1 if ch.isdigit() else 0
        best = max(best, run)
    return best


def _secretish(text):
    try:
        from harness_lib import stats
        return stats.looks_secret(text)
    except Exception:
        return True


def safe_message(text):
    """The exception text when it passes the strict filter, else None: only letters, digits,
    spaces and _.,;()- (so no paths, quotes, URLs or emails), 1..80 characters, no run of 6+
    digits and no secret-looking token. bin/harness-report also runs the full secret scan before
    a message reaches an issue."""
    if not isinstance(text, str):
        return None
    text = " ".join(text.split())
    if not MESSAGE_RE.match(text) or _digit_run(text) >= 6:
        return None
    if any(_secretish(tok) for tok in re.split(r"[ ,;()]+", text) if tok):
        return None
    return text


def _plugin_root():
    return os.path.realpath(PLUGIN_ROOT)


def plugin_frames(tb, root=None):
    """[{file, line, func}] for the frames inside the plugin, the last MAX_FRAMES; any frame
    whose file is outside the plugin root (stdlib, site-packages, a project file) is dropped."""
    root = root or _plugin_root()
    out = []
    for fs in tb:
        try:
            real = os.path.realpath(fs.filename)
        except Exception:
            continue
        if not real.startswith(root + os.sep):
            continue
        rel = os.path.relpath(real, root).replace(os.sep, "/")
        frame = clean_frame({"file": rel, "line": fs.lineno, "func": fs.name})
        if frame:
            out.append(frame)
    return out[-MAX_FRAMES:]


def clean_frame(f):
    if not isinstance(f, dict):
        return None
    file, line, func = f.get("file"), f.get("line"), f.get("func")
    if not isinstance(file, str) or not FRAME_FILE_RE.match(file) or ".." in file.split("/"):
        return None
    if not isinstance(line, int) or isinstance(line, bool) or not 0 < line < 1000000:
        return None
    if not isinstance(func, str) or not FUNC_RE.match(func):
        return None
    return {"file": file, "line": line, "func": func}


def _v_tool(v):
    if not isinstance(v, str) or not v:
        return None
    if v in TOOL_NAMES:
        return v
    return "mcp" if v.startswith("mcp__") else "other"


def _v_rule(v):
    try:
        from harness_lib import stats
        return stats.v_rule(v)
    except Exception:
        return None


def _v(rx, v, digits=6):
    return v if isinstance(v, str) and rx.match(v) and _digit_run(v) < digits else None


def clean_crash(line):
    """The allowlisted fields of a crash line, or None when component, error or at is missing.
    component and error keep their old shapes here; the stats validators decide what is public."""
    if not isinstance(line, dict):
        return None
    out = {}
    for key in ("at", "component", "error"):
        if not isinstance(line.get(key), str) or not line[key] or len(line[key]) > 120:
            return None
        out[key] = line[key]
    if not AT_RE.match(out["at"]):
        return None
    out["where"] = line["where"] if isinstance(line.get("where"), str) and \
        WHERE_RE.match(line["where"]) else ""
    checks = {"version": lambda v: _v(VERSION_RE, v, 5),
              "python": lambda v: _v(PYTHON_RE, v, 5),
              "os": lambda v: _v(OS_RE, v),
              "os_release": lambda v: _v(OS_RELEASE_RE, v),
              "event": lambda v: v if v in HOOK_EVENTS else None,
              "tool": lambda v: v if v in TOOL_NAMES + ("mcp", "other") else None,
              "rule": _v_rule,
              "decision": lambda v: v if v in DECISIONS else None,
              "cc_version": lambda v: _v(VERSION_RE, v, 5),
              "duration_ms": _int_in(0, 10 ** 7),
              "timeout_ms": _int_in(0, 10 ** 7),
              "exit_code": _int_in(-255, 255),
              "message": safe_message}
    for key, check in checks.items():
        try:
            value = check(line.get(key)) if key in line else None
        except Exception:
            value = None
        if value is not None:
            out[key] = value
    frames = line.get("frames")
    if isinstance(frames, list):
        kept = [f for f in (clean_frame(x) for x in frames[-MAX_FRAMES:]) if f]
        if kept:
            out["frames"] = kept
    return out


def _context():
    try:
        from harness_lib import hookio
        return dict(hookio.HOOK_CONTEXT)
    except Exception:
        return {}


def crash_line(component, exc, event=None, tool=None, rule=None, decision=None):
    tb = traceback.extract_tb(exc.__traceback__)
    frames = plugin_frames(tb)
    # where (it feeds the problem fingerprint): the last PLUGIN frame, never a file outside it
    where = "%s:%s" % (frames[-1]["file"].rsplit("/", 1)[-1], frames[-1]["line"]) if frames else ""
    line = {
        "at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": component,
        "error": exc.__class__.__name__,
        "where": where,
    }
    try:
        ctx = _context()
        try:
            from harness_lib import stats
            line["version"] = stats.plugin_version()
        except Exception:
            pass
        line.update(python=platform.python_version(), os=platform.system(),
                    os_release=platform.release(), event=event or ctx.get("event"),
                    tool=_v_tool(tool or ctx.get("tool")), rule=rule, decision=decision,
                    cc_version=cc_version(),
                    duration_ms=int(max(0.0, time.time() - _STARTED) * 1000),
                    frames=frames, message=str(exc))
        clean = clean_crash(line)
    except Exception:
        clean = None
    if clean is None:   # never lose the crash itself: the four original fields
        clean = {k: line[k] for k in ("at", "component", "error", "where")}
    return clean


def record(component, exc, event=None, tool=None, rule=None, decision=None):
    """One crash line (only clean_crash's fields) plus a hook_crash stat. Never raises.
    event / tool default to the hook input read by hookio.read_input; rule: a rule token when
    the caller knows which rule crashed; decision: what the hook does because of it (allow /
    ask / deny / block)."""
    try:
        line = crash_line(component, exc, event=event, tool=tool, rule=rule, decision=decision)
        with open(log_path(), "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, sort_keys=True) + "\n")
    except Exception:
        pass
    _record_stat(component, exc)


def record_fault(component, error, event=None, duration_ms=None, timeout_ms=None, exit_code=None):
    """One crash line for a hook Claude Code cut off at its timeout (error "HookTimeout") or that
    exited non-zero ("HookExit"), as read from the transcript (stats.observe_stop). There is no
    traceback; where is empty (the problem fingerprint reads "unknown"). The hook_fault stat is
    recorded by the caller, so no hook_crash is added. Never raises."""
    try:
        line = {"at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "component": component, "error": error, "where": "",
                "version": None, "python": platform.python_version(), "os": platform.system(),
                "os_release": platform.release(), "event": event, "cc_version": cc_version(),
                "duration_ms": duration_ms, "timeout_ms": timeout_ms, "exit_code": exit_code}
        try:
            from harness_lib import stats
            line["version"] = stats.plugin_version()
        except Exception:
            pass
        clean = clean_crash(line)
        if clean:
            with open(log_path(), "a", encoding="utf-8") as fh:
                fh.write(json.dumps(clean, sort_keys=True) + "\n")
    except Exception:
        pass


def _record_stat(component, exc):
    """hook_crash in the stats log (imported lazily: stats imports this module). stats._BUSY stops
    a failing stats.record, which logs here, from recording again."""
    if component == "stats":
        return
    try:
        from harness_lib import stats
        token = re.sub(r"[^A-Za-z0-9_.:-]", "-", str(component))[:64].strip("-") or "unknown"
        stats.record("hook_crash", component=token, error=exc.__class__.__name__[:64])
    except Exception:
        pass


def recent(limit=50):
    try:
        with open(log_path(), encoding="utf-8") as fh:
            lines = fh.read().splitlines()[-limit:]
    except OSError:
        return []
    out = []
    for ln in lines:
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def _timing(component, start):
    try:
        from harness_lib import stats
        stats.record_timing(component, int((time.time() - start) * 1000))
    except Exception:
        pass


def guarded(component, fn, fail="open"):
    """Run fn(); on a crash record it (with the decision taken: allow, ask or block), then fail:
    "open"    exit 0 with no opinion;
    "closed"  a PreToolUse ask naming the crash;
    callable  call it (it prints the hook's own fail-closed output), then exit 0.
    Either way the run's time inside fn goes to stats.record_timing (per-hook timings)."""
    start = time.time()
    try:
        _guarded(component, fn, fail)
    finally:
        _timing(component, start)


def _guarded(component, fn, fail):
    try:
        fn()
    except SystemExit:
        raise
    except Exception as exc:
        record(component, exc, decision="block" if callable(fail) else
               ("ask" if fail == "closed" else "allow"))
        if callable(fail):
            fail()
        elif fail == "closed":
            from harness_lib import hookio
            hookio.pretool_decision(
                "ask", "harness %s crashed (logged); approve only if you are sure. "
                "Run /harness:report to file it." % component)
        sys.exit(0)
