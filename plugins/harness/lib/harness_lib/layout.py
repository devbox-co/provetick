"""Project layout and size budgets, shared by `harness-check layout|sizes` and session-start.

    from harness_lib import layout, profile
    prof = profile.load(root)
    layout.layout_problems(root, prof, cheap=True)   # ["missing docs/brain/ (paths.brain)", ...]
    layout.size_findings(root, prof, measure=True)   # [("fail"|"warn", "rel/path", "message"), ...]

layout_problems: the standard folders the profile names (paths.docsRoot, work, lessons, brain,
playbooks, architecture, evidence) that do not exist, and `.harness/` (per-ticket scratch and
local state) not being gitignored. cheap=True runs no subprocess: it reads the root .gitignore
only (session-start calls it on every start). cheap=False asks `git check-ignore` once and falls
back to the text check outside a git repo.

size_findings: budgets from profile `budgets.*` (profile.budget):
    fail  CLAUDE.md (root or .claude/) over claudeMdLines lines or claudeMdBytes bytes;
          .claude/rules/**/*.md whose frontmatter has no `paths:` (always loaded) over ruleLines;
          any SKILL.md over skillLines; a skill's or agent's frontmatter description over
          skillDescriptionChars characters; session-start output over sessionStartChars
          (measure=True runs hooks/session-start.py with a temp CLAUDE_PLUGIN_DATA, so the
          user's error marker, stats and report state are not touched).
    warn  a lesson (paths.lessons) over lessonLines; a playbook (paths.playbooks) over
          playbookLines; any *.md under paths.docsRoot over docChars ("read by section").
Paths in the results are POSIX, relative to the root. No file content is returned.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

from harness_lib import hookio, profile

SKIP_DIRS = {".git", "node_modules", "__pycache__"}
STANDARD_FOLDERS = ("docsRoot", "work", "lessons", "brain", "playbooks", "architecture", "evidence")
HARNESS_IGNORE_LINES = {".harness", ".harness/", "/.harness", "/.harness/", ".harness/*",
                        "/.harness/*", ".harness/**", "/.harness/**"}
SESSION_TIMEOUT = 15.0
FM_KEY = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$")


def _relp(value):
    return str(value or "").strip().strip("/")


def _posix_rel(path, root):
    return os.path.relpath(path, root).replace(os.sep, "/")


# --------------------------------------------------------------------------------------------
# Layout
# --------------------------------------------------------------------------------------------

def gitignore_lines(root):
    try:
        with open(os.path.join(root, ".gitignore"), encoding="utf-8", errors="replace") as fh:
            return [ln.strip() for ln in fh.read().splitlines()]
    except OSError:
        return []


def harness_ignored_text(root):
    """True when the root .gitignore has a plain `.harness/` line (no subprocess)."""
    return any(ln in HARNESS_IGNORE_LINES for ln in gitignore_lines(root))


def harness_ignored(root, cheap=True):
    if cheap:
        return harness_ignored_text(root)
    rc, _, _ = hookio.run(["git", "-C", root, "check-ignore", "-q", "--no-index",
                           ".harness/scratch/probe"], timeout=5)
    if rc in (0, 1):
        return rc == 0
    return harness_ignored_text(root)


def layout_problems(root, prof, cheap=True):
    """One-line problems: missing standard folders and `.harness/` not gitignored."""
    paths = (prof or {}).get("paths") or {}
    out, seen = [], set()
    for key in STANDARD_FOLDERS:
        rel = _relp(paths.get(key))
        if not rel or rel in seen:
            continue
        seen.add(rel)
        if not os.path.isdir(os.path.join(root, rel)):
            out.append("missing %s/ (paths.%s)" % (rel, key))
    if not harness_ignored(root, cheap=cheap):
        out.append(".harness/ is not gitignored")
    return out


# --------------------------------------------------------------------------------------------
# Sizes
# --------------------------------------------------------------------------------------------

def _walk_md(top, name=None):
    """*.md files under top (or files called `name`), skipping .git, node_modules, __pycache__
    and .claude/worktrees."""
    out = []
    if not os.path.isdir(top):
        return out
    for dp, dns, fns in os.walk(top):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS
                        and not (d == "worktrees" and os.path.basename(dp) == ".claude"))
        for f in sorted(fns):
            if (f == name) if name else f.endswith(".md"):
                out.append(os.path.join(dp, f))
    return out


def _read(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None, None
    return data, data.decode("utf-8", "replace")


def _lines(text):
    return len(text.splitlines())


def frontmatter(text):
    """{key: value} of a leading `---` block; a block scalar or indented continuation is joined
    with spaces. {} when there is none."""
    lines = text.split("\n")
    if not lines or lines[0].rstrip("\r") != "---":
        return {}
    out, key = {}, None
    for raw in lines[1:]:
        line = raw.rstrip("\r")
        if line == "---":
            return out
        m = FM_KEY.match(line)
        if m and not line[:1].isspace():
            key = m.group(1)
            value = m.group(2).strip()
            if value in (">", "|", ">-", "|-", ">+", "|+"):
                value = ""
            out[key] = _unquote(value)
            continue
        if key and line.strip():
            out[key] = (out[key] + " " + line.strip()).strip()
    return {}


def _unquote(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _agent_files(root):
    out = []
    for top in (os.path.join(root, "agents"), os.path.join(root, ".claude", "agents")):
        if os.path.isdir(top):
            out += [os.path.join(top, f) for f in sorted(os.listdir(top)) if f.endswith(".md")]
    return out


def measure_session_start(root, plugin_root=None, timeout=SESSION_TIMEOUT):
    """(characters printed by hooks/session-start.py for root, None) or (None, why). Runs with a
    temp CLAUDE_PLUGIN_DATA so no real state is read or written."""
    hook = os.path.join(plugin_root or hookio.PLUGIN_ROOT, "hooks", "session-start.py")
    if not os.path.isfile(hook):
        return None, "hooks/session-start.py not found"
    with tempfile.TemporaryDirectory(prefix="harness-sizes-") as tmp:
        env = dict(os.environ, CLAUDE_PROJECT_DIR=root, CLAUDE_PLUGIN_DATA=os.path.join(tmp, "data"),
                   PYTHONDONTWRITEBYTECODE="1")
        os.makedirs(env["CLAUDE_PLUGIN_DATA"])
        try:
            proc = subprocess.run([sys.executable, hook], input=json.dumps({"source": "resume", "cwd": root}),
                                  capture_output=True, text=True, timeout=timeout, cwd=root, env=env,
                                  errors="replace")
        except subprocess.TimeoutExpired:
            return None, "timed out after %ds" % timeout
        except OSError as exc:
            return None, "could not run (%s)" % exc.__class__.__name__
    return len(proc.stdout), None


def size_findings(root, prof, measure=True, plugin_root=None):
    """[(level, rel path, message)], fails first in file order, then warnings."""
    b = lambda key: profile.budget(prof, key)  # noqa: E731
    paths = (prof or {}).get("paths") or {}
    fails, warns = [], []

    for rel in ("CLAUDE.md", ".claude/CLAUDE.md"):
        data, text = _read(os.path.join(root, rel))
        if data is None:
            continue
        n = _lines(text)
        if n > b("claudeMdLines"):
            fails.append((rel, "%d lines (budget %d): keep CLAUDE.md to what every session needs"
                          % (n, b("claudeMdLines"))))
        if len(data) > b("claudeMdBytes"):
            fails.append((rel, "%d bytes (budget %d)" % (len(data), b("claudeMdBytes"))))

    for path in _walk_md(os.path.join(root, ".claude", "rules")):
        _, text = _read(path)
        if text is None or "paths" in frontmatter(text):
            continue
        n = _lines(text)
        if n > b("ruleLines"):
            fails.append((_posix_rel(path, root), "%d lines (budget %d) in a rule with no `paths:` "
                          "(loaded every session)" % (n, b("ruleLines"))))

    for path in _walk_md(root, name="SKILL.md"):
        _, text = _read(path)
        if text is None:
            continue
        rel = _posix_rel(path, root)
        n = _lines(text)
        if n > b("skillLines"):
            fails.append((rel, "%d lines (budget %d): move detail into references/" % (n, b("skillLines"))))
        desc = frontmatter(text).get("description", "")
        if len(desc) > b("skillDescriptionChars"):
            fails.append((rel, "description is %d characters (budget %d)"
                          % (len(desc), b("skillDescriptionChars"))))
    for path in _agent_files(root):
        _, text = _read(path)
        desc = frontmatter(text or "").get("description", "")
        if len(desc) > b("skillDescriptionChars"):
            fails.append((_posix_rel(path, root), "description is %d characters (budget %d)"
                          % (len(desc), b("skillDescriptionChars"))))

    if measure:
        chars, why = measure_session_start(root, plugin_root)
        if chars is None:
            warns.append(("session-start", "output not measured: %s" % why))
        elif chars > b("sessionStartChars"):
            fails.append(("session-start", "output is %d characters (budget %d)"
                          % (chars, b("sessionStartChars"))))

    for path in _walk_md(os.path.join(root, _relp(paths.get("lessons")))) if _relp(paths.get("lessons")) else []:
        _, text = _read(path)
        n = _lines(text or "")
        if n > b("lessonLines"):
            warns.append((_posix_rel(path, root), "lesson is %d lines (budget %d): one lesson, one point"
                          % (n, b("lessonLines"))))
    for path in _walk_md(os.path.join(root, _relp(paths.get("playbooks")))) if _relp(paths.get("playbooks")) else []:
        _, text = _read(path)
        n = _lines(text or "")
        if n > b("playbookLines"):
            warns.append((_posix_rel(path, root), "playbook is %d lines (budget %d)" % (n, b("playbookLines"))))
    docs = _relp(paths.get("docsRoot"))
    for path in _walk_md(os.path.join(root, docs)) if docs else []:
        _, text = _read(path)
        if text is not None and len(text) > b("docChars"):
            warns.append((_posix_rel(path, root), "%d characters (budget %d): read by section, not whole"
                          % (len(text), b("docChars"))))

    return [("fail",) + f for f in fails] + [("warn",) + w for w in warns]
