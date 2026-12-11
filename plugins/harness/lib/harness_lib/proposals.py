"""Owner-approved changes to the files that control the harness (bin/harness-propose, #75).

An agent cannot edit the project's .claude/settings*.json, .claude/switches*.json,
.claude/harness-profile.json or .claude/skills/** (the sandbox denyWrite list and the self_protect
guard stop it). Instead it PROPOSES the change: the new text, the sha256 of the file it was made
against and a one-line reason go into the main checkout's .harness/proposals/ (git-ignored, 0600).
The target is never touched. The person APPLIES it in their own terminal after reading the diff.

The proposal file is untrusted: the agent wrote it and can rewrite it later. So apply re-checks
everything itself: the target against the allow-list (root = the person's own checkout, never a
path from the file), the realpath staying inside .claude/, the current bytes against the recorded
sha256 (byte-identical or refused), JSON that parses, and the diff is recomputed from the current
file and the stored text, shown with invisible and control characters made visible (and a WARNING
line above it when settings keys that run commands or grant access, or a skill's frontmatter,
change), and exactly that text is written (atomically, keeping the mode) after a second hash
check, with a backup written in full first.

The one public way to apply is apply_in_terminal(): stdin must be a terminal, no Claude Code
session may be above it, and the person must type back a random code shown on /dev/tty. Only a
matching code mints the one-shot approval the writer (_commit) needs; the approval is bound to that
review and used once. There is no importable function that writes the target without it.

What this is and is not: the typed code stops accidents and casual misuse (an agent calling the
library or the CLI because a page told it to). A program can still fake a terminal or patch this
module, as the tests do. The real protection for these files is the same as for every harness
control: the self_protect guard and Claude Code's sandbox denyWrite list (docs/SAFETY.md).
"""
import datetime
import difflib
import errno
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import unicodedata

from harness_lib import checkouts, sandbox

QUEUE = os.path.join(".harness", "proposals")
APPLIED = "applied"
MAX_BYTES = 1024 * 1024
MAX_REASON = 200
ID_RE = re.compile(r"^P-\d{8}-\d{6}-[0-9a-f]{4}$")
# The targets a proposal may change (repo-relative, exact spelling): the project's own controls
# that agents cannot write. Hooks, .mcp.json, consent and the git config are left out on purpose:
# a change there runs code or grants access, so it stays a hand edit.
TARGETS = (
    (re.compile(r"^\.claude/settings[A-Za-z0-9._-]*\.json$"), "settings"),
    (re.compile(r"^\.claude/switches[A-Za-z0-9._-]*\.json$"), "switches"),
    (re.compile(r"^\.claude/harness-profile\.json$"), "harness profile"),
    (re.compile(r"^\.claude/skills/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+$"), "project skill"),
)


class Refused(Exception):
    """A proposal that cannot be made or applied; the message is one plain line."""


# ------------------------------------------------------------------------------------- paths

def root_of(cwd):
    """The checkout that holds cwd (its git toplevel), else cwd itself."""
    return checkouts.toplevel(cwd) or os.path.realpath(cwd)


def queue_dir(root):
    """<main checkout>/.harness/proposals: one queue for the main checkout and its worktrees."""
    tops = checkouts.worktrees(root)
    return os.path.join(tops[0] if tops else root, QUEUE)


def queue_dirs(root, every=False):
    """The queues, main checkout first, then this checkout's own when it differs: a session rooted
    in a linked worktree may not write the main checkout under Claude Code's sandbox. every: also
    each other worktree's own queue (for list / show / drop / apply, run from any checkout)."""
    dirs = [queue_dir(root), os.path.join(os.path.realpath(root), QUEUE)]
    if every:
        dirs += [os.path.join(top, QUEUE) for top in checkouts.worktrees(root)]
    return list(dict.fromkeys(dirs))


def target_kind(rel):
    """The kind of control `rel` is ("settings", ...), or None when no proposal may change it."""
    if not isinstance(rel, str) or "\\" in rel or "//" in rel:
        return None
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    for regex, kind in TARGETS:
        if regex.match(rel):
            return kind
    return None


def normalise_target(raw, cwd, root):
    """The repo-relative posix path of `raw` (relative to cwd, or absolute) inside root."""
    path = os.path.normpath(os.path.join(cwd, os.path.expanduser(raw)))
    rel = os.path.relpath(path, root)
    return rel.replace(os.sep, "/")


def resolve_target(root, rel):
    """The absolute path of an allowed target, or Refused. Its realpath must be that same path
    under the checkout's realpath: no symlink anywhere on the way out of .claude/."""
    kind = target_kind(rel)
    if not kind:
        raise Refused("`%s` is not a file harness-propose changes (allowed: .claude/settings*.json, "
                      ".claude/switches*.json, .claude/harness-profile.json, .claude/skills/**)" % show(rel, 160))
    real_root = os.path.realpath(root)
    path = os.path.join(real_root, *rel.split("/"))
    if os.path.realpath(path) != path:
        raise Refused("`%s` goes through a symbolic link; edit it by hand" % rel)
    if os.path.lexists(path) and not os.path.isfile(path):
        raise Refused("`%s` is not a regular file" % rel)
    return path


# ------------------------------------------------------------------------------------- text

def show(text, limit=None):
    """`text` with control, format and non-space blank characters made visible as <U+XXXX>, so
    a terminal escape or an invisible character cannot hide part of a diff."""
    out = []
    for ch in str(text):
        cat = unicodedata.category(ch)
        if (cat in ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp") or (cat == "Zs" and ch != " ")):
            out.append("<U+%04X>" % ord(ch))
        else:
            out.append(ch)
    s = "".join(out)
    return s if limit is None or len(s) <= limit else s[:limit - 3] + "..."


def sha256(data):
    return None if data is None else hashlib.sha256(data).hexdigest()


def read_bytes(path):
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    if len(data) > MAX_BYTES:
        raise Refused("`%s` is over %d bytes" % (path, MAX_BYTES))
    return data


def decode(data, what):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("%s is not UTF-8 text" % what)


def check_json(rel, text):
    if rel.endswith(".json"):
        try:
            json.loads(text)
        except ValueError as exc:
            raise Refused("the new `%s` is not valid JSON (%s)" % (rel, show(exc, 120)))


def diff_lines(rel, old_text, new_text):
    """The unified diff (old file -> new text) with every line passed through show()."""
    old = [] if old_text is None else old_text.splitlines(True)
    new = new_text.splitlines(True)
    lines = difflib.unified_diff(old, new, "a/" + rel if old_text is not None else "/dev/null",
                                 "b/" + rel, n=3)
    out = []
    for line in lines:
        body = line[:-1] if line.endswith("\n") else line
        out.append(show(body))
        if not line.endswith("\n") and not line.startswith(("---", "+++", "@@")):
            out.append("\\ No newline at end of file")
    return out


HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def apply_unified(old_text, patch):
    """`old_text` (None = no file) with the unified diff `patch` applied; every context and removed
    line must match exactly where the hunk says (no fuzz). Refused otherwise."""
    old = [] if old_text is None else old_text.splitlines(True)
    lines = patch.splitlines(True)
    out, pos, i, hunks = [], 0, 0, 0
    while i < len(lines):
        m = HUNK_RE.match(lines[i])
        if not m:
            i += 1
            continue
        hunks += 1
        start = int(m.group(1)) - (0 if m.group(2) == "0" else 1)
        if start < pos or start > len(old):
            raise Refused("hunk %d of the diff does not fit the current file" % hunks)
        out.extend(old[pos:start])
        pos = start
        i += 1
        while i < len(lines) and not lines[i].startswith("@@"):
            line = lines[i]
            tag, body = line[:1], line[1:]
            if line.startswith("\\"):
                if out and out[-1].endswith("\n"):
                    out[-1] = out[-1][:-1]
            elif tag in (" ", "-"):
                if pos >= len(old) or old[pos].rstrip("\n") != body.rstrip("\n"):
                    raise Refused("hunk %d of the diff does not match the current file" % hunks)
                if tag == " ":
                    out.append(old[pos])
                pos += 1
            elif tag == "+":
                out.append(body if body.endswith("\n") else body + "\n")
            elif line.startswith(("---", "+++", "diff ", "index ")):
                break
            elif line.strip() == "":
                if pos >= len(old) or old[pos].strip() != "":
                    raise Refused("hunk %d of the diff does not match the current file" % hunks)
                out.append(old[pos])
                pos += 1
            else:
                raise Refused("the diff has a line that is not part of a hunk: %s" % show(line.rstrip("\n"), 80))
            i += 1
    if not hunks:
        raise Refused("the diff has no hunk (`@@ -a,b +c,d @@`); give a unified diff, or the whole new file with --new")
    out.extend(old[pos:])
    return "".join(out)


# --------------------------------------------------------------------------------- the queue

def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_queue(qdir):
    os.makedirs(qdir, mode=0o700, exist_ok=True)
    ignore = os.path.join(qdir, ".gitignore")
    if not os.path.exists(ignore):
        with open(ignore, "w", encoding="utf-8") as fh:
            fh.write("*\n")


NEW_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)


def _create(path, data, mode):
    """Write `data` to a NEW file at path (O_EXCL | O_NOFOLLOW: an existing file or a planted
    symbolic link there is refused, never followed), with `mode`, flushed to disk. A failed write
    removes the half-written file."""
    try:
        fd = os.open(path, NEW_FILE, mode)
    except FileExistsError:
        raise Refused("`%s` already exists (a leftover or a planted file); remove it and try "
                      "again" % show(path, 200))
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.remove(path)
        except OSError:
            pass
        raise


def _write_private(path, text):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    _create(tmp, text.encode("utf-8"), 0o600)
    os.replace(tmp, path)


def propose(root, rel, new_text, reason, now=None):
    """Write a proposal for `rel` in root's queue; return it (a dict). The target is only read."""
    reason = (reason or "").strip()
    if not reason or "\n" in reason or "\r" in reason:
        raise Refused("give a one-line --reason (why the change is needed)")
    if len(reason) > MAX_REASON:
        raise Refused("--reason is over %d characters; keep it to one line" % MAX_REASON)
    path = resolve_target(root, rel)
    if len(new_text.encode("utf-8")) > MAX_BYTES:
        raise Refused("the new text is over %d bytes" % MAX_BYTES)
    current = read_bytes(path)
    old_text = None if current is None else decode(current, "`%s`" % rel)
    if old_text == new_text:
        raise Refused("the proposal changes nothing: `%s` already has that text" % rel)
    check_json(rel, new_text)
    now = now or _now()
    item = {"id": "P-%s-%s" % (now.strftime("%Y%m%d-%H%M%S"), secrets.token_hex(2)),
            "target": rel, "reason": reason, "base_sha256": sha256(current),
            "new_text": new_text, "created": _iso(now), "proposed_in": os.path.realpath(root)}
    denied = None
    for qdir in queue_dirs(root):
        try:
            _ensure_queue(qdir)
            _write_private(os.path.join(qdir, item["id"] + ".json"), json.dumps(item, indent=1) + "\n")
        except OSError as exc:
            if not (isinstance(exc, PermissionError) or exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS)):
                raise
            denied = exc
            continue
        item["queue"] = qdir
        item["diff"] = diff_lines(rel, old_text, new_text)
        return item
    raise Refused(sandbox.write_denied_text("harness-propose", denied) or "cannot write the proposal queue")


def load(qdir, pid):
    """The pending proposal `pid`, its fields type-checked (the file is untrusted), or Refused."""
    if not isinstance(pid, str) or not ID_RE.match(pid):
        raise Refused("`%s` is not a proposal id (P-YYYYMMDD-HHMMSS-xxxx; see harness-propose list)" % show(pid, 60))
    path = os.path.join(qdir, pid + ".json")
    try:
        with open(path, encoding="utf-8") as fh:
            item = json.load(fh)
    except FileNotFoundError:
        raise Refused("no pending proposal %s (harness-propose list)" % pid)
    except ValueError:
        raise Refused("proposal %s is not valid JSON; drop it and propose again" % pid)
    ok = (isinstance(item, dict) and item.get("id") == pid and isinstance(item.get("target"), str)
          and isinstance(item.get("reason"), str) and isinstance(item.get("new_text"), str)
          and (item.get("base_sha256") is None or (isinstance(item.get("base_sha256"), str)
                                                   and re.match(r"^[0-9a-f]{64}$", item["base_sha256"]))))
    if not ok:
        raise Refused("proposal %s has missing or wrong fields; drop it and propose again" % pid)
    return item


def pending(qdir):
    """[proposal] waiting in qdir, oldest first; unreadable files are skipped."""
    try:
        names = sorted(n for n in os.listdir(qdir) if n.endswith(".json"))
    except OSError:
        return []
    out = []
    for n in names:
        try:
            out.append(load(qdir, n[:-5]))
        except Refused:
            continue
    return out


def state(root, item):
    """("ready" | "stale" | "refused", detail) for applying `item` in root now."""
    try:
        path = resolve_target(root, item["target"])
        current = read_bytes(path)
    except Refused as exc:
        return "refused", str(exc)
    if sha256(current) != item["base_sha256"]:
        return "stale", "`%s` changed since the proposal was made" % item["target"]
    return "ready", ""


def prepare(root, item):
    """Everything apply needs, checked: (path, current bytes, diff lines). Refused when the target
    is not allowed, changed since the proposal, or the new text is not valid."""
    rel = item["target"]
    path = resolve_target(root, rel)
    current = read_bytes(path)
    if sha256(current) != item["base_sha256"]:
        raise Refused("`%s` changed since the proposal was made (it is no longer byte-identical); "
                      "ask for a new proposal against the current file" % rel)
    old_text = None if current is None else decode(current, "`%s`" % rel)
    if len(item["new_text"].encode("utf-8")) > MAX_BYTES:
        raise Refused("the new text is over %d bytes" % MAX_BYTES)
    check_json(rel, item["new_text"])
    return path, current, diff_lines(rel, old_text, item["new_text"])


RISKY_SETTINGS = ("hooks", "apiKeyHelper", "statusLine", "env", "permissions.allow",
                  "permissions.defaultMode", "enabledPlugins", "extraKnownMarketplaces")
_MISSING = object()


def _json_or_empty(text):
    try:
        data = json.loads(text) if text is not None else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _key(data, dotted):
    for part in dotted.split("."):
        if not isinstance(data, dict) or part not in data:
            return _MISSING
        data = data[part]
    return data


FRONT_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:")


def _frontmatter(text):
    """{top-level key: its lines} of a skill file's YAML frontmatter ({} when it has none)."""
    lines = (text or "").splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    out, key = {}, None
    for line in lines[1:]:
        if line.strip() == "---":
            return out
        m = FRONT_KEY_RE.match(line)
        if m:
            key = m.group(1)
        out.setdefault(key or "", []).append(line)
    return out


def risky_changes(rel, old_text, new_text):
    """The names of what this change touches that runs commands or grants access: the risky keys
    of a settings*.json file, or the changed frontmatter keys of a project skill file."""
    kind = target_kind(rel)
    if kind == "settings":
        old, new = _json_or_empty(old_text), _json_or_empty(new_text)
        return [k for k in RISKY_SETTINGS if _key(old, k) != _key(new, k)]
    if kind == "project skill":
        old, new = _frontmatter(old_text), _frontmatter(new_text)
        return sorted("frontmatter " + (k or "(start)") for k in set(old) | set(new) if old.get(k) != new.get(k))
    return []


def warning_lines(rel, old_text, new_text):
    names = risky_changes(rel, old_text, new_text)
    if not names:
        return []
    return ["WARNING: this change touches %s: settings that run commands or grant access. Read those "
            "lines closely." % show(", ".join(names), 400)]


# ------------------------------------------------------------------------------- apply (gated)
#
# The write needs an _Approval that only _ask_code mints, after the person typed the code shown on
# /dev/tty, bound to one review and used once. A seatbelt, not a lock: see the module docstring.

CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
CODE_LEN = 4
SESSION_ENV = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT")
CLAUDE_NAMES = ("claude", "claude.exe")


class _Approval:
    __slots__ = ()


_issued = {}                     # id(approval) -> (approval, review): live, one-shot approvals


class _Review:
    """What apply showed the person: the proposal, the target path, the bytes it was made against."""

    def __init__(self, qdir, item, path, current):
        self.qdir, self.item, self.path, self.current = qdir, item, path, current


def _is_claude_path(path):
    """True when a path names a `claude` executable: a path segment equal to claude (the native
    layout .../claude/versions/x.y.z, an IDE's .../native-binary/claude). claude-notes is not."""
    return any(seg in CLAUDE_NAMES for seg in str(path).split("/"))


def session_reason(env=None, ancestry=None):
    """Why this process looks like part of a Claude Code session, or None. ancestry() returns one
    entry per ancestor: its command line, or (argv[0], command line)."""
    env = os.environ if env is None else env
    for name in SESSION_ENV:
        if env.get(name):
            return "%s is set" % name
    for entry in (ancestry() if ancestry else parent_commands()):
        argv0, args = entry if isinstance(entry, tuple) else (None, entry)
        words = args.split()
        if argv0 is None:
            argv0 = words[0] if words else ""
        if (_is_claude_path(argv0) or (len(words) > 1 and os.path.basename(words[1]) in CLAUDE_NAMES)
                or "@anthropic-ai/claude-code" in args):
            return "a Claude Code process started it"
    return None


def _ps(pid, column):
    p = subprocess.run(["ps", "-o", "ppid=", "-o", column + "=", "-p", str(pid)],
                       capture_output=True, text=True, timeout=2)
    line = p.stdout.strip()
    if p.returncode != 0 or not line:
        return None, ""
    ppid, _, text = line.partition(" ")
    return ppid, text.strip()


def parent_commands(limit=32):
    """(argv[0], command line) of each ancestor of this process; [] when ps is missing or fails.
    argv[0] comes from /proc/<pid>/cmdline (Linux) or ps comm (macOS: the full path, spaces
    included), each read in its own call, so a space in one column never shifts the other."""
    out, pid = [], os.getppid()
    for _ in range(limit):
        if pid <= 1:
            break
        try:
            ppid, args = _ps(pid, "command")
            if ppid is None:
                break
            argv0 = None
            try:
                with open("/proc/%d/cmdline" % pid, "rb") as fh:
                    argv0 = fh.read().split(b"\0")[0].decode("utf-8", "replace") or None
            except OSError:
                argv0 = _ps(pid, "comm")[1] or None
        except (OSError, subprocess.SubprocessError):
            break
        out.append((argv0, args) if argv0 else args)
        try:
            pid = int(ppid)
        except ValueError:
            break
    return out


def _stdin_is_tty():
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _open_tty():
    return (open("/dev/tty", "r", encoding="utf-8", errors="replace"),
            open("/dev/tty", "w", encoding="utf-8", errors="replace"))


def _gate():
    if not _stdin_is_tty():
        raise Refused("apply needs a real terminal (stdin is not one). Run it yourself, in your own "
                      "terminal outside Claude Code (VS Code: Ctrl+` opens one)")
    why = session_reason()
    if why:
        raise Refused("apply runs only outside Claude Code (%s). Open your own terminal and run "
                      "it there" % why)


def _review(root, qdir, pid, out):
    """Load and check proposal `pid`, print what will change (warnings above the diff)."""
    item = load(qdir, pid)
    path, current, diff = prepare(root, item)
    old_text = None if current is None else decode(current, "`%s`" % item["target"])
    out("Proposal %s: %s" % (pid, show(item["reason"], MAX_REASON)))
    out("Target: %s%s" % (path, " (new file)" if current is None else ""))
    out("Proposed: %s%s" % (show(item.get("created") or "?", 40),
                            "" if os.path.realpath(str(item.get("proposed_in") or "")) == os.path.realpath(root)
                            else " in another checkout: %s" % show(item.get("proposed_in") or "?", 200)))
    out("Invisible and control characters are shown as <U+XXXX>.")
    for line in warning_lines(item["target"], old_text, item["new_text"]):
        out(line)
    out("")
    for line in diff:
        out(line)
    out("")
    return _Review(qdir, item, path, current)


def _ask_code(review):
    """Show a random code on /dev/tty (never stdout, which a tool captures) and read it back there.
    Returns a one-shot approval for this review only when the typed code matches, else None."""
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LEN))
    try:
        tty_in, tty_out = _open_tty()
    except (OSError, ValueError) as exc:
        raise Refused("cannot open your terminal (/dev/tty: %s); run this in a real terminal "
                      "window" % exc.__class__.__name__)
    try:
        with tty_in, tty_out:
            tty_out.write("To apply this change to %s, type this code and press Enter "
                          "(anything else cancels): %s\n> " % (review.path, code))
            tty_out.flush()
            answer = tty_in.readline()
    except (OSError, ValueError, KeyboardInterrupt):
        return None
    if answer.strip().upper() != code:
        return None
    approval = _Approval()
    _issued[id(approval)] = (approval, review)
    return approval


def _commit(review, approval):
    """Write the reviewed text. Needs the approval _ask_code minted for this very review; it is
    consumed here, so it works once. Refused before any file is touched otherwise."""
    held = _issued.pop(id(approval), None) if approval is not None else None
    if held is None or held[0] is not approval or held[1] is not review:
        raise Refused("apply needs the code typed on your terminal for this proposal; nothing changed")
    item, path, current, qdir = review.item, review.path, review.current, review.qdir
    pid = item["id"]
    now_bytes = read_bytes(path)                      # the file may have moved while you read
    if sha256(now_bytes) != item["base_sha256"] or now_bytes != current:
        raise Refused("`%s` changed while you were reading; nothing changed" % item["target"])
    done = os.path.join(qdir, APPLIED)
    if os.path.islink(done):
        raise Refused("`%s` is a symbolic link; remove it and run apply again" % show(done, 200))
    os.makedirs(done, mode=0o700, exist_ok=True)
    backup = os.path.join(done, pid + ".bak") if current is not None else ""
    if backup and os.path.lexists(backup):
        raise Refused("`%s` already exists; remove it and run apply again" % show(backup, 200))
    mode = os.stat(path).st_mode & 0o777 if current is not None else 0o644
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.harness-propose.%d.tmp" % (path, os.getpid())
    record_path = os.path.join(done, pid + ".json")
    rtmp = "%s.%d.tmp" % (record_path, os.getpid())
    record = dict(item, applied=_iso(_now()), applied_to=path, backup=backup)
    _create(tmp, item["new_text"].encode("utf-8"), mode)
    made = [tmp]
    try:                                              # every file that can be refused comes first
        _create(rtmp, (json.dumps(record, indent=1) + "\n").encode("utf-8"), 0o600)
        made.append(rtmp)
        if backup:                                    # the whole backup first, then its name
            btmp = "%s.%d.tmp" % (backup, os.getpid())
            _create(btmp, current, 0o600)
            try:
                os.link(btmp, backup)                 # refuses an existing name, never follows it
            except FileExistsError:
                raise Refused("`%s` already exists; remove it and run apply again" % show(backup, 200))
            finally:
                os.remove(btmp)
        os.replace(tmp, path)
    except BaseException:
        for name in made:
            if os.path.lexists(name):
                os.remove(name)
        raise
    os.replace(rtmp, record_path)
    os.remove(os.path.join(qdir, pid + ".json"))
    return path, backup


def apply_in_terminal(root, pid, out):
    """The one way to apply proposal `pid` to root's checkout: in a real terminal outside Claude
    Code, after the diff, once the person types back the code shown on /dev/tty. out(line) prints.
    Returns (target path, backup path or "" for a new file). Refused on any failed check."""
    _gate()
    qdir, _ = locate(root, pid)
    review = _review(root, qdir, pid, out)
    approval = _ask_code(review)
    if approval is None:
        raise Refused("not confirmed; nothing changed")
    return _commit(review, approval)


def locate(root, pid):
    """(queue folder, proposal) for pending `pid` in root's queues, or Refused."""
    last = None
    for qdir in queue_dirs(root, every=True):
        try:
            return qdir, load(qdir, pid)
        except Refused as exc:
            last = exc
            if not str(exc).startswith("no pending proposal"):
                raise
    raise last


def pending_all(root):
    """[proposal] waiting in all of root's queues, oldest first."""
    items = [i for d in queue_dirs(root, every=True) for i in pending(d)]
    return sorted(items, key=lambda i: i["id"])


def drop(qdir, pid):
    """Delete pending proposal `pid` (the target is untouched)."""
    load(qdir, pid)
    os.remove(os.path.join(qdir, pid + ".json"))


def restore_hint(path, backup):
    return "cp %s %s" % (backup, path) if backup else "rm %s" % path
