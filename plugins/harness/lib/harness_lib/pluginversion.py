"""Which harness version this session runs, which one is installed for this project, and which one
the marketplace copy on this machine holds (issue #60).

A running Claude Code session keeps the plugin copy it started with; an update installs a newer
copy that only a restart (VS Code: Reload Window) loads. harness-doctor, the session-start banner
and the status line all say so through restart_text():

    running_version()                        # plugin.json of this copy, "0.0.0" when unreadable
    installed_version(root, main=None)       # this project's installed_plugins.json record
    marketplace_version(mkt)                 # <plugins root>/marketplaces/<mkt>/... plugin.json
    restart_text(running, installed)         # one plain sentence, or None
    note_session(session_id, version, ddir)  # session-start: the version this session runs
    session_version(session_id, ddir)        # the status line (it runs the newest copy) reads it

"Installed for this project" is the record whose projectPath is the project folder, else the main
checkout's record (a linked worktree), else a user-scope record; another project's record never
counts (it may be older or newer for its own reasons). The session note keeps a hashed session id
and a version only. Paths: HARNESS_INSTALLED_PLUGINS moves installed_plugins.json; the plugins root
is CLAUDE_CODE_PLUGIN_CACHE_DIR, else ~/.claude/plugins. Never raises. Python 3.9 stdlib only.
"""

import hashlib
import json
import os
import re
import time

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SESSION_FILE = "session-version.json"
SESSION_DAYS = 14
SESSION_MAX = 500


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _version(v):
    return v if isinstance(v, str) and VERSION_RE.match(v) else None


def version_tuple(v):
    out = []
    for part in re.split(r"[.+-]", str(v or "0.0.0"))[:3]:
        out.append(int(part) if part.isdigit() else 0)
    while len(out) < 3:
        out.append(0)
    return tuple(out)


def plugins_root():
    return os.environ.get("CLAUDE_CODE_PLUGIN_CACHE_DIR") or os.path.join(
        os.path.expanduser("~"), ".claude", "plugins")


def registry_path():
    return os.environ.get("HARNESS_INSTALLED_PLUGINS") or os.path.join(plugins_root(), "installed_plugins.json")


def running_version(plugin_root=None):
    data = _read_json(os.path.join(plugin_root or PLUGIN_ROOT, ".claude-plugin", "plugin.json"))
    return _version(data.get("version") if isinstance(data, dict) else None) or "0.0.0"


def harness_records(registry):
    """[(key, record)] for every harness@<marketplace> record in installed_plugins.json data."""
    plugins = registry.get("plugins") if isinstance(registry, dict) else None
    out = []
    for key, recs in (plugins.items() if isinstance(plugins, dict) else []):
        if isinstance(key, str) and key.startswith("harness@"):
            for rec in recs if isinstance(recs, list) else [recs]:
                if isinstance(rec, dict):
                    out.append((key, rec))
    return out


def main_checkout(root):
    """The main checkout of a linked worktree, from its .git file (no git call); else None."""
    dotgit = os.path.join(root, ".git")
    if not os.path.isfile(dotgit):
        return None
    try:
        with open(dotgit, encoding="utf-8") as fh:
            first = fh.readline().strip()
        if not first.startswith("gitdir:"):
            return None
        gitdir = os.path.normpath(os.path.join(root, first[len("gitdir:"):].strip()))
        common = gitdir
        if os.path.isfile(os.path.join(gitdir, "commondir")):
            with open(os.path.join(gitdir, "commondir"), encoding="utf-8") as fh:
                common = os.path.normpath(os.path.join(gitdir, fh.read().strip()))
        if os.path.basename(common) != ".git":
            return None
        return os.path.realpath(os.path.dirname(common))
    except (OSError, ValueError):
        return None


def project_record(root, main=None, registry=None):
    """This project's harness record: projectPath == root, else == the main checkout, else a
    user-scope record; None when there is none."""
    if registry is None:
        registry = _read_json(registry_path())
    real = os.path.realpath(root)
    main = os.path.realpath(main) if main else main_checkout(real)
    tiers = {0: [], 1: [], 2: []}
    for _, rec in harness_records(registry):
        path = rec.get("projectPath")
        if isinstance(path, str) and path:
            rp = os.path.realpath(path)
            if rp == real:
                tiers[0].append(rec)
            elif main and rp == main:
                tiers[1].append(rec)
        elif rec.get("scope") in ("user", None):
            tiers[2].append(rec)
    for n in (0, 1, 2):
        if tiers[n]:
            return max(tiers[n], key=lambda r: version_tuple(record_version(r)))
    return None


def record_version(rec):
    """The record's "version", else its installPath's plugin.json version; None when neither."""
    v = _version(rec.get("version")) if isinstance(rec, dict) else None
    if v:
        return v
    path = rec.get("installPath") if isinstance(rec, dict) else None
    if isinstance(path, str) and path:
        data = _read_json(os.path.join(path, ".claude-plugin", "plugin.json"))
        return _version(data.get("version") if isinstance(data, dict) else None)
    return None


def installed_version(root, main=None, registry=None):
    try:
        rec = project_record(root, main=main, registry=registry)
        return record_version(rec) if rec else None
    except Exception:
        return None


def marketplace_version(mkt):
    """The harness version in this machine's copy of marketplace `mkt` (known_marketplaces.json
    installLocation, else <plugins root>/marketplaces/<mkt>), or None."""
    if not mkt:
        return None
    known = _read_json(os.path.join(plugins_root(), "known_marketplaces.json"))
    rec = known.get(mkt) if isinstance(known, dict) else None
    loc = rec.get("installLocation") if isinstance(rec, dict) else None
    loc = loc if isinstance(loc, str) and loc else os.path.join(plugins_root(), "marketplaces", mkt)
    manifest = _read_json(os.path.join(loc, ".claude-plugin", "marketplace.json"))
    src = None
    for p in (manifest.get("plugins") if isinstance(manifest, dict) else None) or []:
        if isinstance(p, dict) and p.get("name") == "harness" and isinstance(p.get("source"), str):
            src = p["source"]
    if not src:
        return None
    pj = _read_json(os.path.join(loc, src, ".claude-plugin", "plugin.json"))
    return _version(pj.get("version") if isinstance(pj, dict) else None)


RESTART_FIX = "restart Claude Code (VS Code: run Reload Window) to use it"


def restart_text(running, installed):
    """"harness X is installed for this project, this session runs Y: ..." when installed > running."""
    if not _version(installed) or not _version(running):
        return None
    if version_tuple(installed) <= version_tuple(running):
        return None
    return "harness %s is installed for this project, this session runs %s: %s" % (installed, running, RESTART_FIX)


def status_part(running, installed):
    """The short status-line form, or ""."""
    if not restart_text(running, installed):
        return ""
    return "⚠ harness %s installed: restart Claude Code / Reload Window" % installed


def _hash(session_id):
    return hashlib.sha256(str(session_id).encode("utf-8", "replace")).hexdigest()[:12]


def note_session(session_id, version, data_dir, now=None):
    """Remember the version this session runs (keyed by a hash of the session id). Never raises;
    False when nothing was written."""
    try:
        if not isinstance(session_id, str) or not session_id or not _version(version) or not data_dir:
            return False
        now = time.time() if now is None else now
        path = os.path.join(data_dir, SESSION_FILE)
        data = _read_json(path)
        data = data if isinstance(data, dict) else {}
        keep = {k: v for k, v in data.items() if isinstance(v, dict) and isinstance(v.get("at"), (int, float))
                and now - v["at"] < SESSION_DAYS * 86400}
        keep[_hash(session_id)] = {"version": version, "at": now}
        if len(keep) > SESSION_MAX:
            keep = dict(sorted(keep.items(), key=lambda kv: -kv[1]["at"])[:SESSION_MAX])
        os.makedirs(data_dir, exist_ok=True)
        tmp = "%s.%d.tmp" % (path, os.getpid())
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(keep, fh)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def session_version(session_id, data_dir):
    """The version note_session recorded for this session, or None."""
    if not isinstance(session_id, str) or not session_id or not data_dir:
        return None
    data = _read_json(os.path.join(data_dir, SESSION_FILE))
    entry = data.get(_hash(session_id)) if isinstance(data, dict) else None
    return _version(entry.get("version")) if isinstance(entry, dict) else None
