"""Find and read the project's env files (default .env.local) for tools and agents.

The profile's envFiles key names them: `local` (default .env.local) is the main file, `also` (list
of paths, default []) adds more. A git worktree (including a subagent's) does not have gitignored
env files, so each one falls back to the main checkout's copy through `git rev-parse
--git-common-dir`. Values are returned to the calling tool only; nothing here prints a value.

    from harness_lib import envfile
    p = envfile.find(root)          # the `local` file: absolute path or None
    envfile.files(root)             # every env file found: `local` first, then `also` in order
    env = envfile.read(root)        # {KEY: value} merged; `local` wins, then earlier `also` entries
    envfile.names(root)             # sorted key names from every file, safe to print
    envfile.secret_values(root)     # every secret-named value of every file (duplicates kept)
    envfile.scan_values(root)       # the same for the files envFiles.valueScan names ([] when off)

secret_values keeps only values a leak check should look for: a key NAME that looks secret
(SECRET, KEY, TOKEN, PASSWORD, ...), not a public-looking name (VITE_, NEXT_PUBLIC_, ANON,
PUBLISHABLE, PUBLIC, SITE_KEY), a value of 12+ characters that is not a plain URL or host with no
credentials, a UUID, an e-mail address or a path. A key set in two files with two values gives both.
envFiles.valueScan: true scans every file above; a list of paths scans those; anything else is off.
"""

import os
import re

from harness_lib import hookio, profile

MIN_SECRET_VALUE = 12
SECRET_NAME = re.compile(r"(?i)SECRET|KEY|TOKEN|PASSWORD|PASSWD|PASS|PWD|AUTH|PRIVATE|CREDENTIAL|"
                         r"DATABASE_URL|DB_URL|DSN|CONN")
PUBLIC_NAME = re.compile(r"(?i)^(?:VITE_|NEXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_)|ANON|PUBLISHABLE|PUBLIC|SITE_KEY")
UUID_RE = re.compile(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
EMAIL_RE = re.compile(r"^[^@\s/]+@[^@\s/]+\.[A-Za-z]{2,}$")
URL_NO_CRED = re.compile(r"(?i)^(?:[a-z][a-z0-9+.-]*://[^\s@/]+(?:/[^\s@]*)?|"
                         r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}(?::\d+)?(?:/[^\s@]*)?)$")


def _conf(root):
    conf = profile.load(root).get("envFiles")
    return conf if isinstance(conf, dict) else {}


def _local_rel(conf):
    return conf.get("local") or ".env.local"


def _rel_list(value):
    """The non-empty strings of a list; anything else gives []."""
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str) and v.strip()]


def _resolve(rels, root):
    out = []
    for rel in rels:
        p = hookio.main_checkout_file(rel, root)
        if p and p not in out:
            out.append(p)
    return out


def find(root=None):
    root = root or hookio.project_root()
    return hookio.main_checkout_file(_local_rel(_conf(root)), root)


def files(root=None):
    """Absolute paths of every env file found: `local` first, then each `also` entry."""
    root = root or hookio.project_root()
    conf = _conf(root)
    return _resolve([_local_rel(conf)] + _rel_list(conf.get("also")), root)


def configured(root=None):
    """Real paths of the configured env files in this checkout, found or not, so a scanner can skip
    them as targets whatever their names. [] unless the profile lists `also` files or turns
    `valueScan` on (so a profile with neither keeps the scan targets it had)."""
    root = root or hookio.project_root()
    conf = _conf(root)
    also, listed = _rel_list(conf.get("also")), _rel_list(conf.get("valueScan"))
    if not also and not listed and conf.get("valueScan") is not True:
        return []
    rels = [_local_rel(conf)] + also + listed
    return [os.path.realpath(os.path.join(root, r)) for r in rels]


def parse(text):
    return dict(parse_pairs(text))


def parse_pairs(text):
    """[(KEY, value)] in file order (a key set twice appears twice)."""
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        if key:
            pairs.append((key, val))
    return pairs


def _read_file(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return parse_pairs(fh.read())
    except OSError:
        return []


def read(root=None):
    env = {}
    for p in reversed(files(root)):
        env.update(_read_file(p))
    return env


def all_values(root=None):
    """Every value of every env file, shadowed ones included (read() keeps only the winning value
    of a key set twice); for redaction, where a value that lost the merge must still be hidden."""
    out = []
    for p in files(root):
        for _, value in _read_file(p):
            if value not in out:
                out.append(value)
    return out


def names(root=None):
    return sorted(read(root))


def is_secret_candidate(name, value):
    """True when NAME looks secret and VALUE is worth looking for in outgoing text."""
    if len(value) < MIN_SECRET_VALUE:
        return False
    if not SECRET_NAME.search(name) or PUBLIC_NAME.search(name):
        return False
    if UUID_RE.match(value) or EMAIL_RE.match(value) or URL_NO_CRED.match(value):
        return False
    if value.startswith(("/", "~", "./")):
        return False
    return True


def secret_values(root=None, paths=None):
    """Candidate values of every file in `paths` (default: files(root)), longest first, no repeats."""
    seen = set()
    for p in (files(root) if paths is None else paths):
        for name, value in _read_file(p):
            if is_secret_candidate(name, value):
                seen.add(value)
    return sorted(seen, key=lambda v: (-len(v), v))


def value_scan_files(root=None):
    """The files envFiles.valueScan names: every file for true, the listed ones for a list, else []."""
    root = root or hookio.project_root()
    setting = _conf(root).get("valueScan")
    if setting is True:
        return files(root)
    if isinstance(setting, list):
        return _resolve(_rel_list(setting), root)
    return []


def scan_values(root=None):
    paths = value_scan_files(root)
    return secret_values(root, paths) if paths else []
