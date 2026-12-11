"""Verify baselines: what a tier's checks fail on a clean tree of the base branch tip.

`verify --baseline` runs a tier's checks in a clean worktree of the base ref's tip and saves one
record per tier here; `verify` compares a failing tier with it, and `ticket-state done-check`
re-checks the record a ticket's verify line names (and that the base ref has not moved).

Store: <plugin data>/baselines/<repo key>/<tier>.json, the repo key a hash of the repo's git common
dir (every worktree of one clone shares it). A record:
    {"tier", "ref", "tip" (40 hex), "config" (hash of the tier's check entries), "at",
     "result" (PASSED|FAILED), "checks": {name: {"exit": int, "items": {key: count}, "files": [path]}},
     "mac"}
Only FAILED checks are listed. No output text is stored: a failure line is kept as a hash.
Integrity: "mac" is an HMAC-SHA256 of the rest of the record with a per-machine key
(<plugin data>/baselines/key, 32 random bytes made on the first save, mode 0600); load() returns
None for a record without a valid mac, so a record written or edited by hand is never trusted. The
whole baselines folder is a harness control (profile.self_protect_hit: a write asks, a subagent's is
denied). Someone who reads the key and computes a mac on purpose is not stopped by this; the guard
on the folder is the first line, the mac the second.
Freshness: fetch_tip() runs `git fetch` for a remote-tracking base ref (timeout FETCH_TIMEOUT) and
returns its tip, or an error when the fetch fails: a baseline is only as current as that fetch.

Failure fingerprint of one failed check (failure_items): the multiset of
  - "file:<path>"  per output line that names a repo file (one per line and file), and
  - "line:<hash>"  per output line that names a repo file or a failure word (FAIL, ERROR, error, ...),
after both run roots are stripped and timings, hex addresses and timestamps are masked. A ticket's
failing check matches the baseline when it failed there too with the same exit code and its multiset
is contained in the baseline's (no new line, no higher count). Python 3.9 stdlib only.
"""

import datetime
import hashlib
import hmac
import json
import os
import re
import subprocess

from harness_lib import errors

FAIL_WORD = re.compile(r"\b(FAIL|FAILED|FAILURE|ERROR|ERRORS|Error|error|errors|failed|failure|failures)\b")
TOKEN = re.compile(r"[^\s\"'`(),;<>\[\]{}|=]+")
MASKS = (
    (re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?"), "<ts>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<hex>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|s|sec|secs|seconds)\b"), "<t>"),
)
REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
FETCH_TIMEOUT = 20
_FETCHED = {}


def _git(cwd, *args):
    p = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=cwd, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
    return p.returncode, p.stdout.decode("utf-8", "replace").strip()


def repo_key(repo):
    rc, out = _git(repo, "rev-parse", "--git-common-dir")
    path = os.path.realpath(os.path.join(repo, out)) if rc == 0 and out else os.path.realpath(repo)
    return hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _root():
    return os.path.join(errors.data_dir(), "baselines")


def _dir(repo):
    return os.path.join(_root(), repo_key(repo))


def _key(create=False):
    """The per-machine HMAC key (bytes), or None when it does not exist (and create is False)."""
    path = os.path.join(_root(), "key")
    try:
        with open(path, "rb") as fh:
            key = fh.read().strip()
        return key if len(key) >= 32 else None
    except OSError:
        if not create:
            return None
    os.makedirs(_root(), exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _key(False)
    with os.fdopen(fd, "wb") as fh:
        fh.write(os.urandom(32).hex().encode("ascii"))
    return _key(False)


def _mac(key, rec):
    body = {k: v for k, v in rec.items() if k != "mac"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


def _path(repo, tier):
    if not re.match(r"^[a-z][a-z0-9_-]*$", tier or ""):
        return None
    return os.path.join(_dir(repo), tier + ".json")


def load(repo, tier):
    """The record for `tier`, or None (missing or unreadable)."""
    p = _path(repo, tier)
    try:
        with open(p, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError, TypeError):
        return None
    if not (isinstance(rec, dict) and rec.get("tier") == tier and isinstance(rec.get("checks"), dict)
            and SHA_RE.match(str(rec.get("tip") or "")) and isinstance(rec.get("ref"), str)):
        return None
    key = _key()
    if not key or not isinstance(rec.get("mac"), str) or not hmac.compare_digest(rec["mac"], _mac(key, rec)):
        return None
    return rec


def save(repo, rec):
    p = _path(repo, rec["tier"])
    os.makedirs(os.path.dirname(p), exist_ok=True)
    rec = dict(rec)
    rec["mac"] = _mac(_key(create=True), rec)
    tmp = "%s.tmp-%d" % (p, os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=1, sort_keys=True)
    os.replace(tmp, p)
    return p


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def config_hash(entries):
    """Hash of a tier's raw check entries from the profile (a changed check voids the baseline)."""
    raw = json.dumps(entries if isinstance(entries, list) else [], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def repo_files(cwd):
    """Repo-relative paths in a tree: tracked plus untracked, not ignored."""
    p = subprocess.run(["git", "-c", "core.quotePath=false", "ls-files", "-z", "-c", "-o", "--exclude-standard"],
                       cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return set(x for x in p.stdout.decode("utf-8", "replace").split("\0") if x)


def _roots(root):
    out = []
    for r in (root, os.path.realpath(root)):
        r = r.rstrip("/") + "/"
        if r not in out and r != "/":
            out.append(r)
    return sorted(out, key=len, reverse=True)


def _normalize(line, roots):
    for r in roots:
        line = line.replace(r, "")
    for rx, sub in MASKS:
        line = rx.sub(sub, line)
    return " ".join(line.split())


def _files_in(line, files):
    found = []
    for tok in TOKEN.findall(line):
        cand = tok.split(":", 1)[0]
        while cand.startswith("./"):
            cand = cand[2:]
        cand = cand.rstrip(".")
        if cand in files and cand not in found:
            found.append(cand)
    return found


def failure_items(output, root, files):
    """(items {key: count}, files [path]) for one failed check's full output run in `root`."""
    roots = _roots(root)
    items, seen_files = {}, []
    for raw in (output or "").splitlines():
        line = _normalize(raw, roots)
        if not line:
            continue
        named = _files_in(line, files)
        if not named and not FAIL_WORD.search(line):
            continue
        key = "line:" + hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()[:16]
        items[key] = items.get(key, 0) + 1
        for f in named:
            items["file:" + f] = items.get("file:" + f, 0) + 1
            if f not in seen_files:
                seen_files.append(f)
    return items, sorted(seen_files)


def new_items(items, base_items):
    """Keys of `items` that the baseline lacks or has fewer of."""
    return sorted(k for k, n in items.items() if n > int((base_items or {}).get(k, 0)))


def describe_new(keys):
    files = [k[5:] for k in keys if k.startswith("file:")]
    lines = len([k for k in keys if k.startswith("line:")])
    parts = []
    if lines:
        parts.append("%d failure line%s" % (lines, "" if lines == 1 else "s"))
    if files:
        parts.append("file%s %s" % ("" if len(files) == 1 else "s", ", ".join(files[:5]) + (" ..." if len(files) > 5 else "")))
    return " and ".join(parts) or "nothing comparable"


def tip_of(repo, ref):
    """The commit `ref` names now, or None."""
    if not isinstance(ref, str) or not REF_RE.match(ref) or ref.startswith("-"):
        return None
    rc, out = _git(repo, "rev-parse", "--verify", "-q", ref + "^{commit}")
    return out if rc == 0 and SHA_RE.match(out or "") else None


def fetch_tip(repo, ref, timeout=FETCH_TIMEOUT):
    """(tip, None) after `git fetch` of a remote-tracking `ref` (a local branch is read as it is),
    or (None, why) when the ref is unusable or the fetch fails or times out. Once per process."""
    if (repo, ref) in _FETCHED:
        return _FETCHED[(repo, ref)]
    out = (None, "%s is not a branch" % ref)
    if isinstance(ref, str) and REF_RE.match(ref) and not ref.startswith("-"):
        rc, full = _git(repo, "rev-parse", "--symbolic-full-name", ref)
        full = full.splitlines()[0] if rc == 0 and full else ""
        if full.startswith("refs/heads/"):
            out = (tip_of(repo, ref), None)
        elif full.startswith("refs/remotes/"):
            rc, names = _git(repo, "remote")
            remotes = sorted((n for n in names.splitlines() if full.startswith("refs/remotes/%s/" % n)),
                             key=len, reverse=True)
            if not remotes:
                out = (None, "%s has no configured remote to fetch from" % ref)
            else:
                remote = remotes[0]
                branch = full[len("refs/remotes/%s/" % remote):]
                env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="true", SSH_ASKPASS="true")
                try:
                    p = subprocess.run(["git", "fetch", "--quiet", "--no-tags", remote,
                                        "+refs/heads/%s:%s" % (branch, full)], cwd=repo, env=env,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, timeout=timeout)
                    ok, why = p.returncode == 0, "git fetch exit %d" % p.returncode
                except subprocess.TimeoutExpired:
                    ok, why = False, "git fetch timed out after %ds" % timeout
                except OSError:
                    ok, why = False, "git fetch could not start"
                tip = tip_of(repo, ref) if ok else None
                out = (tip, None) if tip else (None, "could not fetch %s (%s)" % (ref, why if not ok else "no commit"))
    _FETCHED[(repo, ref)] = out
    return out
