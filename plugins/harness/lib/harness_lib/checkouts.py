"""Git checkouts: which checkout a path lies in, and the checkouts of one repository with the copies
of a ticket file they hold.

Which checkout (guard-bash, guard-files; #70): a subagent's write into another checkout (a worktree
of the project's repo such as `<repo>-wt/*` or `.claude/worktrees/*`, the main checkout, or a
checkout of a different repo) gets no decision of its own: the auto-mode classifier judges it. Only
that checkout's harness controls, the paths the project's protectedPaths name there and plan approval
lines in its tickets are judged, relative to the checkout's folder. A path in no repo, in the home
folder's own repo (dotfiles) or any git error gives no checkout. Git is asked once per folder
(`rev-parse --show-toplevel`), cached for the process (`checkout_of`, `rel_in`).

Checkouts of one repo (completion-gate, harness-worktrees; #48): a ticket is often closed in a linked
worktree (its own branch, PR open) while the main checkout still has the older, active copy. Tools
that judge a ticket ask here which checkouts hold it (`worktrees`, `ticket_path`, `latest_copy`).
`bin/ticket-state` `id_taken_elsewhere` walks the same `git worktree list --porcelain` output.

Offline: reads only the local repository and the worktree folders. Never raises; git missing or
failing gives None or an empty list. Python 3.9 stdlib only.
"""

import datetime
import os
import re
import subprocess

from . import hookio, profile

GIT_ENV_DROP = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_OBJECT_DIRECTORY")
FRONT_KEY = re.compile(r"^(status|updated):[ \t]*(.*?)[ \t]*$", re.M)
CLOSED_RANK = {"abandoned": 3, "done": 3, "done-pending": 2}


def git(cwd, *args, timeout=3.0):
    """(returncode, stdout) of `git <args>` in cwd with the caller's GIT_DIR and friends removed;
    returncode is None when git cannot run."""
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C")
    for key in GIT_ENV_DROP:
        env.pop(key, None)
    try:
        p = subprocess.run(["git", "--no-optional-locks"] + list(args), cwd=cwd, env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None, ""
    return p.returncode, p.stdout.decode("utf-8", "replace")


def toplevel(path):
    """Realpath of the checkout that contains `path`, or None (not a folder, not in a repository)."""
    if not path or not os.path.isdir(path):
        return None
    rc, out = git(path, "rev-parse", "--show-toplevel")
    return os.path.realpath(out.strip()) if rc == 0 and out.strip() else None


def worktrees(root):
    """Realpaths of every checkout of root's repository (`git worktree list --porcelain`: the main
    one first), skipping folders that no longer exist; [] when git fails."""
    rc, out = git(root, "worktree", "list", "--porcelain")
    if rc != 0:
        return []
    seen = []
    for line in out.splitlines():
        if line.startswith("worktree "):
            path = os.path.realpath(line[len("worktree "):].strip())
            if os.path.isdir(path) and path not in seen:
                seen.append(path)
    return seen


def ticket_path(checkout, work, tid):
    """The file of ticket `tid` in `checkout` (<work>/active first, then <work>/archive), or None."""
    for where in ("active", "archive"):
        p = os.path.join(checkout, work, where, tid + ".md")
        if os.path.isfile(p):
            return p
    return None


def front(path):
    """{"status", "updated"} from a ticket file's frontmatter (missing keys are "")."""
    got = {"status": "", "updated": ""}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            head = fh.read(8192)
    except OSError:
        return got
    if head.startswith("---"):
        for key, value in FRONT_KEY.findall(head.split("\n---", 1)[0]):
            got[key] = value.strip("'\"")
    return got


def _when(value):
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return datetime.datetime.min


def ticket_copies(checkouts, work, tid):
    """[(checkout, path, frontmatter)] for each checkout, in the given order, that holds `tid`."""
    out = []
    for co in checkouts:
        p = ticket_path(co, work, tid)
        if p:
            out.append((co, p, front(p)))
    return out


def latest_copy(checkouts, work, tid):
    """The copy last written: (checkout, path) with the newest `updated`; on a tie the more closed
    status (done/abandoned, then done-pending), then the earlier checkout in `checkouts` (put the
    session's own first). None when no checkout holds the ticket."""
    copies = ticket_copies(checkouts, work, tid)
    if not copies:
        return None
    best = max(enumerate(copies), key=lambda ic: (_when(ic[1][2]["updated"]),
                                                  CLOSED_RANK.get(ic[1][2]["status"], 0), -ic[0]))
    return best[1][0], best[1][1]


# Which checkout a path lies in (#70)

_CACHE = {}


def _fold(path):
    return profile.fold_name(path) if profile.CASE_FOLD else path


def _nearest_folder(path):
    p = os.path.normpath(path)
    while not os.path.isdir(p):
        parent = os.path.dirname(p)
        if parent == p:
            return None
        p = parent
    return os.path.realpath(p)


def checkout_of(path):
    """The folder of the git checkout that holds the absolute `path` (it need not exist: its
    nearest existing folder is asked), or None (no repo, inside a `.git` folder, the home folder's
    own repo, or a git error)."""
    folder = _nearest_folder(path) if path else None
    if not folder:
        return None
    if folder not in _CACHE:
        rc, out, _ = hookio.run(["git", "-C", folder, "rev-parse", "--path-format=absolute", "--show-toplevel"],
                                timeout=2)
        out = out.strip() if rc == 0 else ""
        top = os.path.realpath(out) if out and "\n" not in out else None
        if top and _fold(top) == _fold(os.path.realpath(profile.home_dir())):
            top = None
        _CACHE[folder] = top
    return _CACHE[folder]


def rel_in(path, top):
    """POSIX path of `path` relative to the checkout folder `top` ("" for the folder itself), or
    None when it lies outside (compared as written and through realpath)."""
    for form in dict.fromkeys([os.path.normpath(path), os.path.realpath(path)]):
        rel = hookio.rel_to_root(form, top)
        if rel is not None:
            return rel
    return None
