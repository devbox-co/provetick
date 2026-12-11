"""Every checkout of one git repository with what a cleanup needs to know (bin/harness-worktrees,
harness-doctor's worktrees line).

    inventory(cwd, main_branches=("main", "master"), session_id=None, deadline=None)
        -> {"main_checkout", "default", "complete", "worktrees": [item, ...]} or None (not a repo)

Each item: path, branch ("" when detached), head, main (the main checkout), locked, missing (the
folder is gone), state ("merged" into the default branch, "pushed" = every commit is on a remote,
"local" = has commits no remote holds, "unknown"), uncommitted (count of `git status --porcelain`
lines: changed and untracked, not ignored; None when not checked), created_by ("this session",
"other", "main checkout"), removable and reason.

The prune rule (removable): not the main checkout, not the checkout that holds the caller's cwd,
not locked, folder present, merged or pushed, 0 uncommitted, and the path inside
<main>/.claude/worktrees/ or ../<repo>-wt/ (path components, so ../<repo>-wt-old does not count).
Branches are never judged for deletion here.

Default branch: refs/remotes/origin/HEAD, else the first of main_branches that exists on origin,
else locally. created_by "this session" only when Claude Code's subagent transcript for an
`agent-<id>` worktree sits under <config>/projects/*/<session_id>/subagents/ (the file is never
opened; <config> is CLAUDE_CONFIG_DIR, else ~/.claude); everything else is "other".

Offline and read-only: git runs with --no-optional-locks (checkouts.git). Never raises on git
errors. A deadline (time.monotonic()) stops the per-worktree status calls; the rest are "not
checked" and complete is False. Python 3.9 stdlib only.
"""

import glob
import os
import re
import time

from harness_lib import checkouts

AGENT_RE = re.compile(r"^agent-[0-9a-f]{6,40}$")


def _git(cwd, *args, timeout=5.0):
    return checkouts.git(cwd, *args, timeout=timeout)


def parse_porcelain(text):
    """[{path, head, branch, detached, locked, prunable, bare}] from `git worktree list --porcelain`."""
    out, cur = [], None
    for line in text.splitlines() + [""]:
        if not line.strip():
            if cur:
                out.append(cur)
            cur = None
            continue
        key, _, value = line.partition(" ")
        if key == "worktree":
            cur = {"path": value, "head": "", "branch": "", "detached": False, "locked": False,
                   "prunable": False, "bare": False}
        elif cur is None:
            continue
        elif key == "HEAD":
            cur["head"] = value.strip()
        elif key == "branch":
            ref = value.strip()
            cur["branch"] = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref
        elif key == "detached":
            cur["detached"] = True
        elif key == "locked":
            cur["locked"] = True
        elif key == "prunable":
            cur["prunable"] = True
        elif key == "bare":
            cur["bare"] = True
    return out


def default_ref(cwd, main_branches=("main", "master")):
    """(ref to test against, short name) or (None, None)."""
    rc, out = _git(cwd, "symbolic-ref", "-q", "refs/remotes/origin/HEAD")
    if rc == 0 and out.strip():
        ref = out.strip()
        return ref, ref[len("refs/remotes/"):]
    for prefix, short in (("refs/remotes/origin/", "origin/"), ("refs/heads/", "")):
        for name in main_branches or ():
            if not isinstance(name, str) or not name or "*" in name:
                continue
            rc, _ = _git(cwd, "rev-parse", "-q", "--verify", prefix + name + "^{commit}")
            if rc == 0:
                return prefix + name, short + name
    return None, None


def _within(path, folder):
    try:
        return os.path.commonpath([path, folder]) == folder and path != folder
    except ValueError:
        return False


def allowed_folders(main):
    """The folders prune may remove from: <main>/.claude/worktrees and <parent>/<repo>-wt."""
    if not main:
        return []
    return [os.path.join(main, ".claude", "worktrees"),
            os.path.join(os.path.dirname(main), os.path.basename(main) + "-wt")]


def config_dir():
    return os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")


def created_by(path, session_id, main_flag=False):
    if main_flag:
        return "main checkout"
    name = os.path.basename(path)
    if session_id and AGENT_RE.match(name) and "/" not in session_id and not glob.has_magic(session_id):
        hits = glob.glob(os.path.join(glob.escape(config_dir()), "projects", "*", session_id, "subagents",
                                      name + ".jsonl"))
        if hits:
            return "this session"
    return "other"


def _uncommitted(path, timeout=10.0):
    rc, out = _git(path, "status", "--porcelain", "--untracked-files=normal", timeout=timeout)
    if rc != 0:
        return None
    return sum(1 for ln in out.splitlines() if ln.strip())


def inventory(cwd, main_branches=("main", "master"), session_id=None, deadline=None, here=None):
    """See the module doc. `here` is the checkout the caller stands in (default: cwd's toplevel)."""
    rc, out = _git(cwd, "worktree", "list", "--porcelain")
    if rc != 0:
        return None
    items = [w for w in parse_porcelain(out)]
    if not items:
        return None
    main = None
    first = items[0]
    if not first["bare"]:
        main = os.path.realpath(first["path"])
    here = os.path.realpath(here) if here else checkouts.toplevel(cwd)
    ref, short = default_ref(main or cwd, main_branches)
    merged = set()
    if ref:
        rc, out = _git(main or cwd, "for-each-ref", "--merged=" + ref, "--format=%(objectname)", "refs/heads/")
        merged = set(out.split()) if rc == 0 else set()
    rc, out = _git(main or cwd, "rev-list", "--branches", "--not", "--remotes")
    unpushed = set(out.split()) if rc == 0 else None
    rc, out = _git(main or cwd, "remote")
    has_remote = rc == 0 and bool(out.strip())
    folders = [os.path.realpath(f) if os.path.isdir(f) else f for f in allowed_folders(main)]
    complete = True
    result = []
    for w in items:
        if w["bare"]:
            continue
        path = os.path.realpath(w["path"]) if os.path.exists(w["path"]) else os.path.normpath(w["path"])
        is_main = path == main
        missing = not os.path.isdir(path)
        head = w["head"]
        if not head or set(head) == {"0"}:
            state = "unknown"
        elif head in merged or (ref and w["detached"] and _git(main or cwd, "merge-base", "--is-ancestor",
                                                              head, ref)[0] == 0):
            state = "merged"
        elif unpushed is not None and has_remote and head not in unpushed and (
                not w["detached"] or not _git(main or cwd, "rev-list", "-n1", head, "--not", "--remotes")[1].strip()):
            state = "pushed"
        else:
            state = "local"
        count = None
        if not missing:
            left = None if deadline is None else deadline - time.monotonic()
            if left is not None and left <= 0.05:
                complete = False
            else:
                count = _uncommitted(path, timeout=10.0 if left is None else min(10.0, left))
                if count is None and left is not None:
                    complete = False
        item = {"path": path, "branch": w["branch"], "head": head, "main": is_main, "locked": w["locked"],
                "missing": missing, "state": state, "uncommitted": count,
                "created_by": created_by(path, session_id, is_main)}
        item["removable"], item["reason"] = verdict(item, here, folders, short)
        result.append(item)
    return {"main_checkout": main, "default": short, "complete": complete, "worktrees": result}


def verdict(item, here, folders, default_name):
    """(removable, why) for one inventory item."""
    if item["main"]:
        return False, "main checkout"
    if here and item["path"] == here:
        return False, "you are in it"
    if item["missing"]:
        return False, "folder is gone (`git worktree prune` clears the record)"
    if item["locked"]:
        return False, "locked"
    if item["uncommitted"] is None:
        return False, "not checked (time)"
    if item["uncommitted"]:
        return False, "%d uncommitted file(s)" % item["uncommitted"]
    if item["state"] not in ("merged", "pushed"):
        return False, "not merged and not pushed"
    if not any(_within(item["path"], f) for f in folders):
        return False, "outside .claude/worktrees/ and ../<repo>-wt/"
    if item["state"] == "merged":
        return True, "merged into %s, clean" % (default_name or "the default branch")
    return True, "pushed, clean"


def summary(inv):
    """(checkouts, removable, dirty) counts."""
    ws = inv["worktrees"] if inv else []
    return (len(ws), sum(1 for w in ws if w["removable"]),
            sum(1 for w in ws if not w["main"] and (w["uncommitted"] or 0) > 0))
