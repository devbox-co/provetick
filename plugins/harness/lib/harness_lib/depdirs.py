"""Dependency folders a verify check needs (#66): is node_modules (or the profile's folder) there?

A new git worktree has no node_modules, and `npx tsc` / `vitest` there fail with a misleading npm
ENOTDIR error. verify marks such a check NOT AVAILABLE with the fix; harness-doctor warns. The
folders are verify.baselineDependencyDirs when the profile lists them, else node_modules when the
repo root has a package.json. A check needs a folder when it runs a node package tool (npx, npm,
pnpm, yarn, bun, node, tsc, vitest, jest, eslint ...) and node_modules is in the list, or when its
program path starts inside the folder (.venv/bin/pytest). Install commands never need it.
Python 3.9 stdlib only.
"""

import os

NODE_TOOLS = {"npx", "npm", "pnpm", "yarn", "bun", "bunx", "node", "tsc", "vitest", "jest", "eslint",
              "prettier", "vite", "mocha", "playwright"}
INSTALL_WORDS = {"install", "i", "ci", "add", "remove", "rm", "uninstall", "update", "init", "dlx", "create"}
NO_LOCAL_FLAGS = {"--yes", "-y", "-p", "--package"}


def dirs(repo, prof):
    """Folder names (repo-relative, no ..) the checks may need."""
    v = prof.get("verify") if isinstance(prof.get("verify"), dict) else {}
    raw = v.get("baselineDependencyDirs")
    if isinstance(raw, list):
        out = [d.strip("/") for d in raw if isinstance(d, str) and d.strip("/") and ".." not in d.split("/")]
        if out:
            return out
    return ["node_modules"] if os.path.isfile(os.path.join(repo, "package.json")) else []


def present(repo, name):
    return os.path.isdir(os.path.join(repo, name))


def missing(repo, prof):
    """The listed folders that are absent (or a broken link) in repo."""
    return [d for d in dirs(repo, prof) if not present(repo, d)]


def missing_for(repo, prof, cmd):
    """The absent folders this argv needs, [] when it needs none."""
    if not cmd:
        return []
    want = dirs(repo, prof)
    if not want:
        return []
    prog = cmd[0]
    base = os.path.basename(prog)
    out = []
    for d in want:
        if prog.startswith(d + "/") or prog.startswith("./" + d + "/"):
            needs = True
        elif d == "node_modules" and base in NODE_TOOLS:
            rest = [a for a in cmd[1:] if not a.startswith("-")]
            needs = not (base in ("npm", "pnpm", "yarn", "bun", "bunx") and rest and rest[0] in INSTALL_WORDS) \
                and not (base == "npx" and any(a in NO_LOCAL_FLAGS for a in cmd[1:]))
        else:
            needs = False
        if needs and not present(repo, d):
            out.append(d)
    return out


def fix_text(names, main=None):
    """The fix line for absent folders; `main` = the main checkout's folder when this is a worktree."""
    shown = ", ".join(names)
    link = ""
    if main and all(os.path.isdir(os.path.join(main, n)) for n in names):
        link = " or link it from the main checkout (ln -s %s %s)" % (
            " ".join(os.path.join(main, n) for n in names), ".")
    return ("install the dependencies here (npm install)%s; name the folders in the profile's "
            "verify.baselineDependencyDirs if %s is not the one" % (link, shown))
