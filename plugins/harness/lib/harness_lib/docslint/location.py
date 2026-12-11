"""docs-lint location: new Markdown files must live where the project allows them.

    docs-lint location [--since REF] [--include-untracked] [--root DIR]
    docs-lint location --all [--root DIR]

Reads the doc-locations file (profile paths.docLocations, default .claude/doc-locations.json):
{"allow_new_md": [globs], "frozen_ask": [globs], "legacy_roots": [globs]} (the same file and glob
semantics as the guard-files hook: `**` any depth, `*` and `?` within one segment, `[...]` a class).

--since REF  every .md ADDED since merge-base(REF, HEAD) (`git diff --diff-filter=A -M`; a rename
             is not an addition), plus untracked-but-not-ignored ones with --include-untracked,
             must match an allow_new_md glob. Default REF: origin/<first mainBranches entry> when
             it exists, else that local branch.
--all        informational: every tracked .md matching neither allow_new_md nor frozen_ask /
             legacy_roots (always exit 0).
EXIT  0 clean · 1 a file outside the allowed locations · 2 usage or git error ·
      3 NOT AVAILABLE (the doc-locations file is missing). Read-only, Python 3.9 stdlib.
"""
import os, sys  # noqa: E401

import argparse  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402

from harness_lib import brain, errors  # noqa: E402

MSG = "new .md file outside the allowed locations (allow_new_md in %s)"


def git(root, *args):
    p = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (args[0], " ".join(p.stderr.split())[:200]))
    return p.stdout


def zsplit(out):
    return [x for x in out.split("\0") if x]


def load_config(path):
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError("not a JSON object")
    for key in ("allow_new_md", "frozen_ask", "legacy_roots"):
        val = cfg.get(key, [])
        if not isinstance(val, list) or not all(isinstance(g, str) for g in val):
            raise ValueError("%s must be a list of glob strings" % key)
    return cfg


def default_since(root, cfg):
    for b in cfg["mainBranches"]:
        for ref in ("origin/" + b, b):
            if brain.git(root, "rev-parse", "--verify", "-q", ref + "^{commit}") is not None:
                return ref
    return "HEAD"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="docs-lint location", description="New Markdown files must be in allowed locations.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--since", metavar="REF", help="check .md files added since merge-base(REF, HEAD)")
    mode.add_argument("--all", action="store_true", help="informational report over all tracked .md")
    ap.add_argument("--include-untracked", action="store_true")
    ap.add_argument("--root", default=None, help="project root (default: CLAUDE_PROJECT_DIR, else the git top level)")
    a = ap.parse_args(argv)
    root = brain.root_from(a.root)
    cfg = brain.settings(root)
    rel = cfg["paths"]["docLocations"]
    try:
        loc = load_config(os.path.join(root, rel))
    except (OSError, ValueError) as e:
        print("docs-lint location: invalid %s: %s" % (rel, str(e)[:160]), file=sys.stderr)
        return 2
    if loc is None:
        print("docs-lint location: NOT AVAILABLE: %s is missing (profile paths.docLocations)" % rel)
        return 3
    allow = loc.get("allow_new_md", [])
    legacy = loc.get("frozen_ask", []) + loc.get("legacy_roots", [])
    msg = MSG % rel
    try:
        if a.all:
            tracked = sorted(f for f in zsplit(git(root, "-c", "core.quotepath=off", "ls-files", "-z"))
                             if f.lower().endswith(".md"))
            stray = [f for f in tracked if not brain.glob_match(f, allow) and not brain.glob_match(f, legacy)]
            for f in stray:
                print("%s: %s (informational)" % (f, msg))
            print("docs-lint location --all: %d tracked .md files, %d outside allowed and legacy locations"
                  % (len(tracked), len(stray)))
            return 0
        since = a.since or default_since(root, cfg)
        base = git(root, "merge-base", since, "HEAD").strip()
        files = zsplit(git(root, "-c", "core.quotepath=off", "diff", "--diff-filter=A", "-M", "--name-only", "-z",
                           base + "..HEAD"))
        if a.include_untracked:
            files += zsplit(git(root, "-c", "core.quotepath=off", "ls-files", "--others", "--exclude-standard", "-z"))
        files = sorted({f for f in files if f.lower().endswith(".md")})
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        print("docs-lint location: %s" % e, file=sys.stderr)
        return 2
    bad = [f for f in files if not brain.glob_match(f, allow)]
    for f in bad:
        print("%s: %s" % (f, msg))
    print("docs-lint location: %d added .md file(s) since %s, %d outside allowed locations" % (len(files), since, len(bad)))
    return 1 if bad else 0
