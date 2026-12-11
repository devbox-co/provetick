"""docs-lint docs: relative markdown links and #anchors across the repository's tracked .md files.

    docs-lint docs [--root DIR] [--paths a.md b.md] [--json] [--summary] [--baseline N]

RULES  missing-file    a relative `[t](path)`, `![t](path)` or `[ref]: path` whose file or folder
                       is not tracked by git (a link that leaves the repository counts as missing);
       missing-anchor  `path.md#anchor` or `#anchor` with no matching heading. GitHub slugs:
                       lowercase, punctuation and emoji dropped except - and _, spaces to -,
                       repeats get -1, -2; `<a name|id="x">` counts; case is ignored.
SKIPPED  links in fenced code and inline code; http(s)/mailto/other schemes; absolute `/...`
         links; anchors on non-.md targets (`file.ts#L10`).
SCANNED  every tracked .md except node_modules/, files named .env*, and profile `docs.exclude`
         globs (e.g. ["vendor/**", "tests/**/fixtures/**"]).
BASELINE --baseline N, else profile `docs.brokenLinkBaseline` (a number), else profile
         `docs.baselineFile` (a file whose first number is N). With a baseline, exit 1 only when
         the count is above it, so old breakage does not block while new breakage does.
OUTPUT   `path:line: kind: target` per finding, then `TOTAL: N broken (files X, anchors Y)`.
EXIT     0 no findings or N <= baseline; 1 findings (N > baseline); 2 usage or git error.
Read-only (`git ls-files`), no network, Python 3.9 stdlib.
"""
import os, sys  # noqa: E401

import argparse  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
from urllib.parse import unquote  # noqa: E402

from harness_lib import brain, errors  # noqa: E402

ALWAYS_EXCLUDE = ["**/node_modules/**"]


def git_ls_files(root):
    p = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, timeout=120)
    if p.returncode != 0:
        raise RuntimeError("git ls-files failed in %s" % root)
    return [f for f in p.stdout.decode("utf-8", "surrogateescape").split("\0") if f]


class Repo:
    def __init__(self, root, files):
        self.root, self.files = root, set(files)
        self.dirs = set()
        for f in self.files:
            d = os.path.dirname(f)
            while d and d not in self.dirs:
                self.dirs.add(d)
                d = os.path.dirname(d)
        self._anchors = {}

    def exists(self, rel):
        return rel == "" or rel in self.files or rel in self.dirs

    def read(self, rel):
        with open(os.path.join(self.root, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def anchors(self, rel):
        if rel not in self._anchors:
            try:
                self._anchors[rel] = brain.heading_anchors(self.read(rel))
            except OSError:
                self._anchors[rel] = set()
        return self._anchors[rel]


def iter_links(text):
    lines = text.split("\n")
    mask = brain.fence_mask(lines)
    for i, ln in enumerate(lines):
        if mask[i] or ("](" not in ln and "]:" not in ln):
            continue
        for _, _, raw in brain.find_links(ln):
            yield i + 1, raw.strip()


def rule_links(repo, rel, text):
    for line_no, raw in iter_links(text):
        if not brain.is_relative(raw):
            continue
        path, suffix = brain.split_target(raw)
        anchor = suffix[1:].split("?")[0] if suffix.startswith("#") else ""
        if not path:
            target = rel
        else:
            target = brain.resolve_link(rel, path)
            if target is None or not repo.exists(target):
                yield line_no, "missing-file", raw
                continue
        if anchor and target.endswith(".md") and target in repo.files:
            if unquote(anchor).lower() not in repo.anchors(target):
                yield line_no, "missing-anchor", raw


def scan(repo, paths):
    findings = []
    for rel in paths:
        try:
            text = repo.read(rel)
        except OSError:
            continue
        for line_no, kind, target in rule_links(repo, rel, text):
            findings.append({"file": rel, "line": line_no, "kind": kind, "target": target})
    return findings


def baseline_from(root, cfg, arg):
    """-> (N or None, where it came from)."""
    if arg is not None:
        return arg, "--baseline"
    d = cfg["docs"]
    v = d.get("brokenLinkBaseline")
    if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
        return v, "profile docs.brokenLinkBaseline"
    f = str(d.get("baselineFile") or "").strip()
    if f:
        try:
            with open(os.path.join(root, f), encoding="utf-8") as fh:
                m = re.search(r"\d+", fh.read())
            if m:
                return int(m.group(0)), "baseline file %s" % f
        except OSError:
            pass
    return None, ""


def main(argv=None):
    ap = argparse.ArgumentParser(prog="docs-lint docs", description="Check relative markdown links and anchors (read-only).")
    ap.add_argument("--root", default=None, help="repository root (default: CLAUDE_PROJECT_DIR, else the git top level)")
    ap.add_argument("--paths", nargs="+", help="only check these tracked .md files")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--summary", action="store_true", help="print only the TOTAL line")
    ap.add_argument("--baseline", type=int, help="exit 1 only when the finding count is above N")
    a = ap.parse_args(argv)
    root = brain.root_from(a.root)
    cfg = brain.settings(root)
    try:
        files = git_ls_files(root)
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        print("docs-lint docs: %s (not a git repository? use --root)" % e, file=sys.stderr)
        return 2
    repo = Repo(root, files)
    exclude = ALWAYS_EXCLUDE + list(cfg["docs"].get("exclude") or [])
    if a.paths:
        paths = []
        for p in a.paths:
            rel = os.path.relpath(os.path.realpath(p), root) if os.path.isabs(p) else os.path.normpath(p)
            rel = rel.replace(os.sep, "/")
            if not rel.endswith(".md") or rel not in repo.files:
                print("docs-lint docs: not a tracked .md file: %s" % p, file=sys.stderr)
                return 2
            paths.append(rel)
    else:
        paths = sorted(f for f in repo.files if f.endswith(".md") and not os.path.basename(f).startswith(".env")
                       and not brain.glob_match(f, exclude))
    findings = scan(repo, paths)
    t = {"total": len(findings), "files": sum(f["kind"] == "missing-file" for f in findings),
         "anchors": sum(f["kind"] == "missing-anchor" for f in findings)}
    base, src = baseline_from(root, cfg, a.baseline)
    if a.json:
        print(json.dumps({"findings": findings, "totals": t, "baseline": base}, indent=2))
    else:
        if not a.summary:
            for f in findings:
                print("%s:%d: %s: %s" % (f["file"], f["line"], f["kind"], f["target"]))
        print("TOTAL: %d broken (files %d, anchors %d)%s" % (t["total"], t["files"], t["anchors"],
              "; baseline %d (%s)" % (base, src) if base is not None else ""))
    if base is not None:
        return 1 if t["total"] > base else 0
    return 1 if findings else 0
