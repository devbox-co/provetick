"""docs-lint ids: dated ids that two branches cannot pick twice, the lesson list, and the lessons index.

    docs-lint ids [--root DIR] new lesson|decision|changelog <slug> [--title T] [--today YYYY-MM-DD]
    docs-lint ids [--root DIR] list [lessons|decisions] [--open] [--json]
    docs-lint ids [--root DIR] index [--check]
    docs-lint ids [--root DIR] check

new lesson     <paths.lessons>/L-YYYYMMDD-<slug>.md (Status OPEN), then regenerates the index.
               Before writing it lists up to 5 existing lessons with similar titles: when one is
               the same problem, add a recurrence note there instead (delete the new file).
new decision   <paths.decisions>/YYYYMMDD-<slug>.md (Status proposed).
new changelog  <paths.changelog>/YYYY-MM-DD-<slug>.md; when paths.changelog is a single .md file,
               a dated `## YYYY-MM-DD: <title>` section is appended to it instead.
               A new file is refused when the path exists in the tree or in `git log --all`
               (another branch took it); choose another slug.
list           ID | title | area | status, then the counts (lessons N, open K, cap C). Status is
               OPEN, PROMOTED, SUPERSEDED or RETIRED; `harness-learn retire|promote|supersede`
               changes it (and regenerates the index), `harness-learn triage` suggests which.
index          writes paths.lessonsIndex (default <brain>/LESSONS.md), a table generated from the
               lesson files ("generated, do not edit"). --check: exit 1 when it is out of date,
               writes nothing. paths.lessonsIndex "" turns the index off.
check          docs-lint brain's ids, index and inbox-cap checks.
Offline: reads the tree and local git history, never the network; writes only what `new` and
`index` say. Exit: 0 ok, 1 refused / check failed / index out of date, 2 usage.
"""
import os, sys  # noqa: E401

import argparse  # noqa: E402
import datetime  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402

from harness_lib import brain, errors  # noqa: E402

STOP = {"that", "this", "with", "from", "when", "then", "than", "they", "were", "have", "been", "into",
        "only", "does", "while", "which", "their", "there", "about", "after", "before", "never", "again"}


def words(text):
    return {w for w in re.findall(r"[a-z0-9]{4,}", text.lower()) if w not in STOP}


def similar(lessons, title):
    q = words(title)
    scored = []
    for e in lessons:
        n = len(q & words(e["title"]))
        if n >= 2 and e["id"]:
            scored.append((-n, e["id"], e["title"], e["status"]))
    return [(i, t, s) for _, i, t, s in sorted(scored)[:5]]


def decision_text(title, date):
    return ("# %s\n\n> Status: proposed\n> Date: %s\n> Owner: TODO\n> Decided by: TODO\n\n## Context\n\n- TODO\n\n"
            "## Decision\n\n- TODO\n\n## Options considered\n\n1. TODO\n\n## Consequences\n\n- TODO\n\n"
            "## Confirmation\n\n- TODO\n" % (title, date))


def changelog_text(title, date):
    return ("# %s — %s\n\n**Who:** TODO\n**What changed:** TODO\n**Why:** TODO\n**Evidence:** TODO\n"
            % (date, title))


def write_index(root, cfg, check_only=False):
    """-> (rel, changed) ; rel '' when the index is off (brain.write_index)."""
    return brain.write_index(root, cfg, check_only=check_only)


def cmd_new(a, root, cfg):
    if not brain.SLUG_RE.match(a.slug) or len(a.slug) > 60:
        print("docs-lint ids: slug %r must be lowercase words joined by hyphens (a-z, 0-9, at most 60)" % a.slug,
              file=sys.stderr)
        return 2
    today = a.today or datetime.date.today()
    ymd, iso = today.strftime("%Y%m%d"), today.isoformat()
    title = " ".join((a.title or a.slug.replace("-", " ").capitalize()).split())
    p = cfg["paths"]
    rows = []
    if a.kind == "lesson":
        if not p["lessons"]:
            print("docs-lint ids: paths.lessons is empty in the profile", file=sys.stderr)
            return 2
        ident = "L-%s-%s" % (ymd, a.slug)
        rel, text = "%s/%s.md" % (p["lessons"], ident), brain.lesson_text(ident, title, iso)
        rows = similar(brain.load_lessons(root, cfg), title + " " + a.slug.replace("-", " "))
    elif a.kind == "decision":
        ident = "%s-%s" % (ymd, a.slug)
        rel, text = "%s/%s.md" % (p["decisions"], ident), decision_text(title, iso)
    else:
        if p["changelog"].endswith(".md"):
            path = os.path.join(root, p["changelog"])
            sep = ""
            if os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as fh:
                    cur = fh.read()
                sep = "" if cur.endswith("\n\n") else ("\n" if cur.endswith("\n") else "\n\n")
            os.makedirs(os.path.dirname(path) or root, exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(sep + "## %s: %s\n\n**Who:** TODO\n**What changed:** TODO\n**Why:** TODO\n**Evidence:** TODO\n"
                         % (iso, title))
            print("appended a %s entry to %s" % (iso, p["changelog"]))
            return 0
        ident = "%s-%s" % (iso, a.slug)
        rel, text = "%s/%s.md" % (p["changelog"], ident), changelog_text(title, iso)
    if rows:
        print("Similar existing lessons (if one is the same problem, add a recurrence note there instead):")
        for i, t, s in rows:
            print("  %s  %s  [%s]" % (i, t, s))
    if os.path.exists(os.path.join(root, rel)):
        print("docs-lint ids: %s already exists; choose another slug" % rel, file=sys.stderr)
        return 1
    commit = (brain.git(root, "log", "--all", "-1", "--format=%h", "--", rel) or "").strip()
    if commit:
        print("docs-lint ids: %s exists in another branch's history (commit %s); choose another slug" % (rel, commit),
              file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
    with open(os.path.join(root, rel), "x", encoding="utf-8") as fh:
        fh.write(text)
    print("created %s" % rel)
    if a.kind == "lesson":
        idx, changed = write_index(root, cfg)
        if idx:
            print("regenerated %s" % idx if changed else "%s already current" % idx)
    return 0


def decision_rows(root, cfg):
    d = os.path.join(root, cfg["paths"]["decisions"])
    rows = []
    for fn in sorted(os.listdir(d)) if cfg["paths"]["decisions"] and os.path.isdir(d) else []:
        if not fn.endswith(".md") or fn in brain.SKIP_LESSON_FILES:
            continue
        title, status = fn[:-3], ""
        lines = brain.read_lines(os.path.join(d, fn))[:12]
        if lines and lines[0].startswith("# "):
            title = lines[0][2:].strip()
        for ln in lines:
            m = re.match(r"^>\s*Status\s*:\s*(.*)", ln, re.I)
            if m:
                status = m.group(1).strip()
                break
        rows.append({"id": fn[:-3], "title": title, "status": status})
    return rows


def cmd_list(a, root, cfg):
    out = {}
    if a.what in (None, "lessons"):
        rows = [{"id": e["id"] or e["rel"], "title": e["title"], "area": e["area"], "status": e["status"],
                 "date": e["date"]} for e in brain.load_lessons(root, cfg)]
        n_open = sum(r["status"] == "OPEN" for r in rows)
        out["lessons"] = {"total": len(rows), "open": n_open, "cap": cfg["brain"].get("openLessonCap", 25),
                          "rows": [r for r in rows if r["status"] == "OPEN"] if a.open else rows}
    if a.what in (None, "decisions"):
        rows = decision_rows(root, cfg)
        out["decisions"] = {"total": len(rows), "rows": rows}
    if a.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    if "lessons" in out:
        print("ID | lesson | area | status")
        for r in out["lessons"]["rows"]:
            print("%s | %s | %s | %s" % (r["id"], r["title"], r["area"], r["status"]))
        print("lessons %d, open %d, cap %d" % (out["lessons"]["total"], out["lessons"]["open"], out["lessons"]["cap"]))
    if "decisions" in out:
        print("ID | decision | status")
        for r in out["decisions"]["rows"]:
            print("%s | %s | %s" % (r["id"], r["title"], r["status"]))
        print("decisions %d" % out["decisions"]["total"])
    return 0


def cmd_index(a, root, cfg):
    rel, changed = write_index(root, cfg, check_only=a.check)
    if not rel:
        print("docs-lint ids: paths.lessonsIndex is empty: the index is off")
        return 0
    if a.check:
        print("%s is %s" % (rel, "out of date: run `docs-lint ids index`" if changed else "current"))
        return 1 if changed else 0
    print("wrote %s" % rel if changed else "%s already current" % rel)
    return 0


def cmd_check(root, cfg):
    lint = brain.Lint(root, cfg)
    only = ["ids", "index", "inbox-cap"]
    totals = brain.report(lint, lint.run(set(only)), False, 0, only)
    return 1 if totals["ERROR"] else 0


def build_parser():
    ap = argparse.ArgumentParser(prog="docs-lint ids", description="Collision-free dated ids, the lesson list and index.")
    ap.add_argument("--root", default=None, help="project root (default: CLAUDE_PROJECT_DIR, else the git top level)")
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("new")
    p.add_argument("kind", choices=["lesson", "decision", "changelog"])
    p.add_argument("slug")
    p.add_argument("--title")
    p.add_argument("--today", type=datetime.date.fromisoformat, default=None, help="YYYY-MM-DD (tests)")
    p = sub.add_parser("list")
    p.add_argument("what", nargs="?", choices=["lessons", "decisions"])
    p.add_argument("--open", action="store_true")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("index")
    p.add_argument("--check", action="store_true", help="exit 1 when out of date; write nothing")
    sub.add_parser("check")
    return ap


def main(argv=None):
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 0 if not e.code else 2
    if not a.cmd:
        ap.print_usage(sys.stderr)
        return 2
    root = brain.root_from(a.root)
    cfg = brain.settings(root)
    if a.cmd == "new":
        return cmd_new(a, root, cfg)
    if a.cmd == "list":
        return cmd_list(a, root, cfg)
    if a.cmd == "index":
        return cmd_index(a, root, cfg)
    return cmd_check(root, cfg)
