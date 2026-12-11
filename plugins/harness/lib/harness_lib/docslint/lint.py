"""docs-lint brain: generic structural checks for the project's docs ("the brain").

    docs-lint brain [--root DIR] [--json] [--today YYYY-MM-DD] [--code-ref HEAD] [--max-per-check 25]
               [--check CHECK]... [--no-extra] [--update-baseline]

Every path comes from the profile (`paths.*`, `records.handoff`, `brain.*`); see docs/LAYOUT.md.
CHECKS
  required-files      paths.systemTruth, paths.index, the routing file (paths.routing, default
                      <brain>/KNOWLEDGE_ROUTING.md) and brain.requiredFiles exist; the hand-off
                      file has the records.handoff section with a `NEXT EXACT ACTION:` line.
  header              each scanned doc has a `> Key:` line per brain.header.keys ({key: severity});
                      brain.header.strict globs make a miss an ERROR, .relaxed globs a WARN,
                      .skip globs are not checked (lesson files and the lessons index never are).
  links               relative links and backticked doc paths resolve (ERROR); a path under
                      brain.codeRoots is looked up at --code-ref (WARN when missing); a line
                      that says PLANNED / not yet created only WARNs.
  anchors             `doc.md#frag` and `#frag` links name a heading that exists (WARN).
  status-consistency  a routing-file link marked as done whose target's Status is DRAFT (ERROR);
                      a count of docs ACTIVE with Owner unassigned (WARN).
  stale               `> Last verified: YYYY-MM-DD` older than brain.staleDays (default 45) (WARN).
  overclaim           a "is fixed / now safe / was deployed / all done" claim with no evidence
                      (a backticked command, link, commit, #PR, exit 0, PASS/OK, "evidence",
                      "not verified") within brain.overclaimWindow lines (WARN), plus any
                      brain.overclaimPhrases regex (known-false phrases, WARN).
  append-only         brain.appendOnly files (and a single-file changelog): HEAD content must be
                      a prefix of the working copy (ERROR).
  ids                 lesson files are L-YYYYMMDD-<slug>.md with a matching id, real date and the
                      required fields (two shapes: bullets, or harness-learn's frontmatter);
                      decisions are YYYYMMDD-<slug>.md (older ones match brain.decisionNamePattern,
                      a regex with one number group, default ^(\d{4})-, numbered up to
                      brain.legacyMaxDecision); changelog files YYYY-MM-DD-<slug>.md; no
                      hand-kept "OPEN N of M" counts (ERROR).
  index               paths.lessonsIndex equals what `docs-lint ids index` generates (ERROR);
                      paths.lessonsIndex "" turns it off.
  inbox-cap           at most brain.openLessonCap (default 25) OPEN lessons (ERROR).
OPT-IN CHECKS  off unless the profile turns them on (then they run and print like the rest);
         `--check NAME` runs one even when it is off. See docs/LAYOUT.md "Opt-in checks".
  bare-refs           brain.bareRefs {enabled, severity WARN, skip}: a backticked bare `NAME.md`
                      that is not in the doc's folder, not a unique scanned doc name and not at
                      the repository root.
  routing             brain.routing {enabled, orphan ERROR, unreachable WARN, skip}: a scanned
                      doc no other doc links to, or one the routing file does not reach
                      (directly, through one folder README.md, or through a linked folder).
  <name>-contract     brain.contracts [{name, files, exclude, headings, headingsFrom, levels,
                      match, ordered, recommended, aliases, headerKeys, skipStatus, maxLines,
                      mustExist, severity}]: required sections per kind of doc; a bad entry is
                      a `contracts` ERROR.
  banned-words        brain.bannedWords {words, patterns, files, exclude, allowMarker,
                      fileAllowPattern, severity ERROR}: words or regexes that must not appear in
                      the instruction files (root files, .claude/**/*.md, instructions.files).
SCANNED  every .md under brain.scan (default [paths.docsRoot]) except paths.work/** and
         brain.exclude globs, plus brain.rootFiles (CLAUDE.md, AGENTS.md). Links, anchors and
         overclaims are not checked in brain.historical files (default: the changelog).
SUPPRESS `<!-- brain-lint: ignore <check>[ <check>...] -->` on the finding's line, or alone on the
         line before it. Every suppression is counted in the summary.
EXTRA CHECKS  profile brain.extraChecks: a list of argv lists (no shell), e.g.
         [["python3", "scripts/tools/docs-rules.py"]]. Each runs from the project root with
         BRAIN_LINT_EXTRA=1 set; its output is shown under `== extra: <argv>`, and a non-zero exit
         makes brain-lint exit 1. Skipped with --check, --no-extra, or when BRAIN_LINT_EXTRA=1
         (so an extra check that calls docs-lint brain cannot recurse). Timeout 120 s each.
BASELINE profile brain.baselineFile (a JSON file inside the project) lists known ERROR findings by
         check, file and message, with a count (no line numbers: an edit above a finding does not
         make it new). With it, only ERRORs not in it count: they print without `[baseline]`, and
         a summary line gives known, new and fixed. --update-baseline writes the file from this
         run's ERRORs (with --check, only those checks' entries are replaced) and exits 0; extra
         checks are not run. A file outside the project is a usage error; so is a file that is
         not a baseline, except for --update-baseline without --check, which rewrites it.
EXIT     0 no ERROR outside the baseline (WARNs allowed) and every extra check passed; 1 such an
         ERROR or a failed extra check; 2 usage. Read-only (read-only git plumbing only) except
         --update-baseline, which writes brain.baselineFile; no network, Python 3.9 stdlib.
"""
import os, sys  # noqa: E401

import argparse  # noqa: E402
import datetime  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402

from harness_lib import brain, errors  # noqa: E402

EXTRA_ENV = "BRAIN_LINT_EXTRA"
EXTRA_TIMEOUT = 120


def build_parser():
    ap = argparse.ArgumentParser(prog="docs-lint brain", description="Generic structural checks for the docs (read-only).")
    ap.add_argument("--root", default=None, help="project root (default: CLAUDE_PROJECT_DIR, else the git top level)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--today", type=datetime.date.fromisoformat, default=None, help="YYYY-MM-DD (tests)")
    ap.add_argument("--code-ref", default="HEAD", help="git ref for code paths (default HEAD)")
    ap.add_argument("--max-per-check", type=int, default=25, help="human output only; 0 = all")
    ap.add_argument("--check", action="append", metavar="CHECK",
                    help="run only this check (repeatable): " + ", ".join(brain.CHECKS + brain.OPT_CHECKS)
                    + " or a profile contract <name>-contract")
    ap.add_argument("--no-extra", action="store_true", help="do not run brain.extraChecks")
    ap.add_argument("--update-baseline", action="store_true",
                    help="write brain.baselineFile from this run's ERROR findings and exit 0")
    return ap


def extra_commands(cfg):
    """[(label, argv)] from brain.extraChecks; a bad entry is reported, not run."""
    out = []
    for i, item in enumerate(cfg["brain"].get("extraChecks") or []):
        if isinstance(item, dict):
            item = item.get("cmd")
        if isinstance(item, list) and item and all(isinstance(x, str) and x for x in item):
            out.append((" ".join(item), item))
        else:
            out.append(("extraChecks[%d]" % i, None))
    return out


def run_extras(root, cfg, as_json):
    """-> [{"cmd", "exit", "output"}]; output printed unless as_json."""
    results = []
    env = dict(os.environ)
    env[EXTRA_ENV] = "1"
    env["CLAUDE_PROJECT_DIR"] = root
    for label, argv in extra_commands(cfg):
        if argv is None:
            rc, text = 2, "not an argv list of strings: skipped"
        else:
            try:
                p = subprocess.run(argv, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   timeout=EXTRA_TIMEOUT)
                rc, text = p.returncode, p.stdout.decode("utf-8", "replace")
            except FileNotFoundError:
                rc, text = 127, "command not found: %s" % argv[0]
            except subprocess.TimeoutExpired:
                rc, text = 124, "timed out after %d s" % EXTRA_TIMEOUT
            except OSError as exc:
                rc, text = 126, "could not run (%s)" % exc.__class__.__name__
        results.append({"cmd": label, "exit": rc, "output": text})
        if not as_json:
            print("\n== extra: %s  (exit %d)%s" % (label, rc, "  ok" if rc == 0 else ""))
            if text.strip():
                print(text.rstrip("\n"))
    return results


def main(argv=None):
    a = build_parser().parse_args(argv)
    root = brain.root_from(a.root)
    if not os.path.isdir(root):
        print("docs-lint brain: no such directory %s" % root, file=sys.stderr)
        return 2
    cfg = brain.settings(root)
    known_checks = brain.known_checks(cfg)
    unknown = [c for c in a.check or [] if c not in known_checks]
    if unknown:
        print("docs-lint brain: unknown check %s (known: %s)" % (", ".join(unknown), ", ".join(known_checks)),
              file=sys.stderr)
        return 2
    try:
        bpath, brel = brain.baseline_path(root, cfg)
    except brain.BaselineError as exc:
        print("docs-lint brain: %s" % exc, file=sys.stderr)
        return 2
    try:
        known = brain.load_baseline(bpath, brel) if bpath else None
    except brain.BaselineError as exc:
        if not a.update_baseline:
            print("docs-lint brain: %s" % exc, file=sys.stderr)
            return 2
        if a.check:
            print("docs-lint brain: %s; run `docs-lint brain --update-baseline` without --check to rewrite the whole "
                  "file" % brel, file=sys.stderr)
            return 2
        known = None  # rewritten whole from this run
    if a.update_baseline and not bpath:
        print("docs-lint brain: --update-baseline needs brain.baselineFile in the profile (a path inside the "
              "project, e.g. docs/brain-lint-baseline.json)", file=sys.stderr)
        return 2
    lint = brain.Lint(root, cfg, today=a.today, code_ref=a.code_ref)
    only = [c for c in known_checks if c in (a.check or [])]
    findings = lint.run(set(only))
    listed = lint.active + [c for c in only if c not in lint.active]
    ran = set(only or lint.active)
    if a.update_baseline:
        text, rows = brain.baseline_text(findings, known, ran)
        os.makedirs(os.path.dirname(bpath), exist_ok=True)
        tmp = bpath + ".tmp-brain-lint"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, bpath)
        print("docs-lint brain: wrote %s: %d entr%s from %d ERROR finding(s) of %s"
              % (brel, rows, "y" if rows == 1 else "ies", sum(f["severity"] == "ERROR" for f in findings),
                 ", ".join(c for c in listed if c in ran)))
        return 0
    base = brain.apply_baseline(findings, known, ran) if bpath else None
    totals = brain.report(lint, findings, a.json, a.max_per_check, only)
    if base is not None and not a.json:
        if known is None:
            print("BASELINE: %s not found: every ERROR counts (write it with `docs-lint brain --update-baseline`)" % brel)
        else:
            print("BASELINE: %d known in %s, %d new%s" % (
                base["known"], brel, base["new"],
                "; %d entr%s no longer found (run `docs-lint brain --update-baseline` to drop them)"
                % (base["fixed"], "y" if base["fixed"] == 1 else "ies") if base["fixed"] else ""))
    extras = []
    if not (a.check or a.no_extra or os.environ.get(EXTRA_ENV) == "1"):
        extras = run_extras(root, cfg, a.json)
    failed = [x for x in extras if x["exit"] != 0]
    if a.json:
        doc = {"root": root, "totals": totals, "suppressed": dict(lint.suppressed),
               "counts": {c: {s: sum(f["severity"] == s and f["check"] == c for f in findings)
                              for s in ("ERROR", "WARN")} for c in listed},
               "findings": findings, "extra": extras}
        if base is not None:
            doc["baseline"] = dict(base, file=brel, found=known is not None)
        print(json.dumps(doc, indent=2, ensure_ascii=False))
    elif extras:
        print("\nEXTRA: %d check(s), %d failed" % (len(extras), len(failed)))
    errors_counted = base["new"] if base is not None else totals["ERROR"]
    return 1 if errors_counted or failed else 0
