"""docs-lint instructions: offline lint of the agent-instruction files (CLAUDE.md and .claude/**/*.md).

    docs-lint instructions [--root DIR] [--skip RULE[,RULE]] [--only RULE[,RULE]]

RULES
  budget       sizes from profile `budgets` (defaults from the Claude Code docs, see docs/LAYOUT.md):
               CLAUDE.md at most claudeMdLines (200) lines and claudeMdBytes (4096) bytes;
               .claude/rules/**/*.md at most ruleLines (200); .claude/skills/*/SKILL.md at most
               skillLines (500); a skill's description + when_to_use at most
               skillDescriptionChars (1536) characters.
  frontmatter  .claude/agents/*.md: name + description (name = file name);
               .claude/skills/*/SKILL.md: description (name, when present, = folder name);
               .claude/rules/**/*.md: frontmatter optional, and when present only `paths`;
               a file starting with --- must close its frontmatter.
  links        relative markdown links resolve (outside code fences; http(s), mailto, # skipped).
  paths        backticked repo paths resolve: a token with a / and a file extension (or a trailing
               /) starting with one of profile `instructions.pathRoots` (default docs/ scripts/
               src/ .claude/ .github/); placeholders (< > * { } $, NNNN, YYYY, XXXX, spaces) and
               git-ignored paths are skipped.
  abs-path     no absolute home paths (macOS or Linux home folders).
  secrets      no secret-shaped strings (the plugin's secret-scan patterns).
Files: CLAUDE.md, .claude/**/*.md (not .claude/worktrees/ or node_modules/) and profile
`instructions.files`. A line holding `instructions-check: ignore` is skipped (all rules but budget
and frontmatter). Output: `path:line: rule: message` per finding, then `TOTAL: N`.
Exit: 0 clean, 1 findings, 2 usage. Read-only, no network, Python 3.9 stdlib.
"""
import os, sys  # noqa: E401

import argparse  # noqa: E402
import importlib.machinery  # noqa: E402
import importlib.util  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402

from harness_lib import brain, errors, hookio  # noqa: E402

RULES = ("budget", "frontmatter", "links", "paths", "abs-path", "secrets")
IGNORE_MARKER = "instructions-check: ignore"
SKIP_DIRS = {"worktrees", "node_modules"}
MD_LINK = re.compile(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
CODE_SPAN = re.compile(r"`([^`\n]+)`")
FENCE = re.compile(r"^\s*(```|~~~)")
PLACEHOLDER = re.compile(r"(?i)\bn{3,}(?=[_.-]|\b)|yyyy|xxxx")
ABS_HOME = re.compile(r"(?:/Users|/home)/[A-Za-z0-9._-]+")


def load_secret_scan(root):
    path = os.environ.get("HARNESS_SECRET_SCAN") or os.path.join(hookio.PLUGIN_ROOT, "bin", "secret-scan")
    if not os.path.isfile(path):
        return None
    loader = importlib.machinery.SourceFileLoader("harness_secret_scan", path)
    spec = importlib.util.spec_from_loader("harness_secret_scan", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    try:
        mod.configure(root)
    except Exception:
        pass
    return mod


def instruction_files(root, extra):
    out = ["CLAUDE.md"] if os.path.isfile(os.path.join(root, "CLAUDE.md")) else []
    for dirpath, dirnames, filenames in os.walk(os.path.join(root, ".claude")):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for n in sorted(filenames):
            if n.endswith(".md"):
                out.append(os.path.relpath(os.path.join(dirpath, n), root).replace(os.sep, "/"))
    for rel in extra or []:
        if isinstance(rel, str) and os.path.isfile(os.path.join(root, rel)) and rel not in out:
            out.append(rel)
    return out


def git_ignored(root, paths):
    if not paths:
        return set()
    try:
        p = subprocess.run(["git", "check-ignore", "--stdin", "-z"], cwd=root, input="\0".join(paths).encode(),
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return set()
    if p.returncode not in (0, 1):
        return set()
    return set(x for x in p.stdout.decode("utf-8", "replace").split("\0") if x)


def looks_like_repo_path(tok, roots):
    if any(c in tok for c in " \t<>*{}$|()[]=,;!?\\\"'") or "..." in tok or PLACEHOLDER.search(tok):
        return False
    if not tok.startswith(roots) or "/" not in tok:
        return False
    if tok.endswith("/"):
        return True
    return re.search(r"\.[A-Za-z0-9]{1,8}$", tok.rsplit("/", 1)[-1]) is not None


def check_budget(rel, raw, lines, fm, budgets, add):
    n_lines = len(lines) - (1 if lines and lines[-1] == "" else 0)
    if rel == "CLAUDE.md":
        if n_lines > budgets["claudeMdLines"]:
            add(rel, 1, "budget", "CLAUDE.md is %d lines, over the %d-line budget" % (n_lines, budgets["claudeMdLines"]))
        if len(raw) > budgets["claudeMdBytes"]:
            add(rel, 1, "budget", "CLAUDE.md is %d bytes, over the %d-byte budget" % (len(raw), budgets["claudeMdBytes"]))
    elif re.match(r"^\.claude/rules/.+\.md$", rel) and n_lines > budgets["ruleLines"]:
        add(rel, 1, "budget", "rule is %d lines, over the %d-line budget" % (n_lines, budgets["ruleLines"]))
    elif re.match(r"^\.claude/skills/[^/]+/SKILL\.md$", rel):
        if n_lines > budgets["skillLines"]:
            add(rel, 1, "budget", "SKILL.md is %d lines, over the %d-line budget" % (n_lines, budgets["skillLines"]))
        keys = (fm or {}).get("keys") or {}
        desc = (brain.unquote_yaml(keys.get("description")) + " " + brain.unquote_yaml(keys.get("when_to_use"))).strip()
        cap = budgets["skillDescriptionChars"]
        if len(desc) > cap:
            add(rel, 1, "budget", "description + when_to_use is %d characters, over %d (the listing cuts it)" % (len(desc), cap))


def check_frontmatter(rel, fm, add):
    skill = re.match(r"^\.claude/skills/([^/]+)/SKILL\.md$", rel)
    agent = re.match(r"^\.claude/agents/([^/]+)\.md$", rel)
    rule = re.match(r"^\.claude/rules/.+\.md$", rel)
    if fm and fm.get("malformed"):
        add(rel, 1, "frontmatter", "malformed frontmatter (no closing --- or a line that is not key: value)")
    elif skill or agent:
        need = ("name", "description") if agent else ("description",)
        if not fm:
            add(rel, 1, "frontmatter", "frontmatter is required (%s)" % " + ".join(need))
            return
        keys = fm["keys"]
        for k in need:
            if not keys.get(k, "").strip():
                add(rel, 1, "frontmatter", "frontmatter key %r is missing or empty" % k)
        name = keys.get("name", "").strip().strip("\"'")
        want = (skill or agent).group(1)
        if name and name != want:
            add(rel, 1, "frontmatter", "name %r does not match %r" % (name, want))
    elif rule and fm:
        extra = sorted(k for k in fm["keys"] if k != "paths")
        if extra:
            add(rel, 1, "frontmatter", "rule frontmatter allows only `paths`; found %s" % ", ".join(extra))
        if "paths" in fm["keys"] and not fm["keys"]["paths"].strip():
            add(rel, 1, "frontmatter", "rule frontmatter `paths` is empty")


def check(root, rules, cfg):
    findings = []

    def add(path, line, rule, msg):
        findings.append((path, line, rule, msg))

    secret_mod = load_secret_scan(root) if "secrets" in rules else None
    if "secrets" in rules and secret_mod is None:
        add("bin/secret-scan", 1, "secrets", "the plugin's secret-scan is missing; secret patterns not checked")
    roots = tuple(cfg["instructions"].get("pathRoots") or ())
    missing = []
    for rel in instruction_files(root, cfg["instructions"].get("files")):
        with open(os.path.join(root, rel), "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8", "replace")
        lines = text.split("\n")
        fm = brain.parse_frontmatter(text)
        if "budget" in rules:
            check_budget(rel, raw, lines, fm, cfg["budgets"], add)
        if "frontmatter" in rules:
            check_frontmatter(rel, fm, add)
        fence = False
        for i, line in enumerate(lines, 1):
            if FENCE.match(line):
                fence = not fence
            if IGNORE_MARKER in line:
                continue
            if "abs-path" in rules and ABS_HOME.search(line):
                add(rel, i, "abs-path", "absolute home path (use a repo-relative path)")
            if secret_mod is not None:
                for t in sorted(set(secret_mod.find_types(line, path=rel))):
                    add(rel, i, "secrets", "secret-shaped string (%s)" % t)
            if fence:
                continue
            if "links" in rules:
                for m in MD_LINK.finditer(line):
                    target = m.group(1)
                    if re.match(r"^(https?:|mailto:|tel:|#|<)", target):
                        continue
                    t = target.split("#")[0].split("?")[0]
                    if not t:
                        continue
                    full = os.path.join(root, t.lstrip("/")) if t.startswith("/") else \
                        os.path.normpath(os.path.join(root, os.path.dirname(rel), t))
                    if not os.path.exists(full):
                        add(rel, i, "links", "broken link target: %s" % target)
            if "paths" in rules and roots:
                for m in CODE_SPAN.finditer(line):
                    tok = re.sub(r":\d+(?:-\d+)?$", "", m.group(1).strip())
                    tok = re.sub(r"#.*$", "", tok).rstrip(".,;:")
                    if looks_like_repo_path(tok, roots) and not os.path.exists(os.path.join(root, tok)):
                        missing.append((rel, i, tok))
    if missing:
        ignored = git_ignored(root, sorted(set(t for _, _, t in missing)))
        for rel, i, tok in missing:
            if tok not in ignored and tok.rstrip("/") not in ignored:
                add(rel, i, "paths", "backticked path does not exist: %s" % tok)
    return findings


def _rule_list(values):
    out = []
    for v in values or []:
        out += [x.strip() for x in v.split(",") if x.strip()]
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="docs-lint instructions", description="Offline lint of CLAUDE.md and .claude/**/*.md.")
    ap.add_argument("--root", default=None, help="project root (default: CLAUDE_PROJECT_DIR, else the git top level)")
    ap.add_argument("--skip", action="append", metavar="RULE[,RULE]", help="rules to skip: " + ", ".join(RULES))
    ap.add_argument("--only", action="append", metavar="RULE[,RULE]", help="run only these rules")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    skip, only = _rule_list(a.skip), _rule_list(a.only)
    bad = [r for r in skip + only if r not in RULES]
    if bad:
        print("usage error: unknown rule(s) %s (known: %s)" % (", ".join(bad), ", ".join(RULES)), file=sys.stderr)
        return 2
    root = brain.root_from(a.root)
    if not os.path.isdir(root):
        print("usage error: no such directory %s" % root, file=sys.stderr)
        return 2
    findings = check(root, set(only or RULES) - set(skip), brain.settings(root))
    for path, line, rule, msg in findings:
        print("%s:%d: %s: %s" % (path, line, rule, msg))
    print("TOTAL: %d" % len(findings))
    return 1 if findings else 0
