"""Shared code for the docs ("brain") tools: docs-lint ids, docs-lint brain, docs-lint docs, docs-lint location,
docs-lint instructions. Python 3.9 stdlib, read-only except where a tool says it writes.

    from harness_lib import brain
    root = brain.root_from(args.root)        # --root wins over CLAUDE_PROJECT_DIR / git / cwd
    cfg = brain.settings(root)               # resolved paths + brain/docs/instructions settings
    lessons = brain.load_lessons(root, cfg)  # both lesson shapes (bullets, frontmatter)

Profile: profile.load(root), deep-merged with HARNESS_PROFILE_OVERLAY (a JSON file) when that env
var is set: a way to try a path mapping without editing the project's profile.
"""

import copy
import datetime
import json
import os
import re
import subprocess
from collections import defaultdict
from urllib.parse import unquote

from harness_lib import hookio, profile

OVERLAY_ENV = "HARNESS_PROFILE_OVERLAY"

# Settings this module adds on top of profile.DEFAULTS (a profile overrides any of them).
BRAIN_DEFAULTS = {
    "scan": [],                 # folders scanned; empty = [paths.docsRoot]
    "rootFiles": ["CLAUDE.md", "AGENTS.md"],
    "exclude": [],              # globs never scanned; paths.work/** is always excluded
    "historical": [],           # globs whose links/anchors/overclaims are not checked; empty = the changelog
    "requiredFiles": [],        # extra required files (systemTruth, index, routing are always required)
    "appendOnly": [],           # files whose HEAD content must stay a prefix of the working copy
    "header": {"keys": {"Status": "WARN", "Owner": "WARN"}, "strict": [], "relaxed": [], "skip": []},
    "staleDays": 45,
    "codeRoots": ["src/"],
    "pathRoots": ["docs/", "scripts/", ".github/", ".claude/"],
    "overclaimPhrases": [],
    "overclaimWindow": 2,
    "openLessonCap": 25,
    "legacyMaxLesson": 0,
    "legacyMaxDecision": 0,
    "decisionNamePattern": "",  # legacy decision file names: a regex with one number group; "" = ^(\d{4})-
    "baselineFile": "",         # known ERROR findings (docs-lint brain --update-baseline); "" = none
    "classificationFrom": "",
    "lessonRequiredFields": ["ID", "Date", "Area", "What happened", "Incorrect assumption or failure",
                             "Impact", "How it was detected", "Correct behaviour",
                             "Permanent prevention", "Related Brain documents", "Status"],
    "extraChecks": [],
}
DOCS_DEFAULTS = {"brokenLinkBaseline": None, "baselineFile": "", "exclude": []}
INSTRUCTIONS_DEFAULTS = {
    "pathRoots": ["docs/", "scripts/", "src/", ".claude/", ".github/"],
    "files": [],                # extra instruction files besides CLAUDE.md and .claude/**/*.md
}
BUDGET_DEFAULTS = {"claudeMdLines": 200, "claudeMdBytes": 4096, "ruleLines": 200, "skillLines": 500,
                   "skillDescriptionChars": 1536, "lessonLines": 60, "playbookLines": 300}


# ---------------------------------------------------------------- profile and paths
def root_from(arg=None):
    """--root when given, else hookio.project_root() (CLAUDE_PROJECT_DIR, git toplevel, cwd)."""
    if arg:
        return os.path.realpath(arg)
    return hookio.project_root()


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def overlay():
    p = os.environ.get(OVERLAY_ENV, "").strip()
    return _read_json(p) if p else {}


def load_profile(root):
    return _merge(profile.load(root), overlay())


def explicit_profile(root):
    """Only what the project's profile file (plus the overlay) sets, without DEFAULTS."""
    return _merge(_read_json(profile.path(root)), overlay())


def _clean(p):
    return str(p or "").strip().strip("/")


def settings(root, explicit=None):
    """Resolved settings for the docs tools: {"paths", "handoff", "brain", "docs", "instructions",
    "budgets", "mainBranches"}. Every path is relative to the root, without a trailing slash.
    `explicit` (a profile dict) is used instead of the project's profile file and the overlay:
    harness-init judges the profile it plans before writing it."""
    if explicit is not None:
        exp = _merge({}, explicit)
        prof = _merge(profile.DEFAULTS, exp)
    else:
        prof = load_profile(root)
        exp = explicit_profile(root)
    pp, ep = prof.get("paths") or {}, exp.get("paths") or {}
    docs_root = _clean(pp.get("docsRoot")) or "docs"

    resolved = profile.resolve_paths(ep)

    def pick(key, derived):
        """Set in the profile file: that value. Else derived from the closest folder the profile
        sets (profile.resolve_paths: a profile that moves docsRoot or brain moves everything
        under it), else derived."""
        if key in ep:
            return _clean(ep.get(key))
        if "docsRoot" in ep:
            return derived
        v = resolved.get(key)
        return _clean(v) if isinstance(v, str) and v else derived

    brain_dir = pick("brain", docs_root + "/brain") or docs_root + "/brain"
    lessons = _clean(ep.get("lessons")) if "lessons" in ep else brain_dir + "/lessons"
    paths = {
        "docsRoot": docs_root,
        "brain": brain_dir,
        "systemTruth": _clean(ep.get("systemTruth")) or docs_root + "/PROJECT_STATE.md",
        "index": pick("index", docs_root + "/INDEX.md"),
        "routing": pick("routing", brain_dir + "/KNOWLEDGE_ROUTING.md"),
        "lessons": lessons,
        "lessonsIndex": _clean(ep["lessonsIndex"]) if "lessonsIndex" in ep else brain_dir + "/LESSONS.md",
        "changelog": pick("changelog", brain_dir + "/changelog"),
        "decisions": pick("decisions", docs_root + "/decisions"),
        "work": pick("work", docs_root + "/work"),
        "evidence": pick("evidence", docs_root + "/work/evidence"),
        "evals": pick("evals", docs_root + "/evals/cases"),
        "playbooks": pick("playbooks", docs_root + "/playbooks"),
        "architecture": pick("architecture", docs_root + "/architecture"),
        "scratch": _clean(pp.get("scratch")) or ".harness/scratch",
        "docLocations": _clean(pp.get("docLocations")) or ".claude/doc-locations.json",
    }
    rec = ((prof.get("records") or {}).get("handoff") or {})
    rec = rec if isinstance(rec, dict) else {}
    handoff = {"file": _clean(rec.get("file")) or paths["systemTruth"],
               "section": str(rec.get("section") or "## Session handoff"),
               "line": str(rec.get("line") or "NEXT EXACT ACTION")}
    b = _merge(BRAIN_DEFAULTS, prof.get("brain") or {})
    b["header"] = _merge(BRAIN_DEFAULTS["header"], (prof.get("brain") or {}).get("header") or {})
    if (prof.get("brain") or {}).get("header", {}).get("keys") is not None:
        b["header"]["keys"] = prof["brain"]["header"]["keys"]
    budgets = dict(BUDGET_DEFAULTS)
    for k, v in (prof.get("budgets") or {}).items():
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 1:
            budgets[k] = int(v)
    return {"paths": paths, "handoff": handoff, "brain": b,
            "docs": _merge(DOCS_DEFAULTS, prof.get("docs") or {}),
            "instructions": _merge(INSTRUCTIONS_DEFAULTS, prof.get("instructions") or {}),
            "budgets": budgets, "mainBranches": list(prof.get("mainBranches") or ["main"])}


def glob_match(path, globs):
    return any(hookio.glob_match(path, g) for g in globs or [])


def under(rel, folder):
    folder = _clean(folder)
    return bool(folder) and (rel == folder or rel.startswith(folder + "/"))


def git(root, *args, stdin=None, timeout=60):
    """stdout of a read-only git command, or None on failure."""
    try:
        p = subprocess.run(["git", "-C", root] + list(args), input=stdin, capture_output=True,
                           text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


# ---------------------------------------------------------------- markdown parsing
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
CODE_SPAN_RE = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")
INLINE_LINK_RE = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*(<[^>\n]*>|[^)\s]+)(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?\s*\)")
REF_DEF_RE = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*(<[^>\n]*>|\S+)")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
ATX_RE = re.compile(r"^ {0,3}(#{1,6})(?:\s+(.*?))?\s*$")
HTML_ANCHOR_RE = re.compile(r"<a\s[^>]*?(?:name|id)\s*=\s*[\"']([^\"']+)[\"']", re.I)
HTML_ID_RE = re.compile(r"\sid\s*=\s*[\"']([^\"']+)[\"']", re.I)
_EMOJI_RE = re.compile("[\U0001F000-\U0001FFFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D\u20E3]")


def fence_mask(lines):
    """Per line: True when the line is inside, or delimits, a fenced code block."""
    mask, open_fence = [], None
    for ln in lines:
        m = FENCE_RE.match(ln)
        if open_fence is None:
            mask.append(bool(m))
            if m:
                open_fence = m.group(1)
        else:
            mask.append(True)
            if m and m.group(1)[0] == open_fence[0] and len(m.group(1)) >= len(open_fence) \
                    and not m.group(2).strip():
                open_fence = None
    return mask


def code_spans(line):
    return [(m.start(), m.end()) for m in CODE_SPAN_RE.finditer(line)]


def _inside(pos, spans):
    return any(s <= pos < e for s, e in spans)


def find_links(line, spans=None):
    """[(start, end, raw target)] of the links on one line; links starting in a code span skipped."""
    spans = code_spans(line) if spans is None else spans
    out = []
    m = REF_DEF_RE.match(line)
    if m and not _inside(m.start(1), spans):
        s, e = m.span(2)
        if line[s] == "<":
            s, e = s + 1, e - 1
        out.append((s, e, line[s:e]))
    for m in INLINE_LINK_RE.finditer(line):
        if _inside(m.start(), spans):
            continue
        s, e = m.span(1)
        if line[s] == "<":
            s, e = s + 1, e - 1
        out.append((s, e, line[s:e]))
    return out


def split_target(raw):
    cut = len(raw)
    for ch in "#?":
        i = raw.find(ch)
        if i != -1:
            cut = min(cut, i)
    return raw[:cut], raw[cut:]


def is_relative(raw):
    return bool(raw) and not raw.startswith(("/", "//")) and not SCHEME_RE.match(raw)


def resolve_link(src_rel, path):
    """Repository-relative target of `path` linked from `src_rel`; None when it leaves the repo."""
    joined = os.path.normpath(os.path.join(os.path.dirname(src_rel), unquote(path))).replace(os.sep, "/")
    if joined == ".":
        return ""
    if joined == ".." or joined.startswith("../"):
        return None
    return joined


def slugify(text):
    """GitHub-style heading slug (before duplicate numbering)."""
    t = text
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"\[([^\]]*)\]\[[^\]]*\]", r"\1", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = t.replace("`", "")
    t = re.sub(r"(\*\*|__)(.+?)\1", r"\2", t)
    t = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"\1", t)
    t = _EMOJI_RE.sub("", t.strip()).lower()
    t = "".join(ch for ch in t if ch.isalnum() or ch in " -_")
    return t.replace(" ", "-")


def heading_anchors(text):
    """Anchors a markdown text offers: heading slugs (-1, -2 for repeats) and html ids, lowercased."""
    lines = text.split("\n")
    mask = fence_mask(lines)
    counts, out = {}, set()

    def add(title):
        base = slugify(title)
        n = counts.get(base, 0)
        slug = base if n == 0 else "%s-%d" % (base, n)
        out.add(slug)
        out.add(slug.strip("-"))
        counts[base] = n + 1

    prev = None
    for i, ln in enumerate(lines):
        if mask[i]:
            prev = None
            continue
        for m in HTML_ANCHOR_RE.finditer(ln):
            out.add(m.group(1))
        for m in HTML_ID_RE.finditer(ln):
            out.add(m.group(1))
        m = ATX_RE.match(ln)
        if m:
            add(re.sub(r"\s+#+\s*$", "", m.group(2) or ""))
            prev = None
            continue
        if prev is not None and prev.strip() and re.match(r"^ {0,3}(=+|-+)\s*$", ln) \
                and not ATX_RE.match(prev) and not prev.lstrip().startswith((">", "-", "*", "|")):
            add(prev.strip())
            prev = None
            continue
        prev = ln
    return {a.lower() for a in out}


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read().split("\n")


def parse_frontmatter(text):
    """None (no frontmatter), {"malformed": True}, or {"keys": {k: v}, "end": line index of the
    closing ---}. YAML-ish: continuation lines are folded into the previous key."""
    lines = text.split("\n")
    if not lines or lines[0].rstrip() != "---":
        return None
    end = next((i for i in range(1, len(lines)) if lines[i].rstrip() == "---"), None)
    if end is None:
        return {"malformed": True}
    keys, last = {}, None
    for line in lines[1:end]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z][\w-]*):\s*(.*)$", line)
        if m:
            last = m.group(1)
            keys[last] = m.group(2).strip()
        elif last and re.match(r"^(\s+\S|- )", line):
            keys[last] = (keys[last] + " " + line.strip()).strip()
        else:
            return {"malformed": True}
    return {"keys": keys, "end": end}


def unquote_yaml(v):
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == v[-1] == '"':
        try:
            return json.loads(v)
        except ValueError:
            return v[1:-1]
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1]
    return v


# ---------------------------------------------------------------- lessons
LESSON_FIELDS = ["ID", "Date", "Area", "What happened", "Incorrect assumption or failure", "Impact",
                 "How it was detected", "Correct behaviour", "Permanent prevention",
                 "Related Brain documents", "Status", "Classification", "First-occurrence promotion",
                 "Supersedes", "Superseded by"]
STATUS_WORDS = ("OPEN", "PROMOTED", "SUPERSEDED", "RETIRED")
LESSON_LINK = re.compile(r"L-[\w-]*\w")
LEGACY_LESSON_ID = re.compile(r"^L-(\d{3})$")
NEW_LESSON_ID = re.compile(r"^L-(\d{8})-[a-z0-9]+(?:-[a-z0-9]+)*$")
LEGACY_LESSON_FILE = re.compile(r"^(L-\d{3})-[a-z0-9]+(?:-[a-z0-9]+)*$")
FILE_HEAD = re.compile(r"^#\s+(L-\S+)\s+[\u2014\u2013-]+\s+(.*?)\s*$")
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SKIP_LESSON_FILES = {"README.md", "INDEX.md"}


def _field_re(fields):
    names = list(dict.fromkeys(list(LESSON_FIELDS) + list(fields or [])))
    return re.compile(r"^- \*\*(" + "|".join(re.escape(f) for f in names) + r"):\*\*\s*(.*)$")


def lesson_id_of_stem(stem):
    m = LEGACY_LESSON_FILE.match(stem)
    if m:
        return m.group(1)
    return stem if NEW_LESSON_ID.match(stem) else None


def valid_ymd(digits):
    try:
        datetime.date(int(digits[:4]), int(digits[4:6]), int(digits[6:8]))
        return True
    except ValueError:
        return False


def load_lessons(root, cfg):
    """Every lesson file in paths.lessons, sorted by id. Two shapes:
    bullets      `# <ID> — <title>` then `- **Field:** value` lines;
    frontmatter  `---` id/title/created[/status/area/supersedes/superseded_by] `---` (what
                 `harness-learn add` writes); a frontmatter lesson with no status counts as OPEN.
    Lifecycle links (`harness-learn supersede`): frontmatter `supersedes:` / `superseded_by:`, or
    the bullets `- **Supersedes:**` / `- **Superseded by:**`; each a comma-separated list of ids.
    -> [{id, heading_id, title, rel, line, shape, fields, status, area, date, supersedes, superseded_by}]"""
    rel_dir = cfg["paths"]["lessons"]
    d = os.path.join(root, rel_dir)
    field_re = _field_re(cfg["brain"].get("lessonRequiredFields"))
    out = []
    if not rel_dir or not os.path.isdir(d):
        return out
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".md") or fn in SKIP_LESSON_FILES:
            continue
        lines = read_lines(os.path.join(d, fn))
        text = "\n".join(lines)
        e = {"id": lesson_id_of_stem(fn[:-3]), "rel": rel_dir + "/" + fn, "line": 1, "fields": {},
             "status": "", "area": "", "date": "", "title": "", "heading_id": None, "lines": len(lines)}
        fm = parse_frontmatter(text)
        if fm and not fm.get("malformed"):
            k = fm["keys"]
            e["shape"] = "frontmatter"
            e["heading_id"] = unquote_yaml(k.get("id")) or None
            e["title"] = unquote_yaml(k.get("title"))
            e["date"] = unquote_yaml(k.get("created") or k.get("date"))
            st = unquote_yaml(k.get("status")) or "OPEN"
            e["status_raw"] = st
            e["area"] = unquote_yaml(k.get("area") or k.get("scope"))
            e["supersedes"] = LESSON_LINK.findall(unquote_yaml(k.get("supersedes")))
            e["superseded_by"] = LESSON_LINK.findall(unquote_yaml(k.get("superseded_by")))
            if not e["title"]:
                m = re.search(r"^#\s+(.+)$", "\n".join(lines[fm["end"] + 1:]), re.M)
                e["title"] = m.group(1).strip() if m else ""
        else:
            e["shape"] = "bullets"
            mask = fence_mask(lines)
            m = FILE_HEAD.match(lines[0]) if lines else None
            e["heading_id"] = m.group(1) if m else None
            e["title"] = m.group(2) if m else ""
            for i, ln in enumerate(lines):
                if mask[i]:
                    continue
                fm2 = field_re.match(ln)
                if fm2:
                    e["fields"].setdefault(fm2.group(1), []).append((i + 1, fm2.group(2).strip()))
            first = lambda name: (e["fields"].get(name) or [(0, "")])[0][1]  # noqa: E731
            st = first("Status")
            e["status_raw"] = st
            e["area"], e["date"] = first("Area"), first("Date")
            e["supersedes"] = LESSON_LINK.findall(first("Supersedes"))
            e["superseded_by"] = LESSON_LINK.findall(first("Superseded by"))
        e["status"] = next((w for w in STATUS_WORDS if st.upper().startswith(w)),
                           st.split(" ")[0] if st else "")
        out.append(e)
    return sorted(out, key=lambda x: (x["id"] or "~", x["rel"]))


def lesson_text(lid, title, date):
    return ("# %s \u2014 %s\n\n- **ID:** %s\n- **Date:** %s\n- **Area:** TODO\n- **What happened:** TODO\n"
            "- **Incorrect assumption or failure:** TODO\n- **Impact:** TODO\n- **How it was detected:** TODO\n"
            "- **Correct behaviour:** TODO\n- **Permanent prevention:** TODO\n- **Related Brain documents:** TODO\n"
            "- **Status:** OPEN\n- **Classification:** UNTRIAGED\n" % (lid, title, lid, date))


def _cell(text):
    return " ".join(str(text or "").split()).replace("|", "\\|")


def write_index(root, cfg, check_only=False):
    """Regenerate paths.lessonsIndex. -> (rel, changed); rel '' when the index is off."""
    rel = cfg["paths"]["lessonsIndex"]
    if not rel:
        return "", False
    path = os.path.join(root, rel)
    want = generate_index(root, cfg)
    try:
        with open(path, encoding="utf-8") as fh:
            cur = fh.read()
    except OSError:
        cur = None
    if cur == want:
        return rel, False
    if not check_only:
        os.makedirs(os.path.dirname(path) or root, exist_ok=True)
        tmp = path + ".tmp-docs-lint ids"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(want)
        os.replace(tmp, path)
    return rel, True


def generate_index(root, cfg, lessons=None):
    """The lessons index text (deterministic: no date, rows sorted by id)."""
    idx = cfg["paths"]["lessonsIndex"]
    lessons = load_lessons(root, cfg) if lessons is None else lessons
    n_open = sum(e["status"] == "OPEN" for e in lessons)
    cap = cfg["brain"].get("openLessonCap", 25)
    out = ["# Lessons index", "",
           "> Generated by `docs-lint ids index` from the lesson files: do not edit by hand.",
           "> A new lesson: `docs-lint ids new lesson <slug>` (it regenerates this file).", "",
           "Lessons: %d. Open (untriaged): %d, cap %d." % (len(lessons), n_open, cap), "",
           "| ID | Title | Area | Status | Date |", "|---|---|---|---|---|"]
    here = os.path.dirname(idx)
    for e in lessons:
        link = os.path.relpath(e["rel"], here or ".").replace(os.sep, "/")
        out.append("| [%s](%s) | %s | %s | %s | %s |" % (
            e["id"] or os.path.basename(e["rel"])[:-3], link, _cell(e["title"]), _cell(e["area"]),
            _cell(e["status"]), _cell(e["date"][:10])))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- the lint
SUPPRESS = re.compile(r"<!--\s*brain-lint:\s*ignore\s+([\w\s,-]+?)\s*-->")
MD_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
CODE_SPAN = re.compile(r"`([^`\n]+)`")
HEADER_RE = re.compile(r"^>\s*\**\s*([A-Za-z][A-Za-z ]{1,40}?)\s*\**\s*:\s*(.*)")
PLANNED = re.compile(r"\U0001F550|\bplanned\b|not yet created|does not exist yet|not created yet", re.I)
MARKERS = ("\u2705", "\U0001F4DD", "\U0001F550", "\U0001F5C4\uFE0F")
OPEN_COUNT = re.compile(r"\bOPEN \d+ of \d+\b")
DECISION_LEGACY = re.compile(r"^(\d{4})-.+\.md$")
DECISION_DATED = re.compile(r"^(\d{8})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
CHANGELOG_FILE = re.compile(r"^(\d{4}-\d{2}-\d{2})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
CLAIM_RE = re.compile(r"(?i)\b(?:is|are|was|were|now|been|all|fully|completely)\s+"
                      r"(?:fixed|safe|deployed|verified|resolved|done|complete|working|live)(?=\s*(?:[.!;,]|$))")
NEGATION_RE = re.compile(r"(?i)\b(?:not|never|no|nothing|none|no longer|isn't|aren't|wasn't|weren't|unless|until|"
                         r"if|whether|once|before|when|where|how|what|which|so|claim\w*|assum\w*|said|says|thought)\b|\?")
EVIDENCE_RE = re.compile(r"`[^`]+`|\]\(|\b[0-9a-f]{7,40}\b|#\d+\b|\b(?:exit|rc)\s*[=:]?\s*0\b|"
                         r"\bPASS(?:ED)?\b|\bpassed\b|\bOK\b|(?i:\bevidence\b|\bverified (?:by|with|on)\b|"
                         r"\bchecked (?:by|with)\b|\bnot verified\b|\bran\b)")
CHECKS = ["required-files", "header", "links", "anchors", "status-consistency", "stale", "overclaim",
          "append-only", "ids", "index", "inbox-cap"]
# Opt-in checks: off unless the profile turns them on (brain.bareRefs.enabled, brain.routing.enabled,
# brain.bannedWords words/patterns); brain.contracts adds one `<name>-contract` check per entry.
OPT_CHECKS = ["bare-refs", "routing", "banned-words"]
CONTRACT_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
BARE_MD_RE = re.compile(r"\w[\w.-]*\.md")
SEVERITIES = ("ERROR", "WARN")
INSTRUCTION_SKIP_DIRS = {".git", "node_modules", "worktrees"}
BANNER_LINES = 15


def _opt(b, key):
    v = b.get(key)
    return v if isinstance(v, dict) else {}


def _sev(v, default):
    return v if v in SEVERITIES else default


def _str_list(v):
    return [x for x in v if isinstance(x, str) and x] if isinstance(v, list) else []


def contract_specs(cfg):
    """[(check name or None, index, spec)] for brain.contracts; None = a bad entry (not an object,
    no name of lowercase words joined by hyphens, or a repeated name)."""
    raw = cfg["brain"].get("contracts")
    out, seen = [], set()
    for i, c in enumerate(raw if isinstance(raw, list) else []):
        name = c.get("name") if isinstance(c, dict) else None
        if isinstance(name, str) and CONTRACT_NAME_RE.match(name) and name not in seen:
            seen.add(name)
            out.append((name + "-contract", i, c))
        else:
            out.append((None, i, c))
    return out


def active_checks(cfg):
    """The checks a plain run does: CHECKS, then the opt-in checks the profile turns on."""
    b = cfg["brain"]
    out = list(CHECKS)
    if _opt(b, "bareRefs").get("enabled") is True:
        out.append("bare-refs")
    if _opt(b, "routing").get("enabled") is True:
        out.append("routing")
    bw = _opt(b, "bannedWords")
    if _str_list(bw.get("words")) or _str_list(bw.get("patterns")):
        out.append("banned-words")
    specs = contract_specs(cfg)
    if any(n is None for n, _, _ in specs):
        out.append("contracts")
    out += [n for n, _, _ in specs if n]
    return out


def known_checks(cfg):
    """Every name --check accepts: CHECKS, OPT_CHECKS (run when asked even if off) and the
    profile's contracts."""
    return list(dict.fromkeys(CHECKS + OPT_CHECKS + active_checks(cfg)))


class Doc:
    def __init__(self, root, rel):
        self.rel = rel
        self.lines = read_lines(os.path.join(root, rel))
        self.fenced = fence_mask(self.lines)
        self.header = {}
        for ln in self.lines[:25]:
            m = HEADER_RE.match(ln)
            if m and m.group(1).strip().lower() not in self.header:
                self.header[m.group(1).strip().lower()] = m.group(2).strip()

    def status(self):
        return self.header.get("status", "")

    def headings(self):
        out = []
        for i, ln in enumerate(self.lines):
            m = re.match(r"^(#{1,6})\s+(.*)", ln)
            if m and not self.fenced[i]:
                out.append((i + 1, len(m.group(1)), m.group(2).strip()))
        return out


class Lint:
    """Generic structural checks over the project's docs. `a` needs: today (date), code_ref (str)."""

    def __init__(self, root, cfg, today=None, code_ref="HEAD"):
        self.root, self.cfg = os.path.realpath(root), cfg
        self.today = today or datetime.date.today()
        self.code_ref = code_ref
        self.p, self.b = cfg["paths"], cfg["brain"]
        self.findings, self.suppressed = [], defaultdict(int)
        self.docs = {}
        exclude = list(self.b.get("exclude") or []) + [self.p["work"] + "/**"]
        for base in self.b.get("scan") or [self.p["docsRoot"]]:
            top = os.path.join(self.root, _clean(base))
            for dp, dns, fns in os.walk(top):
                dns[:] = sorted(d for d in dns if d not in (".git", "node_modules"))
                for fn in sorted(fns):
                    if fn.endswith(".md"):
                        rel = os.path.relpath(os.path.join(dp, fn), self.root).replace(os.sep, "/")
                        if not glob_match(rel, exclude):
                            self.docs[rel] = Doc(self.root, rel)
        self.scanned = sorted(self.docs)
        for rel in self.b.get("rootFiles") or []:
            if os.path.isfile(os.path.join(self.root, rel)):
                self.docs[rel] = Doc(self.root, rel)
        hist = list(self.b.get("historical") or [])
        if not hist:
            ch = self.p["changelog"]
            hist = [ch] if ch.endswith(".md") else [ch + "/**"]
        self.historical = hist
        self.git_ok = git(self.root, "rev-parse", "--git-dir") is not None
        self._refs, self._anchors, self._lessons = {}, {}, None
        self.active = active_checks(cfg)
        self.extra_docs = {}        # files only the opt-in checks read (banned-words)

    # ---------- helpers
    def exists(self, rel):
        return os.path.exists(os.path.join(self.root, rel))

    def is_hist(self, rel):
        return glob_match(rel, self.historical)

    def add(self, check, sev, rel, line, msg, **extra):
        d = self.docs.get(rel) or self.extra_docs.get(rel)
        if d and line:
            for j in (line - 1, line - 2):
                if 0 <= j < len(d.lines) and (j == line - 1 or SUPPRESS.fullmatch(d.lines[j].strip())):
                    ids = {i for m in SUPPRESS.finditer(d.lines[j]) for i in re.split(r"[\s,]+", m.group(1))}
                    if ids & {check, "all"}:
                        self.suppressed[check] += 1
                        return
        f = {"check": check, "severity": sev, "file": rel, "line": line, "message": msg}
        f.update(extra)
        self.findings.append(f)

    def lessons(self):
        if self._lessons is None:
            self._lessons = load_lessons(self.root, self.cfg)
        return self._lessons

    def norm(self, p):
        p = os.path.normpath(p).replace(os.sep, "/")
        return None if p.startswith("..") else p

    def resolve(self, here, tok):
        roots = tuple(self.b.get("pathRoots") or ()) + tuple(self.b.get("codeRoots") or ())
        if tok.startswith(("./", "../")):
            cands = [os.path.join(here, tok), tok]
        elif roots and tok.startswith(roots):
            cands = [tok, os.path.join(here, tok)]
        else:
            cands = [os.path.join(here, tok), tok, self.p["docsRoot"] + "/" + tok]
        for c in cands:
            c = self.norm(c)
            if c and self.exists(c):
                return c
        return self.norm(cands[0])

    def refs(self, rel):
        """[(line_no, kind, raw, resolved or None)] for markdown links and backticked doc paths."""
        if rel in self._refs:
            return self._refs[rel]
        out, d = [], self.docs[rel]
        here = os.path.dirname(rel)
        roots = tuple(self.b.get("pathRoots") or ()) + tuple(self.b.get("codeRoots") or ())
        for i, ln in enumerate(d.lines):
            if d.fenced[i]:
                continue
            for m in CODE_SPAN.finditer(ln):
                tok = m.group(1).strip()
                if re.search(r"\s|[<*{}$|\u2026]|\.\.\.|^https?:|^~", tok):
                    continue
                tok = re.sub(r"(:\d+(-\d+)?|#.*|[.,;:)]+)$", "", tok)
                if not tok:
                    continue
                if tok.startswith(("./", "../")) and not tok.endswith((".md", "/")):
                    continue
                if (roots and tok.startswith(roots)) or tok.startswith(("./", "../")) or \
                        ("/" in tok and tok.endswith(".md")):
                    out.append((i + 1, "code", tok, self.resolve(here, tok)))
            for m in MD_LINK.finditer(CODE_SPAN.sub("", ln)):
                t = m.group(1)
                if re.match(r"^(https?:|mailto:|#)", t) or "<" in t or "*" in t or SCHEME_RE.match(t):
                    continue
                t = t.split("#")[0].replace("%20", " ")
                if t:
                    out.append((i + 1, "link", t, self.norm(os.path.join(here, t))))
        self._refs[rel] = out
        return out

    # ---------- checks
    def check_required(self):
        h = self.cfg["handoff"]
        req = [self.p["systemTruth"], self.p["index"], self.p["routing"]] + list(self.b.get("requiredFiles") or [])
        for rel in dict.fromkeys(r for r in req if r):
            if not self.exists(rel):
                self.add("required-files", "ERROR", rel, None, "required file is missing")
        rel = h["file"]
        if not rel or not os.path.isfile(os.path.join(self.root, rel)):
            return
        lines = read_lines(os.path.join(self.root, rel))
        want = h["section"].strip()
        level = len(want) - len(want.lstrip("#"))
        start = next((i for i, ln in enumerate(lines) if ln.strip() == want), None)
        if start is None:
            self.add("required-files", "ERROR", rel, None, "no `%s` section (the session hand-off)" % want)
            return
        # the same matcher as hooks/session-start.py handoff_line: `LABEL: text`, optionally a list
        # item and/or bold, inside the section
        label_re = re.compile(r"^\s*(?:[-*]\s+)?(?:\*\*|__)?%s(?:\*\*|__)?\s*:(?:\*\*|__)?\s*(\S.*)$"
                              % re.escape(h["line"]))
        for ln in lines[start + 1:]:
            m = re.match(r"^(#{1,6})\s", ln)
            if m and level and len(m.group(1)) <= level:
                break
            if label_re.match(ln):
                return
        self.add("required-files", "ERROR", rel, start + 1,
                 "the `%s` section has no `%s:` line" % (want, h["line"]))

    def check_headers(self):
        hcfg = self.b.get("header") or {}
        keys = hcfg.get("keys") or {}
        skip = list(hcfg.get("skip") or []) + [self.p["lessons"] + "/**", self.p["lessonsIndex"]]
        skip += self.historical
        for rel in self.scanned:
            if glob_match(rel, skip):
                continue
            d = self.docs[rel]
            strict, relaxed = glob_match(rel, hcfg.get("strict")), glob_match(rel, hcfg.get("relaxed"))
            for key, default in keys.items():
                if key.lower() not in d.header:
                    sev = "WARN" if relaxed else ("ERROR" if strict else default)
                    self.add("header", sev, rel, 1, "header has no `> %s:` line" % key)

    def at_ref(self, paths):
        if not self.git_ok or git(self.root, "cat-file", "-t", self.code_ref) is None:
            return None
        out = git(self.root, "cat-file", "--batch-check",
                  stdin="".join("%s:%s\n" % (self.code_ref, p.rstrip("/")) for p in paths)) or ""
        return [not ln.endswith(" missing") for ln in out.splitlines()]

    def check_links(self):
        code_roots = tuple(self.b.get("codeRoots") or ())
        code, missing = [], []
        for rel in self.docs:
            if self.is_hist(rel):
                continue
            d = self.docs[rel]
            for ln, kind, raw, res in self.refs(rel):
                if res is None:
                    self.add("links", "ERROR", rel, ln, "`%s` escapes the repository root" % raw)
                elif code_roots and res.startswith(code_roots):
                    code.append((rel, ln, raw, res))
                elif not self.exists(res):
                    missing.append((rel, ln, raw, res, bool(PLANNED.search(d.lines[ln - 1]))))
        seen = self.at_ref([m[3] for m in missing + code]) if (missing or code) else []
        if seen is None:
            seen = [False] * (len(missing) + len(code))
            if code:
                self.add("links", "WARN", self.p["routing"], None,
                         "%d code paths not checked: git or ref %s unavailable" % (len(code), self.code_ref))
            code = []
        for (rel, ln, raw, res, planned), there in zip(missing, seen):
            if planned:
                self.add("links", "WARN", rel, ln, "`%s` does not resolve (marked PLANNED)" % raw)
            elif there:
                self.add("links", "WARN", rel, ln, "`%s` not in this working tree but exists at %s" % (raw, self.code_ref))
            else:
                self.add("links", "ERROR", rel, ln, "`%s` does not resolve (%s)" % (raw, res))
        for (rel, ln, raw, res), there in zip(code, seen[len(missing):]):
            if not there:
                self.add("links", "WARN", rel, ln, "code path `%s` not found at %s" % (raw, self.code_ref))

    def anchors_of(self, rel):
        if rel not in self._anchors:
            self._anchors[rel] = heading_anchors("\n".join(self.docs[rel].lines))
        return self._anchors[rel]

    def check_anchors(self):
        for rel, d in self.docs.items():
            if self.is_hist(rel):
                continue
            here = os.path.dirname(rel)
            for i, ln in enumerate(d.lines):
                if d.fenced[i]:
                    continue
                for m in MD_LINK.finditer(CODE_SPAN.sub("", ln)):
                    t = m.group(1)
                    if "#" not in t or re.match(r"^(https?:|mailto:)", t) or "<" in t or "*" in t:
                        continue
                    path, frag = t.split("#", 1)
                    if not frag:
                        continue
                    target = rel if not path else self.norm(os.path.join(here, path.replace("%20", " ")))
                    if not target or not target.endswith(".md") or target not in self.docs:
                        continue
                    if unquote(frag).lower() not in self.anchors_of(target):
                        self.add("anchors", "WARN", rel, i + 1, "`%s`: no heading in %s has the anchor #%s" % (t, target, frag))

    def check_status(self):
        kr = self.docs.get(self.p["routing"])
        if kr:
            for ln, kind, raw, res in self.refs(self.p["routing"]):
                n = res if res in self.docs else ((res or "").rstrip("/") + "/README.md")
                if n not in self.docs or n == self.p["routing"]:
                    continue
                line = kr.lines[ln - 1]
                pos = line.find("`" + raw) if kind != "link" else line.find(raw)
                before = line[:pos if pos >= 0 else len(line)]
                marks = [(before.rfind(m), m) for m in MARKERS if before.rfind(m) >= 0]
                if marks and max(marks)[1] == "\u2705" and "DRAFT" in self.docs[n].status().upper():
                    self.add("status-consistency", "ERROR", self.p["routing"], ln,
                             "`%s` is marked \u2705 but its Status is DRAFT" % raw)
        unowned = [rel for rel in self.scanned if self.docs[rel].status().upper().startswith("ACTIVE")
                   and "unassigned" in self.docs[rel].header.get("owner", "").lower()]
        if unowned:
            self.findings.append({"check": "status-consistency", "severity": "WARN", "file": self.p["routing"],
                                  "line": None, "message": "%d docs are ACTIVE with Owner unassigned "
                                  "(list: --json, field `files`)" % len(unowned), "files": unowned})

    def check_stale(self):
        days = int(self.b.get("staleDays") or 45)
        for rel in self.scanned:
            m = re.search(r"(\d{4}-\d{2}-\d{2})", self.docs[rel].header.get("last verified", ""))
            if not m:
                continue
            try:
                age = (self.today - datetime.date.fromisoformat(m.group(1))).days
            except ValueError:
                continue
            if age > days:
                self.add("stale", "WARN", rel, 1, "Last verified %s is %d days old (> %d)" % (m.group(1), age, days))

    def check_overclaims(self):
        phrases = []
        for p in self.b.get("overclaimPhrases") or []:
            try:
                phrases.append(re.compile(p, re.I))
            except re.error:
                self.add("overclaim", "WARN", self.p["routing"], None, "invalid brain.overclaimPhrases regex skipped")
        win = int(self.b.get("overclaimWindow") or 0)
        skip = [self.p["lessons"] + "/**", self.p["lessonsIndex"]]
        for rel, d in self.docs.items():
            if self.is_hist(rel):
                continue
            for i, ln in enumerate(d.lines):
                if d.fenced[i] or "~~" in ln or re.search(r"correct", ln, re.I):
                    continue
                for p in phrases:
                    if p.search(ln):
                        self.add("overclaim", "WARN", rel, i + 1, "known-false phrase: /%s/" % p.pattern)
                if glob_match(rel, skip):
                    continue
                m = CLAIM_RE.search(ln)
                if not m or NEGATION_RE.search(ln[:m.end()]):
                    continue
                near = d.lines[max(0, i - win):i + win + 1]
                if not any(EVIDENCE_RE.search(x) for x in near):
                    self.add("overclaim", "WARN", rel, i + 1, "`%s` with no evidence within %d lines "
                             "(name the command and its result, or say not verified)" % (m.group(0), win))

    def check_append_only(self):
        targets = list(self.b.get("appendOnly") or [])
        if self.p["changelog"].endswith(".md"):
            targets.append(self.p["changelog"])
        for rel in dict.fromkeys(targets):
            head = git(self.root, "show", "HEAD:" + rel) if self.git_ok else None
            path = os.path.join(self.root, rel)
            if head is None or not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                cur = fh.read()
            if not cur.startswith(head):
                hl, cl = head.split("\n"), cur.split("\n")
                n = next((k for k, (x, y) in enumerate(zip(hl, cl)) if x != y), min(len(hl), len(cl)))
                self.add("append-only", "ERROR", rel, n + 1, "append-only: the HEAD content is not a prefix of the working copy")

    def check_lesson_links(self):
        """Lifecycle links: a SUPERSEDED lesson names its replacement; every link names a lesson."""
        known = {e["id"] for e in self.lessons() if e["id"]}
        for e in self.lessons():
            if not e["id"]:
                continue
            if e["status"] == "SUPERSEDED" and not e.get("superseded_by"):
                self.add("ids", "ERROR", e["rel"], e["line"], "%s: SUPERSEDED but names no superseded_by "
                         "(`harness-learn supersede %s --by <id>`)" % (e["id"], e["id"]))
            for target in list(e.get("superseded_by") or []) + list(e.get("supersedes") or []):
                if target not in known:
                    self.add("ids", "ERROR", e["rel"], e["line"], "%s: links lesson %s, which does not exist"
                             % (e["id"], target))

    def decision_pattern(self):
        """brain.decisionNamePattern compiled (matched at the start of a decision file name; group 1 is
        the number), else DECISION_LEGACY. A pattern that does not compile or has other than one
        group is one ERROR naming the setting, and the built-in pattern is used."""
        raw = self.b.get("decisionNamePattern") or ""
        if not raw:
            return DECISION_LEGACY
        problem = None
        if not isinstance(raw, str):
            problem = "is not a string"
        else:
            try:
                rx = re.compile(raw)
            except re.error as exc:
                problem = "does not compile (%s)" % exc
            else:
                if rx.groups != 1:
                    problem = "has %d groups; it needs exactly one, the decision number" % rx.groups
                else:
                    return rx
        self.add("ids", "ERROR", os.path.relpath(profile.path(self.root), self.root).replace(os.sep, "/"), None,
                 "brain.decisionNamePattern %s: using the built-in ^(\\d{4})-" % problem)
        return DECISION_LEGACY

    def check_ids(self):
        b = self.b
        legacy_max = int(b.get("legacyMaxLesson") or 0)
        cls_from = str(b.get("classificationFrom") or "")
        required = list(b.get("lessonRequiredFields") or [])
        first = {}
        for e in self.lessons():
            rel, line, lid = e["rel"], e["line"], e["id"]
            if lid is None:
                self.add("ids", "ERROR", rel, line, "file name must be L-YYYYMMDD-<slug>.md "
                         "(use `docs-lint ids new lesson <slug>`)")
                continue
            if e["heading_id"] != lid:
                where = "frontmatter id" if e["shape"] == "frontmatter" else "heading id (first line `# <ID> \u2014 <title>`)"
                self.add("ids", "ERROR", rel, line, "%s %r does not match %r" % (where, e["heading_id"], lid))
            legacy, new = LEGACY_LESSON_ID.match(lid), NEW_LESSON_ID.match(lid)
            if legacy and int(legacy.group(1)) > legacy_max:
                self.add("ids", "ERROR", rel, line, "lesson id %s is outside the legacy range (L-%03d): new lessons "
                         "are L-YYYYMMDD-<slug> (`docs-lint ids new lesson <slug>`)" % (lid, legacy_max))
            elif new and not valid_ymd(new.group(1)):
                self.add("ids", "ERROR", rel, line, "lesson id %s does not hold a real date" % lid)
            if lid in first:
                self.add("ids", "ERROR", rel, line, "duplicate lesson id %s (also at %s)" % (lid, first[lid]))
            else:
                first[lid] = "%s:%d" % (rel, line)
            if e["shape"] == "frontmatter":
                if not e["title"]:
                    self.add("ids", "ERROR", rel, line, "%s: frontmatter has no title" % lid)
                if not re.match(r"\d{4}-\d{2}-\d{2}", e["date"]):
                    self.add("ids", "ERROR", rel, line, "%s: frontmatter `created:` must be YYYY-MM-DD" % lid)
                if not e["status_raw"].upper().startswith(STATUS_WORDS):
                    self.add("ids", "ERROR", rel, line, "%s: status must start with OPEN, PROMOTED, SUPERSEDED or RETIRED" % lid)
                continue
            fields = e["fields"]
            dm = re.match(r"\d{4}-\d{2}-\d{2}", (fields.get("Date") or [(0, "")])[0][1])
            need = required + (["Classification"] if cls_from and dm and dm.group(0) >= cls_from else [])
            for name in dict.fromkeys(need):
                if name not in fields:
                    self.add("ids", "ERROR", rel, line, "%s: missing field **%s:**" % (lid, name))
            for name, rows in fields.items():
                if len(rows) > 1:
                    self.add("ids", "ERROR", rel, rows[1][0], "%s: field **%s:** appears %d times" % (lid, name, len(rows)))
            if "Date" in fields and not dm:
                self.add("ids", "ERROR", rel, fields["Date"][0][0], "%s: **Date:** must start YYYY-MM-DD" % lid)
            if "ID" in fields and fields["ID"][0][1] != lid:
                self.add("ids", "ERROR", rel, fields["ID"][0][0], "%s: **ID:** says %r" % (lid, fields["ID"][0][1]))
            if "Status" in fields and not fields["Status"][0][1].startswith(STATUS_WORDS):
                self.add("ids", "ERROR", rel, fields["Status"][0][0],
                         "%s: **Status:** must start with OPEN, PROMOTED, SUPERSEDED or RETIRED" % lid)
        self.check_lesson_links()
        dec = self.p["decisions"]
        dpath = os.path.join(self.root, dec)
        by_num = defaultdict(list)
        legacy_dec = int(b.get("legacyMaxDecision") or 0)
        legacy_re = self.decision_pattern()
        for fn in sorted(os.listdir(dpath)) if dec and os.path.isdir(dpath) else []:
            if not fn.endswith(".md") or fn in SKIP_LESSON_FILES:
                continue
            rel = dec + "/" + fn
            m, dated = legacy_re.match(fn), DECISION_DATED.match(fn)
            if dated:
                if not valid_ymd(dated.group(1)):
                    self.add("ids", "ERROR", rel, None, "decision file name does not start with a real YYYYMMDD date")
            elif m and not (m.group(1) or "").isdigit():
                self.add("ids", "ERROR", rel, None, "brain.decisionNamePattern captured %r, not a number: its "
                         "group must hold the decision number" % (m.group(1) or ""))
            elif m:
                by_num[m.group(1)].append(fn)
                if int(m.group(1)) > legacy_dec:
                    self.add("ids", "ERROR", rel, None, "decision number %s is outside the legacy range (%04d): new "
                             "decisions are YYYYMMDD-<slug>.md (`docs-lint ids new decision <slug>`)" % (m.group(1), legacy_dec))
            else:
                self.add("ids", "ERROR", rel, None, "decision file name must be YYYYMMDD-<slug>.md")
        for num, names in sorted(by_num.items()):
            if len(names) > 1:
                self.add("ids", "ERROR", dec + "/" + names[0], None, "duplicate decision number %s: %s" % (num, ", ".join(names)))
        ch = self.p["changelog"]
        cpath = os.path.join(self.root, ch)
        if ch and not ch.endswith(".md") and os.path.isdir(cpath):
            for fn in sorted(os.listdir(cpath)):
                if fn.endswith(".md") and fn not in SKIP_LESSON_FILES:
                    m = CHANGELOG_FILE.match(fn)
                    if not m or not valid_ymd(m.group(1).replace("-", "")):
                        self.add("ids", "ERROR", ch + "/" + fn, None, "changelog file name must be YYYY-MM-DD-<slug>.md "
                                 "(`docs-lint ids new changelog <slug>`)")
        for rel, d in self.docs.items():
            if self.is_hist(rel) or rel == self.p["lessonsIndex"] or under(rel, self.p["lessons"]):
                continue
            for i, ln in enumerate(d.lines):
                if OPEN_COUNT.search(ln):
                    self.add("ids", "ERROR", rel, i + 1, "hand-kept OPEN count: run `docs-lint ids list` instead")

    def check_index(self):
        idx = self.p["lessonsIndex"]
        if not idx:
            return
        path = os.path.join(self.root, idx)
        if not os.path.isfile(path):
            self.add("index", "ERROR", idx, None, "the lessons index is missing: run `docs-lint ids index`")
            return
        with open(path, encoding="utf-8", errors="replace") as fh:
            cur = fh.read()
        want = generate_index(self.root, self.cfg, self.lessons())
        if cur != want:
            cl, wl = cur.split("\n"), want.split("\n")
            n = next((k for k, (x, y) in enumerate(zip(cl, wl)) if x != y), min(len(cl), len(wl)))
            self.add("index", "ERROR", idx, n + 1, "out of date with the lesson files (generated; do not edit): "
                     "run `docs-lint ids index`")

    def check_cap(self):
        cap = int(self.b.get("openLessonCap") or 25)
        n = sum(e["status"] == "OPEN" for e in self.lessons())
        if n > cap:
            self.add("inbox-cap", "ERROR", self.p["lessons"], None, "%d OPEN lessons, cap %d: triage (promote, "
                     "retire, or classify) before adding another" % (n, cap))

    # ---------- opt-in checks (decision 3: moved in from a consumer's own copy, generic and off by default)
    def profile_rel(self):
        return os.path.relpath(profile.path(self.root), self.root).replace(os.sep, "/")

    def by_base(self):
        if not hasattr(self, "_by_base"):
            self._by_base = defaultdict(list)
            for r in self.docs:
                self._by_base[os.path.basename(r)].append(r)
        return self._by_base

    def resolve_bare(self, here, tok):
        """A bare `NAME.md`: the doc's own folder, then a unique basename among the scanned docs
        and root files, then the repository root. -> (rel or None, how many docs share the name)."""
        local = self.norm(os.path.join(here, tok))
        if local and self.exists(local):
            return local, 1
        hits = self.by_base().get(tok, [])
        if len(hits) == 1:
            return hits[0], 1
        if self.exists(tok):
            return tok, 1
        return None, len(hits)

    def bare_refs(self, rel):
        """[(line_no, raw, resolved or None, shared basename count)] for backticked bare `NAME.md`."""
        d, here, out = self.docs[rel], os.path.dirname(rel), []
        for i, ln in enumerate(d.lines):
            if d.fenced[i]:
                continue
            for m in CODE_SPAN.finditer(ln):
                tok = re.sub(r"(:\d+(-\d+)?|#.*|[.,;:)]+)$", "", m.group(1).strip())
                if BARE_MD_RE.fullmatch(tok):
                    res, n = self.resolve_bare(here, tok)
                    out.append((i + 1, tok, res, n))
        return out

    def check_bare_refs(self):
        """brain.bareRefs: a backticked bare `NAME.md` (no folder) that resolves nowhere; files in
        brain.historical or brain.bareRefs.skip are not checked."""
        cfg = _opt(self.b, "bareRefs")
        sev, skip = _sev(cfg.get("severity"), "WARN"), _str_list(cfg.get("skip"))
        for rel in self.docs:
            if self.is_hist(rel) or glob_match(rel, skip):
                continue
            for ln, raw, res, n in self.bare_refs(rel):
                if res is None:
                    why = ("%d docs have that name: use a relative path" % n if n > 1 else
                           "not in this folder, among the scanned docs or at the repository root: use a path")
                    self.add("bare-refs", sev, rel, ln, "bare `%s` does not resolve: %s" % (raw, why))

    def graph(self):
        """(edges, folder edges): doc -> docs it links or names (links, backticked paths, bare names);
        a link to a folder is its README.md, or every scanned doc in it when it has none."""
        edges, dir_edges = defaultdict(set), defaultdict(set)
        for rel in self.docs:
            targets = [res for _, _, _, res in self.refs(rel)] + [res for _, _, res, _ in self.bare_refs(rel)]
            for res in targets:
                if not res:
                    continue
                readme = res.rstrip("/") + "/README.md"
                node = res if res in self.docs else (readme if readme in self.docs else None)
                if node and node != rel:
                    edges[rel].add(node)
                elif node is None and os.path.isdir(os.path.join(self.root, res)):
                    for r in self.scanned:
                        if under(r, res) and r != rel:
                            edges[rel].add(r)
                            dir_edges[rel].add(r)
        return edges, dir_edges

    def check_routing(self):
        """brain.routing: a scanned doc nothing links to (orphan, ERROR), or one the routing file does
        not reach directly, through one folder README.md or through a linked folder (WARN)."""
        cfg = _opt(self.b, "routing")
        orphan, unreachable = _sev(cfg.get("orphan"), "ERROR"), _sev(cfg.get("unreachable"), "WARN")
        skip = _str_list(cfg.get("skip"))
        kr = self.p["routing"]
        if kr not in self.docs:
            return  # required-files names the missing routing file
        edges, dir_edges = self.graph()
        inbound = defaultdict(set)
        for src, dsts in edges.items():
            for t in dsts:
                inbound[t].add(src)
        reach = set(edges.get(kr, ()))
        for n in list(reach):
            if os.path.basename(n) == "README.md":
                reach |= edges.get(n, set())
        for n in list(reach) + [kr]:
            reach |= dir_edges.get(n, set())
        for rel in self.scanned:
            if rel == kr or glob_match(rel, skip):
                continue
            if not inbound[rel]:
                self.add("routing", orphan, rel, None, "orphan: no other doc or root file links to it")
            elif rel not in reach:
                self.add("routing", unreachable, rel, None, "not reachable from %s (directly, through one "
                         "folder README.md or a linked folder)" % kr)

    @staticmethod
    def _norm_heading(h):
        h = re.sub(r"^[^A-Za-z]*", "", h)           # numbering, section signs, emoji
        return re.sub(r"\s+", " ", h).strip().lower()

    def template_headings(self, rel):
        """The headings of the fenced block with the most headings in `rel`, or None."""
        path = os.path.join(self.root, rel)
        if not os.path.isfile(path):
            return None
        lines = read_lines(path)
        mask, best, block, inside = fence_mask(lines), [], [], False
        for i, ln in enumerate(lines):
            if mask[i] and FENCE_RE.match(ln):
                if inside and len(block) > len(best):
                    best = block
                inside, block = not inside, []
            elif inside:
                m = ATX_RE.match(ln)
                if m and m.group(2):
                    block.append(m.group(2).strip())
        return best or None

    def check_contract_config(self):
        for name, i, _ in contract_specs(self.cfg):
            if name is None:
                self.add("contracts", "ERROR", self.profile_rel(), None, "brain.contracts[%d] needs a unique "
                         "`name` of lowercase words joined by hyphens: skipped" % i)

    def check_contract(self, check, i, spec):
        """brain.contracts[i]: each doc matching `files` (minus `exclude`) has the headerKeys, the
        required `headings` (and `headingsFrom` a template's fenced block), in order when `ordered`,
        the `recommended` ones (WARN), at most maxLines lines (WARN), and every `mustExist` regex
        match is a path that exists. A doc whose Status holds a skipStatus word skips the headings."""
        sev = _sev(spec.get("severity"), "ERROR")
        where = "brain.contracts[%d]" % i
        headings = _str_list(spec.get("headings"))
        tpl = spec.get("headingsFrom")
        if isinstance(tpl, str) and tpl:
            got = self.template_headings(tpl)
            if got is None:
                self.add(check, "ERROR", tpl, None, "%s.headingsFrom: no fenced block with headings here" % where)
            else:
                headings += [h for h in got if h not in headings]
        levels = [x for x in spec.get("levels") or [] if isinstance(x, int)] or [1, 2, 3, 4, 5, 6]
        prefix = spec.get("match") == "prefix"
        aliases = spec.get("aliases") if isinstance(spec.get("aliases"), dict) else {}
        skip_status = [w.lower() for w in _str_list(spec.get("skipStatus"))]
        max_lines = spec.get("maxLines")
        max_lines = max_lines if isinstance(max_lines, int) and not isinstance(max_lines, bool) else 0
        patterns = []
        for p in _str_list(spec.get("mustExist")):
            try:
                patterns.append(re.compile(p))
            except re.error:
                self.add(check, "ERROR", self.profile_rel(), None, "%s.mustExist /%s/ does not compile: skipped" % (where, p))
        files, exclude = _str_list(spec.get("files")), _str_list(spec.get("exclude"))
        for rel in sorted(self.docs):
            if not glob_match(rel, files) or glob_match(rel, exclude):
                continue
            d = self.docs[rel]
            for key in _str_list(spec.get("headerKeys")):
                if key.lower() not in d.header:
                    self.add(check, sev, rel, 1, "header has no `> %s:` line" % key)
            for n, ln in enumerate(d.lines):
                for rx in patterns:
                    for m in rx.finditer(ln):
                        if not self.exists(m.group(0)):
                            self.add(check, sev, rel, n + 1, "`%s` does not exist" % m.group(0))
            if any(w in d.status().lower() for w in skip_status):
                continue
            hs = [self._norm_heading(h) for _, lvl, h in d.headings() if lvl in levels]

            def pos(name):
                want = self._norm_heading(name)
                return next((k for k, h in enumerate(hs) if h == want or (prefix and h.startswith(want))), None)
            found = []
            for name in headings:
                k = pos(name)
                if k is not None:
                    found.append(k)
                    continue
                alias = next((a for a in _str_list(aliases.get(name)) if pos(a) is not None), None)
                if alias:
                    self.add(check, "WARN", rel, None, "uses `%s`: the contract heading is `%s`" % (alias, name))
                else:
                    self.add(check, sev, rel, None, "missing heading `%s`" % name)
            if spec.get("ordered") is True and found != sorted(found):
                self.add(check, sev, rel, None, "required headings out of order (%s)" % ", ".join(headings))
            for name in _str_list(spec.get("recommended")):
                if pos(name) is None:
                    self.add(check, "WARN", rel, None, "missing recommended heading `%s`" % name)
            if max_lines > 0 and len(d.lines) > max_lines:
                self.add(check, "WARN", rel, None, "%d lines, more than %s.maxLines %d" % (len(d.lines), where, max_lines))

    def instruction_files(self):
        """brain.rootFiles, .claude/**/*.md (not worktrees or node_modules) and instructions.files."""
        out = [r for r in self.b.get("rootFiles") or [] if os.path.isfile(os.path.join(self.root, r))]
        for dp, dns, fns in os.walk(os.path.join(self.root, ".claude")):
            dns[:] = sorted(x for x in dns if x not in INSTRUCTION_SKIP_DIRS)
            for fn in sorted(fns):
                if fn.endswith(".md"):
                    out.append(os.path.relpath(os.path.join(dp, fn), self.root).replace(os.sep, "/"))
        for r in _str_list((self.cfg.get("instructions") or {}).get("files")):
            if os.path.isfile(os.path.join(self.root, r)):
                out.append(r)
        return list(dict.fromkeys(out))

    def check_banned(self):
        """brain.bannedWords: words (whole word, any case) and patterns (regexes) that must not appear
        in the instruction files (or the `files` globs over them and the scanned docs). A line with
        allowMarker passes; a file whose first lines match fileAllowPattern passes."""
        bw = _opt(self.b, "bannedWords")
        sev = _sev(bw.get("severity"), "ERROR")
        rules = [("banned word `%s`" % w, re.compile(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(w), re.I))
                 for w in _str_list(bw.get("words"))]
        for p in _str_list(bw.get("patterns")):
            try:
                rules.append(("banned pattern /%s/" % p, re.compile(p)))
            except re.error:
                self.add("banned-words", "ERROR", self.profile_rel(), None,
                         "brain.bannedWords.patterns /%s/ does not compile: skipped" % p)
        banner = None
        if isinstance(bw.get("fileAllowPattern"), str) and bw["fileAllowPattern"]:
            try:
                banner = re.compile(bw["fileAllowPattern"])
            except re.error:
                self.add("banned-words", "ERROR", self.profile_rel(), None,
                         "brain.bannedWords.fileAllowPattern does not compile: no file passes by it")
        marker = bw.get("allowMarker") if isinstance(bw.get("allowMarker"), str) else ""
        files, exclude = _str_list(bw.get("files")), _str_list(bw.get("exclude"))
        cands = self.instruction_files()
        if files:
            cands = [r for r in dict.fromkeys(cands + sorted(self.docs)) if glob_match(r, files)]
        for rel in cands:
            if glob_match(rel, exclude):
                continue
            d = self.docs.get(rel)
            if d is None:
                d = self.extra_docs[rel] = Doc(self.root, rel)
            if banner and any(banner.search(x) for x in d.lines[:BANNER_LINES]):
                continue
            for n, ln in enumerate(d.lines):
                if marker and marker in ln:
                    continue
                for what, rx in rules:
                    if rx.search(ln):
                        self.add("banned-words", sev, rel, n + 1, what)

    def run(self, only=None):
        """Every active check (CHECKS and the opt-ins the profile turns on), or only those named."""
        steps = [("required-files", self.check_required), ("header", self.check_headers),
                 ("links", self.check_links), ("anchors", self.check_anchors),
                 ("status-consistency", self.check_status), ("stale", self.check_stale),
                 ("overclaim", self.check_overclaims), ("append-only", self.check_append_only),
                 ("ids", self.check_ids), ("index", self.check_index), ("inbox-cap", self.check_cap),
                 ("bare-refs", self.check_bare_refs), ("routing", self.check_routing),
                 ("banned-words", self.check_banned), ("contracts", self.check_contract_config)]
        steps += [(n, (lambda n=n, i=i, s=s: self.check_contract(n, i, s)))
                  for n, i, s in contract_specs(self.cfg) if n]
        for name, fn in steps:
            if (name in only) if only else (name in self.active):
                fn()
        if only:
            self.findings = [f for f in self.findings if f["check"] in only]
        return self.findings


# ---------------------------------------------------------------- baseline (brain.baselineFile)
BASELINE_ABOUT = ("Known docs-lint brain ERROR findings (check, file, message; no line numbers). docs-lint brain exits 1 "
                  "only on findings not listed here. Written by `docs-lint brain --update-baseline`; shrink it, "
                  "never grow it by hand.")


class BaselineError(ValueError):
    """brain.baselineFile is outside the project or not a baseline file."""


def finding_key(f):
    return (f["check"], f["file"], f["message"])


def baseline_path(root, cfg):
    """-> (absolute path, relative path) of brain.baselineFile, or (None, "") when not set. Raises
    BaselineError when it points outside the project."""
    raw = cfg["brain"].get("baselineFile") or ""
    if not isinstance(raw, str) or not raw.strip():
        return None, ""
    real_root = os.path.realpath(root)
    full = os.path.realpath(os.path.join(real_root, raw.strip()))
    if not full.startswith(real_root + os.sep):
        raise BaselineError("brain.baselineFile %s is outside the project" % raw.strip())
    return full, os.path.relpath(full, real_root).replace(os.sep, "/")


def load_baseline(path, rel):
    """-> {(check, file, message): count}, or None when the file does not exist. Raises
    BaselineError when it is not a baseline file."""
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        known = defaultdict(int)
        for e in data["findings"]:
            known[(str(e["check"]), str(e["file"]), str(e["message"]))] += max(int(e.get("count", 1)), 1)
        return dict(known)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise BaselineError("%s is not a docs-lint brain baseline (%s): fix it or write it again with "
                            "`docs-lint brain --update-baseline`" % (rel, exc.__class__.__name__))


def apply_baseline(findings, known, checks):
    """Mark each ERROR finding `baseline: True` while `known` still has a count for its key, else
    False. -> {"known", "new", "fixed"}; fixed counts entries of the `checks` that ran with no
    finding left."""
    left = dict(known or {})
    n_known = n_new = 0
    for f in findings:
        if f["severity"] != "ERROR":
            continue
        k = finding_key(f)
        if left.get(k, 0) > 0:
            left[k] -= 1
            f["baseline"] = True
            n_known += 1
        else:
            f["baseline"] = False
            n_new += 1
    fixed = sum(n for (c, _, _), n in left.items() if c in checks and n > 0)
    return {"known": n_known, "new": n_new, "fixed": fixed}


def baseline_text(findings, known, checks):
    """The baseline file for `findings` (ERRORs only); entries of checks that did not run are kept."""
    counts = defaultdict(int)
    for (c, fl, m), n in (known or {}).items():
        if c not in checks:
            counts[(c, fl, m)] += n
    for f in findings:
        if f["severity"] == "ERROR":
            counts[finding_key(f)] += 1
    rows = [{"check": c, "file": fl, "message": m, "count": n} for (c, fl, m), n in sorted(counts.items())]
    return json.dumps({"about": BASELINE_ABOUT, "version": 1, "findings": rows}, indent=2,
                      ensure_ascii=False) + "\n", len(rows)


def report(lint, findings, as_json, cap, only=None, out=None):
    """Print the findings; -> totals {"ERROR", "WARN", "suppressed"}."""
    import sys
    out = out or sys.stdout
    by = defaultdict(list)
    for f in findings:
        by[f["check"]].append(f)
    totals = {"ERROR": sum(f["severity"] == "ERROR" for f in findings),
              "WARN": sum(f["severity"] == "WARN" for f in findings),
              "suppressed": sum(lint.suppressed.values())}
    if as_json:
        return totals
    for c in (only or getattr(lint, "active", CHECKS)):
        fs = sorted(by[c], key=lambda f: (f["severity"] != "ERROR", f["file"], f["line"] or 0))
        e = sum(f["severity"] == "ERROR" for f in fs)
        print("== %s: %d ERROR, %d WARN" % (c, e, len(fs) - e)
              + (", %d suppressed" % lint.suppressed[c] if lint.suppressed[c] else "")
              + ("  ok" if not fs else ""), file=out)
        for f in fs[:cap or None]:
            loc = f["file"] + (":%d" % f["line"] if f["line"] else "")
            print("  %-5s %s  %s%s" % (f["severity"], loc, f["message"], "  [baseline]" if f.get("baseline") else ""),
                  file=out)
        if cap and len(fs) > cap:
            print("  ... %d more (use --max-per-check 0 or --json)" % (len(fs) - cap), file=out)
    print("\nTOTAL: %d ERROR, %d WARN, %d suppressed (%d files scanned)"
          % (totals["ERROR"], totals["WARN"], totals["suppressed"], len(lint.docs)), file=out)
    return totals
