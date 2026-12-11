"""The project profile: <project>/.claude/harness-profile.json.

One file per project holds every project fact the plugin needs. The plugin's code stays generic.
Missing keys fall back to DEFAULTS (deep-merged), so a project with no profile still works. A
paths.* key the profile leaves out follows the closest folder it does set (resolve_paths), so a
profile with only docsRoot "kb" gets kb/work, kb/brain, kb/brain/lessons, kb/PROJECT_STATE.md.
A broken profile file is reported by `errors()` and otherwise treated as absent. A critical key
with the wrong type (TYPE_CHECKS: mainBranches, guards.*, modes, verify.*, paths, envFiles,
secrets.*, ticketPrefix, lessons.*, tickets.*, brain.*, session.*, completionGate.*, setup.defaultAllow;
checked in code, no jsonschema) gets its DEFAULTS value and is named by
`errors()` (the session banner shows it); `guard_errors()` is the part the guards fail closed on
(unreadable, or a type error under guards.* or mainBranches). In guards.hardStops,
guards.protectedPaths and session.checks only the bad entries are dropped. The 0.4.0 leftovers harvestFrom
and postEdit are ignored (still named in the schema, so an old profile shows no unknown-key line).

    from harness_lib import profile
    prof = profile.load(root)
    prof["paths"]["work"]                       # "docs/work"
    profile.mode_for_paths(prof, ["src/a.ts"])  # "lean" | "standard" | "strict"
    profile.tiers_for_paths(prof, paths)        # ["app", ...] (floorTiers + tierRules matches)
    entries, err = profile.protected_paths(prof, root)   # guards.protectedPaths, compiled
    profile.protected_hit(entries, "/abs/path", tree=False)   # the entry the path falls in, or None
"""

import copy
import json
import os
import re
import sys
import unicodedata

from harness_lib import hookio

PROFILE_REL = os.path.join(".claude", "harness-profile.json")
MODES = ("lean", "standard", "strict")

DEFAULTS = {
    "minVersion": "0.0.0",
    "project": "",
    "ticketPrefix": "T",
    "mainBranches": ["main", "master"],
    "reviewRequiredFrom": "",
    "modesFrom": "",
    "paths": {
        "work": "docs/work",
        "lessons": "docs/brain/lessons",
        "systemTruth": "",
        "facts": ".claude/harness-facts.md",
        "evals": "docs/evals/cases",
        "docLocations": ".claude/doc-locations.json",
        "secretAllow": ".claude/secret-scan-allow.txt",
        "docsRoot": "docs",
        "brain": "docs/brain",
        "index": "docs/INDEX.md",
        "playbooks": "docs/playbooks",
        "architecture": "docs/architecture",
        "evidence": "docs/work/evidence",
        "scratch": ".harness/scratch",
        "lessonsIndex": "docs/brain/LESSONS.md",
        "routing": "docs/brain/KNOWLEDGE_ROUTING.md",
        "changelog": "docs/brain/changelog",
        "decisions": "docs/decisions",
        "glossary": "",          # grilling's glossary file; "" = the skill asks once where to write
    },
    "records": {
        "handoff": {"file": "", "section": "## Session handoff", "line": "NEXT EXACT ACTION", "maxAgeDays": 3},
    },
    "budgets": {
        "claudeMdLines": 200,
        "claudeMdBytes": 4096,
        "ruleLines": 200,
        "skillLines": 500,
        "skillDescriptionChars": 1536,
        "sessionStartChars": 10000,
        "lessonLines": 60,
        "playbookLines": 300,
        "docChars": 40000,
    },
    # The docs tools' settings (bin/brain-lint, docs-check, instructions-check; harness_lib.brain).
    # brain.header.keys is left out on purpose: profile.load deep-merges dicts, and a project's
    # `keys` must replace brain's default ({"Status": "WARN", "Owner": "WARN"}), not extend it.
    "brain": {
        "scan": [],
        "rootFiles": ["CLAUDE.md", "AGENTS.md"],
        "exclude": [],
        "historical": [],
        "requiredFiles": [],
        "appendOnly": [],
        "header": {"strict": [], "relaxed": [], "skip": []},
        "staleDays": 45,
        "codeRoots": ["src/"],
        "pathRoots": ["docs/", "scripts/", ".github/", ".claude/"],
        "overclaimPhrases": [],
        "overclaimWindow": 2,
        "openLessonCap": 25,
        "legacyMaxLesson": 0,
        "legacyMaxDecision": 0,
        "classificationFrom": "",
        "lessonRequiredFields": ["ID", "Date", "Area", "What happened", "Incorrect assumption or failure",
                                 "Impact", "How it was detected", "Correct behaviour",
                                 "Permanent prevention", "Related Brain documents", "Status"],
        "extraChecks": [],
        "decisionNamePattern": "",
        "baselineFile": "",
    },
    # harness-learn: search prints index lines up to recallBudget characters; triage flags open
    # lessons unused for staleDays (not brain.staleDays, which is about doc review age).
    "lessons": {"recallBudget": 2000, "staleDays": 90},
    # ticket-state: another developer's claim older than claimStaleHours is stale.
    "tickets": {"claimStaleHours": 24},
    "docs": {"brokenLinkBaseline": None, "baselineFile": "", "exclude": []},
    "instructions": {"pathRoots": ["docs/", "scripts/", "src/", ".claude/", ".github/"], "files": []},
    "envFiles": {"local": ".env.local", "also": [], "valueScan": False},
    "modes": {"strict": [], "standard": []},
    "verify": {
        "budgetSeconds": 530,
        "floorTiers": [],
        "tierRules": [],
        "tiers": {"harness": [], "app": [], "db": []},
    },
    "guards": {
        "hardStops": [],
        "protectedPaths": [],
        "prodHosts": [],
        "installAllow": [],
        "dbHostsAllow": [],
        "destructiveSql": "ask",
        "expandPackageScripts": False,
    },
    "secrets": {"extraPatterns": [], "promptAllowMarkers": []},
    "setup": {"autoMode": {"allow": [], "soft_deny": [], "environment": []}, "defaultAllow": True},
    # 0.3.0: session-start extras, completion gate options.
    # verify.baseRef/branchBaseKey/modeTiers and tickets.requiredCriteria/legacyGlob have no
    # DEFAULTS on purpose (absent = off in bin/verify and bin/ticket-state); _validate drops a bad one.
    "session": {"minClaudeCode": "", "warnIfSandboxOff": False, "show": [], "checks": []},
    "completionGate": {"claims": "done", "onCrash": "allow"},
}

_CACHE = {}
_RAW = {}             # root -> the profile file's own JSON object (no defaults merged)
_ERRORS = {}          # root -> text: unreadable profile, or wrong types (defaults used)
_GUARD_ERRORS = {}    # root -> text: the part of _ERRORS that touches the guards (guard_errors)
GUARD_KEYS = ("guards", "mainBranches")   # a type error under these makes the guards fail closed


def _is_str_list(value, nonempty=False):
    return (isinstance(value, list) and all(isinstance(v, str) and v.strip() for v in value)
            and (bool(value) or not nonempty))


def _is_pos_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _is_pos_num(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value \
        and value != float("inf") and value > 0


def _check_hard_stops(items):
    if not isinstance(items, list):
        return "is not a list"
    for n, item in enumerate(items):
        if not isinstance(item, dict):
            return "[%d] is not an object" % n
        if item.get("kind", "pattern") not in ("pattern", "cli"):
            return "[%d] kind is not pattern or cli" % n
        if item.get("kind") == "cli":
            if not _is_str_list(item.get("program"), nonempty=True):
                return "[%d] (cli) has no program list" % n
            for key in ("readOnly", "only"):
                if key in item and not _is_str_list(item[key]):
                    return "[%d] %s is not a list of strings" % (n, key)
        elif not isinstance(item.get("pattern"), str) or not item["pattern"]:
            return "[%d] has no pattern" % n
        if item.get("decision", "ask") not in ("ask", "deny"):
            return "[%d] decision is not ask or deny" % n
        if item.get("subagentDecision", "ask") not in ("ask", "deny"):
            return "[%d] subagentDecision is not ask or deny" % n
        if "switch" in item and not _switch_name(item["switch"]):
            return "[%d] switch is not a switch name ([a-z0-9_]+)" % n
    return None


def _switch_name(value):
    """A rule's own switch: a name such as prod_db (hookio.switch reads it; unknown names are on)."""
    return isinstance(value, str) and re.match(r"^[a-z0-9_]{1,40}$", value) is not None


def _check_protected(items):
    if not isinstance(items, list):
        return "is not a list"
    for n, item in enumerate(items):
        if not isinstance(item, dict):
            return "[%d] is not an object" % n
        if item.get("decision", "deny") not in ("ask", "deny"):
            return "[%d] decision is not ask or deny" % n
        if "read" in item and not isinstance(item["read"], bool):
            return "[%d] read is not true or false" % n
        if "anywhere" in item and not isinstance(item["anywhere"], bool):
            return "[%d] anywhere is not true or false" % n
        if "except" in item and not _is_str_list(item["except"]):
            return "[%d] except is not a list of strings" % n
        if item.get("subagentDecision", "deny") not in ("ask", "deny"):
            return "[%d] subagentDecision is not ask or deny" % n
        if "write" in item and not isinstance(item["write"], bool):
            return "[%d] write is not true or false" % n
        if "switch" in item and not _switch_name(item["switch"]):
            return "[%d] switch is not a switch name ([a-z0-9_]+)" % n
    return None


def _check_tiers(tiers):
    if not isinstance(tiers, dict):
        return "is not an object"
    for name, checks in tiers.items():
        if not isinstance(checks, list):
            return "%s is not a list" % name
        for n, chk in enumerate(checks):
            if not isinstance(chk, dict):
                return "%s[%d] is not an object" % (name, n)
            if "cmd" in chk and not _is_str_list(chk["cmd"], nonempty=True):
                return "%s[%d].cmd is not a list of strings" % (name, n)
    return None


def _check_tier_rules(rules):
    if not isinstance(rules, list):
        return "is not a list"
    for n, rule in enumerate(rules):
        if not isinstance(rule, dict):
            return "[%d] is not an object" % n
        if "globs" in rule and not _is_str_list(rule["globs"]):
            return "[%d].globs is not a list of strings" % n
        if "tiers" in rule and not _is_str_list(rule["tiers"]):
            return "[%d].tiers is not a list of strings" % n
    return None


def _check_modes(modes):
    if not isinstance(modes, dict):
        return "is not an object"
    for k in ("standard", "strict"):
        if k in modes and not _is_str_list(modes[k]):
            return "%s is not a list of strings" % k
    return None


def _check_mode_lists(v):
    """The shape only: {mode: [tier names]}; ticket-state's done-check names a bad tier and fails."""
    if not isinstance(v, dict):
        return "is not an object"
    for k, x in v.items():
        if k not in MODES or not isinstance(x, list):
            return "%s is not a mode with a list of tier names" % k
    return None


def _check_criteria(v):
    """The shape only: {mode: [entries]}. A malformed entry is left to ticket-state, whose
    done-check names it and fails (closed); dropping the whole key here would open the gate."""
    if not isinstance(v, dict):
        return "is not an object"
    for k, items in v.items():
        if k not in MODES or not isinstance(items, list):
            return "%s is not a mode with a list of criteria" % k
    return None


def _check_cmd_items(v, name):
    """[{<name>: ..., cmd: [argv], timeout: seconds}] (session.checks: name)."""
    if not isinstance(v, list):
        return False
    for x in v:
        if not (isinstance(x, dict) and _is_str_list(x.get("cmd"), nonempty=True)
                and (x.get("timeout") is None or _is_pos_num(x.get("timeout")))):
            return False
        if name == "globs" and not _is_str_list(x.get("globs"), nonempty=True):
            return False
        if name == "name" and not isinstance(x.get("name"), str):
            return False
    return True


# The critical keys checked in code (no jsonschema): (dotted key, checker -> problem text or None).
# A key with a problem gets its DEFAULTS value; errors() names it, and a problem under GUARD_KEYS
# makes guard-bash and guard-files treat the profile as broken (ask), never silently off.
TYPE_CHECKS = [
    ("mainBranches", lambda v: None if _is_str_list(v, nonempty=True) else "is not a non-empty list of branch names"),
    ("guards", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("guards.hardStops", _check_hard_stops),
    ("guards.protectedPaths", _check_protected),
    ("guards.prodHosts", lambda v: None if _is_str_list(v) else "is not a list of strings"),
    ("guards.installAllow", lambda v: None if _is_str_list(v) else "is not a list of strings"),
    ("guards.dbHostsAllow", lambda v: None if _is_str_list(v) else "is not a list of host names"),
    ("guards.destructiveSql", lambda v: None if v in ("ask", "deny") else "is not ask or deny"),
    ("guards.expandPackageScripts", lambda v: None if isinstance(v, bool) else "is not true or false"),
    ("ticketPrefix", lambda v: None if isinstance(v, str) else "is not a string"),
    ("paths", lambda v: None if isinstance(v, dict) and all(isinstance(x, str) for x in v.values())
     else "is not an object of strings"),
    ("envFiles", lambda v: None if isinstance(v, dict) and isinstance(v.get("local", ""), str) else "is not an object"),
    ("modes", _check_modes),
    ("verify", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("verify.tiers", _check_tiers),
    ("verify.tierRules", _check_tier_rules),
    ("verify.floorTiers", lambda v: None if _is_str_list(v) else "is not a list of strings"),
    ("verify.budgetSeconds", lambda v: None if isinstance(v, int) and not isinstance(v, bool) and v >= 1
     else "is not a whole number of seconds"),
    ("lessons", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("lessons.recallBudget", lambda v: None if _is_pos_int(v) else "is not a whole number above 0"),
    ("lessons.staleDays", lambda v: None if _is_pos_int(v) else "is not a whole number above 0"),
    ("tickets", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("tickets.claimStaleHours", lambda v: None if _is_pos_num(v) else "is not a number above 0"),
    ("secrets", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("secrets.extraPatterns", lambda v: None if isinstance(v, list) and all(isinstance(x, dict) for x in v)
     else "is not a list of objects"),
    ("secrets.promptAllowMarkers", lambda v: None if _is_str_list(v) else "is not a list of strings"),
    # 0.3.0 keys (a key with no DEFAULTS entry is dropped when wrong: absent = off)
    ("envFiles.also", lambda v: None if _is_str_list(v) else "is not a list of paths"),
    ("envFiles.valueScan", lambda v: None if isinstance(v, bool) or _is_str_list(v)
     else "is not true, false or a list of paths"),
    ("verify.baseRef", lambda v: None if isinstance(v, str) and not v.startswith("-") else "is not a ref name"),
    ("verify.branchBaseKey", lambda v: None if isinstance(v, str) and (v == "" or re.match(r"^[A-Za-z][A-Za-z0-9-]*$", v))
     else "is not a git config variable name (letters, digits, -; starts with a letter)"),
    ("verify.modeTiers", _check_mode_lists),
    ("verify.baselineDependencyDirs", lambda v: None if _is_str_list(v) else "is not a list of folder names"),
    ("tickets.requiredCriteria", _check_criteria),
    ("tickets.legacyGlob", lambda v: None if isinstance(v, str) or _is_str_list(v) else "is not a glob or a list of globs"),
    ("brain.decisionNamePattern", lambda v: None if isinstance(v, str) else "is not a string"),
    ("brain.baselineFile", lambda v: None if isinstance(v, str) else "is not a string"),
    ("session", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("session.minClaudeCode", lambda v: None if isinstance(v, str) and (v == "" or re.match(r"^\d+\.\d+\.\d+$", v))
     else "is not a version X.Y.Z"),
    ("session.warnIfSandboxOff", lambda v: None if isinstance(v, bool) else "is not true or false"),
    ("setup.defaultAllow", lambda v: None if isinstance(v, bool) else "is not true or false"),
    ("session.show", lambda v: None if isinstance(v, list) and all(x in ("dirty", "openLessons") for x in v)
     else "is not a list of dirty / openLessons"),
    ("session.checks", lambda v: None if _check_cmd_items(v, "name") else "is not a list of {name, cmd, timeout} objects"),
    ("completionGate", lambda v: None if isinstance(v, dict) else "is not an object"),
    ("completionGate.claims", lambda v: None if v in ("done", "pr-ready") else "is not done or pr-ready"),
    ("completionGate.onCrash", lambda v: None if v in ("allow", "block") else "is not allow or block"),
]


ITEM_LISTS = ("guards.hardStops", "guards.protectedPaths", "session.checks")
_NO_DEFAULT = object()


def _validate(prof):
    """Check TYPE_CHECKS on the merged profile in place: a key with the wrong type gets its
    DEFAULTS value. Returns [(dotted key, problem)]."""
    problems = []
    for key, check in TYPE_CHECKS:
        parts = key.split(".")
        parent = prof
        for part in parts[:-1]:
            parent = parent.get(part) if isinstance(parent, dict) else None
        if not isinstance(parent, dict):
            continue
        if parts[-1] not in parent:
            continue          # a key with no DEFAULTS entry that the profile does not set
        value = parent.get(parts[-1])
        why = check(value)
        if why and key in ITEM_LISTS and isinstance(value, list):
            # one bad entry: drop that entry, keep the good ones (a deny stays a deny)
            parent[parts[-1]] = [item for item in value if check([item]) is None]
            problems.append((key, why))
        elif why:
            default = DEFAULTS
            for part in parts:
                default = default.get(part, _NO_DEFAULT) if isinstance(default, dict) else _NO_DEFAULT
            if default is _NO_DEFAULT:
                parent.pop(parts[-1], None)      # no DEFAULTS value: absent = off
            else:
                parent[parts[-1]] = copy.deepcopy(default)
            problems.append((key, why))
    return problems


def _problem_text(problems):
    return "; ".join("%s %s (default used)" % (k, why) for k, why in problems)


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def path(root):
    return os.path.join(root, PROFILE_REL)


def load(root=None):
    """The merged profile for `root` (default: the project root)."""
    root = root or hookio.project_root()
    if root in _CACHE:
        return _CACHE[root]
    _ERRORS.pop(root, None)
    _GUARD_ERRORS.pop(root, None)
    data = {}
    p = path(root)
    if os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                _ERRORS[root] = _GUARD_ERRORS[root] = "profile is not a JSON object"
                data = {}
        except Exception as exc:  # broken profile: defaults, error reported
            _ERRORS[root] = _GUARD_ERRORS[root] = "profile unreadable: %s" % exc.__class__.__name__
            data = {}
    _RAW[root] = data
    prof = _merge(DEFAULTS, data)
    problems = _validate(prof) if data else []
    if problems:
        _ERRORS[root] = _problem_text(problems)
        guard = [(k, why) for k, why in problems if k.split(".")[0] in GUARD_KEYS]
        if guard:
            _GUARD_ERRORS[root] = _problem_text(guard)
    raw_paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
    prof["paths"].update(resolve_paths(raw_paths))   # a path left out follows its closest set folder
    _CACHE[root] = prof
    return prof


def explicit(root, dotted):
    """The value the profile FILE sets at `dotted` (e.g. "guards.destructiveSql"), or None when it
    leaves it to the default. load(root) first."""
    load(root)
    node = _RAW.get(root) or {}
    for key in dotted.split("."):
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def exists(root):
    return os.path.isfile(path(root))


def errors(root):
    """A short text when the profile is unreadable or a critical key has the wrong type (that key
    then uses its default), else None."""
    load(root)
    return _ERRORS.get(root)


def guard_errors(root):
    """errors(root) limited to what the guards depend on: an unreadable profile, or a wrong type
    under guards.* or mainBranches. guard-bash and guard-files ask while this is set; a type
    error elsewhere (modes, verify, ...) only falls back to the default and shows in the banner."""
    load(root)
    return _GUARD_ERRORS.get(root)


def _matches(paths, globs):
    for p in paths:
        for g in globs or []:
            if hookio.glob_match(p, g):
                return True
    return False


def mode_for_paths(prof, paths, floor="lean"):
    """The ticket mode from the profile's risk globs; never lower than `floor` (raise-only)."""
    mode = floor if floor in MODES else "lean"
    if _matches(paths, prof.get("modes", {}).get("standard")):
        mode = max(mode, "standard", key=MODES.index)
    if _matches(paths, prof.get("modes", {}).get("strict")):
        mode = "strict"
    return mode


def tiers_for_paths(prof, paths):
    """Tier floor: verify.floorTiers (default none), plus every tier whose rule glob matches a path."""
    tiers = []
    for t in prof.get("verify", {}).get("floorTiers") or []:
        if isinstance(t, str) and t and t not in tiers:
            tiers.append(t)
    for rule in prof.get("verify", {}).get("tierRules", []):
        if not isinstance(rule, dict):
            continue
        if _matches(paths, rule.get("globs") or [rule.get("glob", "")]):
            for t in rule.get("tiers", []):
                if t not in tiers:
                    tiers.append(t)
    return tiers


def modes_apply(prof, created):
    """True when mode requirements apply to a ticket created on `created` (YYYY-MM-DD...):
    modesFrom empty = every ticket; else tickets created on or after that date."""
    since = str(prof.get("modesFrom") or "").strip()
    return not since or str(created or "")[:10] >= since[:10]


def _clean_rel(value):
    return str(value or "").strip().strip("/")


def resolve_paths(explicit_paths):
    """Every paths.* key as the project means it. A key the profile sets keeps its value. A key it
    leaves out follows the closest folder the profile does set: its DEFAULTS value with the
    longest DEFAULTS prefix that belongs to an explicitly set key replaced by that key's value.
    So a profile that sets only docsRoot "kb" gets kb/brain, kb/playbooks, kb/brain/lessons, and
    one that sets docsRoot and brain gets brain's routing and changelog under its brain folder.
    systemTruth (default "") follows docsRoot as <docsRoot>/PROJECT_STATE.md."""
    explicit = {k: _clean_rel(v) for k, v in (explicit_paths or {}).items()
                if isinstance(v, str) and v.strip()}
    defaults = {k: _clean_rel(v) for k, v in DEFAULTS["paths"].items()}
    defaults["systemTruth"] = (defaults.get("docsRoot") or "docs") + "/PROJECT_STATE.md"
    out = {}
    for key, default in defaults.items():
        if key in explicit:
            out[key] = explicit[key]
            continue
        best = None
        for other, value in explicit.items():
            base = defaults.get(other)
            if other == key or not base or base == default:
                continue
            if default.startswith(base + "/") and (best is None or len(base) > len(best[0])):
                best = (base, value)
        out[key] = best[1] + default[len(best[0]):] if best else default
    return out


def resolved(root):
    """profile.load(root) with paths from resolve_paths over what the profile file sets (a copy)."""
    prof = copy.deepcopy(load(root))
    raw = {}
    try:
        with open(path(root), encoding="utf-8") as fh:
            data = json.load(fh)
        raw = data.get("paths") if isinstance(data, dict) and isinstance(data.get("paths"), dict) else {}
    except (OSError, ValueError):
        raw = {}
    paths = dict(prof.get("paths") or {})
    paths.update(resolve_paths(raw))
    prof["paths"] = paths
    return prof


# Profile paths that hold paperwork, not code: a change there after a verify or a review keeps it
# valid (with the work folder). ticket-state's fingerprint and harness-gh's stale-evidence check
# both leave them out (fingerprint_excludes).
DOC_PATH_KEYS = ("decisions", "facts", "glossary")


def doc_path_exclude(value):
    """The repo-relative path of a paths.<doc key> value to leave out of the fingerprint, or "" when the
    value is unset or could cover more than a doc folder or file (`.`, absolute, `..`, a glob, pathspec
    magic): such a value would blind the gate, so it is ignored."""
    if not isinstance(value, str):
        return ""
    rel = value.strip()
    if not rel or rel.startswith(("/", ":", "-", "~")) or any(c in rel for c in "*?[\\\t\n"):
        return ""
    rel = rel.rstrip("/")
    parts = rel.split("/")
    if not rel or any(p in ("", ".", "..") for p in parts):
        return ""
    return rel


PAPERWORK_SUFFIXES = (".md",)   # tracked files a paperwork exclude may hold (plus dot files: .gitkeep)
EXCLUDE_LS_TIMEOUT = 5.0


def _code_files(root, rels):
    """{rel: first file below rel that is not paperwork} for the candidate excludes, tracked or untracked
    and not ignored (what the fingerprint hashes), in one `git ls-files` call; None when git cannot list
    them (not a repo, a timeout)."""
    rc, out, _ = hookio.run(["git", "-C", root, "ls-files", "-z", "-c", "-o", "--exclude-standard", "--"] +
                            [":(literal)" + rel for rel in rels], timeout=EXCLUDE_LS_TIMEOUT)
    if rc != 0:
        return None
    found = {}
    for f in out.split("\0"):
        name = f.rsplit("/", 1)[-1]
        if not f or name.startswith(".") or name.lower().endswith(PAPERWORK_SUFFIXES):
            continue
        for rel in rels:
            if rel not in found and (f == rel or f.startswith(rel + "/")):
                found[rel] = f
    return found


def _norm(rel):
    """`./docs/work` -> `docs/work`; `.` and `..` stay for doc_path_exclude to refuse."""
    return os.path.normpath(rel).replace(os.sep, "/")


def fingerprint_excludes(prof, root=None, warnings=None):
    """The git pathspecs (":(exclude)<path>") the scope fingerprint and the stale-evidence check leave
    out: the work folder, the evals results folder, .claude/settings.local.json and the paperwork paths
    (DOC_PATH_KEYS). Fail closed: a value that could cover more than a folder or file (`.`, absolute,
    `..`, a glob: doc_path_exclude), or a path holding a file that is not paperwork (.md or a dot file
    such as .gitkeep; tracked or untracked and not ignored; one `git ls-files` in `root`, default the
    project root; every path when git cannot list them) is left IN the fingerprint, and a line saying why goes to `warnings` (a list) when
    given. The ticket's scope is not known here, so an exclude that covers a scope path is not refused."""
    paths = prof.get("paths") or {}
    warns = warnings if isinstance(warnings, list) else []
    cands = []   # (key, rel)
    raw_work = paths.get("work")
    work = doc_path_exclude(_norm((raw_work if isinstance(raw_work, str) else "").strip().strip("/") or "docs/work"))
    if work:
        cands.append(("work", work))
    else:
        warns.append("paths.work %r could cover more than the work folder; ticket files stay in the "
                     "fingerprint" % raw_work)
    evals = (paths.get("evals") or "").strip().strip("/") if isinstance(paths.get("evals"), str) else ""
    if evals:
        parent = os.path.dirname(evals).replace(os.sep, "/")
        results = doc_path_exclude(_norm(parent + "/results" if parent else "results"))
        if results:
            cands.append(("evals", results))
        else:
            warns.append("paths.evals %r: its results folder could cover more than a folder; it stays in "
                         "the fingerprint" % paths.get("evals"))
    for key in DOC_PATH_KEYS:
        value = paths.get(key)
        rel = doc_path_exclude(value)
        if rel:
            if all(rel != r for _, r in cands):
                cands.append((key, rel))
        elif isinstance(value, str) and value.strip():
            warns.append("paths.%s %r could cover more than a doc folder or file; it stays in the "
                         "fingerprint" % (key, value))
    code = _code_files(root or hookio.project_root(), [r for _, r in cands]) if cands else {}
    out = []
    for key, rel in cands:
        if code is None:
            warns.append("paths.%s %r: git could not list its tracked files; it stays in the fingerprint"
                         % (key, rel))
        elif rel in code:
            warns.append("paths.%s %r holds tracked code (%s); it stays in the fingerprint" % (key, rel, code[rel]))
        else:
            out.append(":(exclude)" + rel)
    out.append(":(exclude).claude/settings.local.json")
    return out


def handoff_spec(prof):
    """(file relative to the root, section heading, line label) of the session hand-off record:
    records.handoff.file, else paths.systemTruth, else <paths.docsRoot>/PROJECT_STATE.md."""
    rec = (prof.get("records") or {}).get("handoff") or {}
    rec = rec if isinstance(rec, dict) else {}
    paths = prof.get("paths") or {}
    rel = str(rec.get("file") or paths.get("systemTruth") or "").strip()
    if not rel:
        rel = "%s/PROJECT_STATE.md" % (str(paths.get("docsRoot") or "docs").strip().strip("/") or "docs")
    section = str(rec.get("section") or "## Session handoff")
    label = str(rec.get("line") or "NEXT EXACT ACTION")
    return rel, section, label


def handoff_max_age(prof):
    """records.handoff.maxAgeDays: a whole number of days (0 = no limit), else the default 3."""
    rec = (prof.get("records") or {}).get("handoff") or {}
    value = rec.get("maxAgeDays") if isinstance(rec, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return DEFAULTS["records"]["handoff"]["maxAgeDays"]
    return value


def budget(prof, key):
    """A numeric budget from profile budgets.<key>, else the default; never below 1."""
    value = (prof.get("budgets") or {}).get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 1:
        value = DEFAULTS["budgets"].get(key, 1)
    return int(value)


def version_tuple(v):
    out = []
    for part in str(v).split(".")[:3]:
        digits = "".join(ch for ch in part if ch.isdigit())
        out.append(int(digits) if digits else 0)
    while len(out) < 3:
        out.append(0)
    return tuple(out)


def plugin_version():
    try:
        with open(os.path.join(hookio.PLUGIN_ROOT, ".claude-plugin", "plugin.json"),
                  encoding="utf-8") as fh:
            return json.load(fh).get("version", "0.0.0")
    except Exception:
        return "0.0.0"


# --------------------------------------------------------------------------------------------
# guards.protectedPaths: [{id, glob, decision deny|ask, reason, read}]. A glob may start with `~`,
# `$HOME` or `${HOME}` (the user's home), be absolute, or be relative to the project root; `**` is
# any number of folders, `*` / `?` / `[...]` stay inside one folder. A glob with no wildcard
# protects that path and everything under it. guard-files and guard-bash judge a write against
# these; with "read": true (default false) a read too (a key file the agent must never see).
# --------------------------------------------------------------------------------------------

GLOB_CHARS = re.compile(r"[*?\[]")
HOME_RE = re.compile(r"^(?:~|\$HOME\b|\$\{HOME\})(?=/|$)")


def _fs_ignores_case(path):
    """True when the file system holding `path` treats `A` and `a` as one name: the nearest part
    of `path` with a letter, case swapped, names the same file. False when it cannot tell."""
    try:
        p = os.path.realpath(path)
        while True:
            base = os.path.basename(p)
            if base.swapcase() != base:
                other = os.path.join(os.path.dirname(p), base.swapcase())
                return os.path.exists(other) and os.path.samefile(p, other)
            parent = os.path.dirname(p)
            if parent == p:
                return False
            p = parent
    except (OSError, ValueError):
        return False


def _here():
    try:
        return os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    except OSError:
        return "/"


# APFS and NTFS are case-insensitive by default: `~/.Config/App` writes `~/.config/app`. Elsewhere
# (a case-insensitive mount on Linux) the project folder's file system is asked once.
CASE_FOLD = sys.platform in ("darwin", "win32") or _fs_ignores_case(_here())


def home_dir():
    return os.path.expanduser("~")


def expand_home(text):
    """`~`, `$HOME` or `${HOME}` at the start of `text` replaced by the home folder."""
    return HOME_RE.sub(lambda m: home_dir().replace("\\", "/"), text, count=1)


def _literal_prefix(path):
    """(the leading folders of `path` that hold no wildcard, True when a wildcard part follows)."""
    parts = path.split("/")
    for i, part in enumerate(parts):
        if GLOB_CHARS.search(part):
            return "/".join(parts[:i]) or "/", True
    return path, False


def _compile_glob(glob):
    rx = hookio.glob_to_regex(glob)
    return re.compile(rx.pattern, re.I) if CASE_FOLD else rx


# A protectedPaths entry's `except` (file-name globs that stay free) when the entry sets none:
# templates hold no secrets (`.env.example`). `"except": []` protects them too.
EXCEPT_DEFAULT = ("*.example", "*.sample", "*.template")


def _except_names(item):
    exc = item.get("except")
    if not isinstance(exc, list):
        exc = list(EXCEPT_DEFAULT)
    return [x.strip().rstrip("/") for x in exc if isinstance(x, str) and x.strip().rstrip("/")]


def _with_except(rx, names):
    """rx (an anchored glob regex) that never matches a path whose last part is one of `names`
    (or lies under such a folder, for a name with no wildcard of its own)."""
    alts = "|".join(hookio.glob_to_regex(n.split("/")[-1]).pattern[1:-1] for n in names)
    return re.compile("^(?!(?:.*/)?(?:%s)(?:/|$))" % alts + rx.pattern[1:], rx.flags)


def excepted(entry, path):
    """True when `path` (as written and through realpath) is named by the entry's `except` list."""
    names = entry.get("except") or []
    if not names or not path:
        return False
    for form in dict.fromkeys([os.path.normpath(path), os.path.realpath(path)]):
        base = _fold(os.path.basename(form.rstrip("/")))
        if not any(re.match(hookio.glob_to_regex(_fold(n.split("/")[-1])).pattern, base) for n in names):
            return False
    return True


def protected_paths(prof, root=None):
    """(entries, error) for guards.protectedPaths. Each entry: {id, decision, reason, globs:
    [compiled], literals: [absolute folder or file]}, holding the glob as written and with its
    literal folder resolved through symlinks (so /var/... and /private/var/... both match).
    `anywhere` (default true for a glob relative to the project root, false for `~` or absolute
    ones) also matches the glob's relative form under ANY folder (a sibling checkout, the main
    checkout seen from a linked worktree, `../x/.env`); for a `~` or absolute glob, its last part.
    `except` (default EXCEPT_DEFAULT) lists file names the entry leaves free.
    error is a short text when the list or an entry is malformed (the hooks then fail closed)."""
    items = (prof.get("guards") or {}).get("protectedPaths") or []
    if not isinstance(items, list):
        return [], "guards.protectedPaths is not a list"
    root = root or hookio.project_root()
    entries, error = [], None
    for n, item in enumerate(items):
        glob = item.get("glob") if isinstance(item, dict) else None
        if not isinstance(glob, str) or not glob.strip():
            error = error or "guards.protectedPaths[%d] has no glob" % n
            continue
        too = glob_too_complex(glob) or next((glob_too_complex(x) for x in _except_names(item)
                                              if isinstance(item, dict) and glob_too_complex(x)), None)
        if too:
            error = error or "guards.protectedPaths[%d] glob %s" % (n, too)
            continue
        pid = hookio.clean(hookio.s(item.get("id")) or "protected-%d" % n, 60)
        decision = item.get("decision") if item.get("decision") in ("ask", "deny") else "deny"
        reason = hookio.clean(hookio.s(item.get("reason")) or "this path is protected by the project profile", 400)
        text = expand_home(glob.strip())
        if not os.path.isabs(text):
            text = os.path.join(root, text)
        text = text.replace(os.sep, "/")
        literal, wild = _literal_prefix(text)
        literal = os.path.normpath(literal)
        rest = text[len(_literal_prefix(text)[0]):] if wild else ""
        globs, literals = [], []
        for lit in dict.fromkeys([literal, os.path.realpath(literal)]):
            literals.append(lit)
            if wild:
                globs.append(_compile_glob(lit.rstrip("/") + "/" + rest.lstrip("/")))
            else:
                globs.append(_compile_glob(lit))
                globs.append(_compile_glob(lit.rstrip("/") + "/**"))
        tail = rest.lstrip("/")
        g = glob.strip()
        relative = not (os.path.isabs(g) or HOME_RE.match(g))
        anywhere = item.get("anywhere") if isinstance(item.get("anywhere"), bool) else relative
        if anywhere:
            far = g[2:] if g.startswith("./") else g
            if not relative:
                far = far.rstrip("/").split("/")[-1]
            if far and far not in ("**", "*"):
                far = far.strip("/")
                far = far if far.startswith("**/") else "**/" + far
                globs.append(_compile_glob(far))
                if not wild:
                    globs.append(_compile_glob(far + "/**"))
        names = _except_names(item)
        if names:
            globs = [_with_except(rx, names) for rx in globs]
        sub = item.get("subagentDecision") if item.get("subagentDecision") in ("ask", "deny") else decision
        entries.append({"id": pid, "decision": decision, "reason": reason, "glob": glob.strip(),
                        "anywhere": anywhere, "except": names, "subagentDecision": sub,
                        "switch": item.get("switch") if _switch_name(item.get("switch")) else None,
                        "write": item.get("write") is not False,
                        "globs": globs, "literals": literals, "read": item.get("read") is True,
                        "wild": wild, "folder": not wild or tail == "**", "deep": "**/" in "/" + tail + "/" and tail != "**",
                        "tail": tail,
                        "samples": [lit.rstrip("/") + "/" + _sample(tail) for lit in literals] if wild
                        else list(literals),
                        "pattern": (literal.rstrip("/") + "/" + tail) if wild else literal})
    return entries, error


MAX_GLOB_CHARS = 1024


def glob_too_complex(glob):
    """Why a profile glob is refused (too long, or a folder name with more than
    hookio.MAX_STAR_RUNS runs of `*`, which a backtracking matcher could take minutes on), or None."""
    if len(glob) > MAX_GLOB_CHARS:
        return "is longer than %d characters" % MAX_GLOB_CHARS
    if any(p != "**" and hookio.star_runs(p) > hookio.MAX_STAR_RUNS for p in glob.split("/")):
        return "has more than %d `*` in one folder or file name" % hookio.MAX_STAR_RUNS
    return None


def _sample(tail):
    """One path a wildcard tail could name (`**/` dropped, `*` empty, `?` and classes one letter):
    `.env*` -> `.env`, `**/*.key` -> `x.key`, `keys/[ab].pem` -> `keys/a.pem`."""
    tail = re.sub(r"(?:^|/)\*\*(?=/|$)", "", tail).lstrip("/") or "x"
    tail = re.sub(r"\[!?([^\]])[^\]]*\]", r"\1", tail)
    tail = tail.replace("?", "x")
    return re.sub(r"(?:^|(?<=/))\*(?=/|$)", "x", tail).replace("*", "")


def on_disk(entry, limit=64):
    """Paths on disk that a wildcard entry names (no `**` walk: a `**` entry gives its samples only)."""
    if not entry.get("wild"):
        return [p for p in entry["literals"] if os.path.lexists(p)][:1]
    if "**" in entry["pattern"]:
        return []
    if "_disk" not in entry:
        import glob as _glob
        out = []
        for p in _glob.iglob(entry["pattern"]):
            if excepted(entry, p):
                continue
            out.append(p)
            if len(out) >= limit:
                break
        entry["_disk"] = out
    return entry["_disk"]


def fold_name(text):
    """How a case-insensitive file system compares names, made a little wider: NFKC, then Unicode
    casefold. APFS resolves `.claude/\u017fwitches.json` (long s) to `.claude/switches.json`;
    `.lower()` keeps the long s, casefold makes it `s`."""
    return unicodedata.normalize("NFKC", text).casefold()


def _fold(path):
    return fold_name(path) if CASE_FOLD else path


def read_protected(entries):
    """The entries that also protect reads ("read": true)."""
    return [e for e in entries or [] if e.get("read")]


def protected_hit(entries, path, tree=False, deep_tree=True):
    """The first entry whose glob holds `path` (absolute), or whose protected folder IS `path`;
    with tree (a remove, move-away or permission change of a whole tree, or a recursive read),
    also an entry whose folder lies under `path`; a `**/x` entry's folders below its root count
    only with deep_tree (a recursive read: `rm -rf build/` is not a hit on `**/*.pem`). Both `path` as written (normalised) and its
    realpath are tried."""
    if not entries or not path:
        return None
    forms = dict.fromkeys([os.path.normpath(path), os.path.realpath(path)])
    for entry in entries:
        for form in forms:
            bare = form.replace(os.sep, "/").lstrip("/")
            if any(rx.match(bare) for rx in entry["globs"]):
                return entry
            f = _fold(form.rstrip("/") or "/")
            for lit in entry["literals"]:
                lit = _fold(lit.rstrip("/") or "/")
                if f == lit and (entry.get("folder", True) or tree):
                    return entry
                if tree and deep_tree and entry.get("deep") and f.startswith(lit + "/"):
                    return entry         # `**/x`: any folder below its root can hold an x
                if tree and (f == "/" or lit.startswith(f + "/")):
                    return entry
    return None


def protected_glob_hit(entries, pattern, tree=False, shell=False):
    """The first entry a shell or tool glob `pattern` (absolute; `*`, `?`, `[...]`, `**`) could
    name: the pattern matches the entry's protected path, or a path inside its folder; with tree
    (a recursive reader), also a folder that holds it. With shell, a last part that does not start
    with `.` never names a dot file (`cat *` does not expand to `.env`)."""
    if not entries or not pattern:
        return None
    try:
        rx = _compile_glob(os.path.normpath(pattern).replace(os.sep, "/"))
    except re.error:
        return None
    no_dots = shell and not os.path.basename(pattern.rstrip("/")).startswith(".")
    norm = os.path.normpath(pattern)
    for entry in entries:
        paths = list(entry["literals"]) if entry.get("folder", True) else []
        paths += entry.get("samples") or []
        if entry.get("deep"):        # `**/x`: an x in the pattern's own folder, when that is protected
            cand = os.path.join(os.path.dirname(norm), _sample(entry["tail"].split("**/")[-1]))
            if any(rx2.match(cand.replace(os.sep, "/").lstrip("/")) for rx2 in entry["globs"]):
                paths.append(cand)
        if entry.get("wild") and not entry.get("folder", True):
            paths += on_disk(entry)
        for lit in paths:
            bare = lit.replace(os.sep, "/").lstrip("/")
            cands = [bare] + ([bare.rstrip("/") + "/_"] if entry.get("folder", True) else [])
            if no_dots:
                cands = [c for c in cands if not os.path.basename(c).startswith(".")]
            if tree:
                parts = bare.split("/")
                cands += ["/".join(parts[:i]) for i in range(1, len(parts))]
            if any(rx.match(c) for c in cands):
                return entry
    return None


# --------------------------------------------------------------------------------------------
# Harness controls outside the project (self_protect, security F5): writes here ask (deny from a
# subagent) in guard-files and guard-bash. In the project, .claude/settings*.json, switches*.json,
# harness-profile.json, .claude/hooks/** and .git/hooks/** are matched by the hooks' own lists.
#   ~/.claude/settings*.json        the user's Claude Code settings (permissions, hooks)
#   ~/.claude/plugins/**            installed plugin code, their data and keys
#   $CLAUDE_PLUGIN_DATA/stats/consent.json and **/switches*.json   (when the variable is set)
#   the repo's git hooks folder     `git rev-parse --git-path hooks` (a worktree's common dir,
#                                   core.hooksPath); asked only when the path has a `hooks` part
#   the main checkout's .claude/settings*.json and switches*.json (a worktree reads its
#                                   switches.local.json there); asked only for a `.claude` path
#   the git config files            ~/.gitconfig, ~/.config/git/config ($XDG_CONFIG_HOME), any
#                                   `.git/config`, `.git/config.worktree`, `.git/worktrees/<id>/config*`
#                                   and the repo's `<git-common-dir>/config*` (git runs outside the
#                                   recommended sandbox; a setting there can make it run a command)
# --------------------------------------------------------------------------------------------

_GIT_PATHS = {}
GIT_CONFIG_REL = re.compile(r"^(?:config|config\.worktree|worktrees/[^/]+/config(?:\.worktree)?)$")


def _git_path(root, *args):
    key = (root,) + args
    if key not in _GIT_PATHS:
        rc, out, _ = hookio.run(["git", "-C", root, "rev-parse", "--path-format=absolute"] + list(args), timeout=2)
        _GIT_PATHS[key] = os.path.normpath(out.strip()) if rc == 0 and out.strip() else None
    return _GIT_PATHS[key]


def _under(path, folder, tree):
    """path is folder or inside it; with tree, also a folder that holds it."""
    f, p = _fold(folder.rstrip("/")), _fold(path.rstrip("/") or "/")
    return p == f or p.startswith(f + "/") or (tree and (p == "/" or f.startswith(p + "/")))


def self_protect_hit(root, path, tree=False):
    """A short label when the absolute `path` (as written and through realpath) is a harness
    control outside the project (see above), else None. With tree, a folder that holds one counts."""
    if not path:
        return None
    home = home_dir()
    for form in dict.fromkeys([os.path.normpath(path), os.path.realpath(path)]):
        for base in dict.fromkeys([home, os.path.realpath(home)]):
            claude = os.path.join(base, ".claude")
            if _under(form, os.path.join(claude, "plugins"), tree):
                return "~/.claude/plugins"
            if os.path.dirname(_fold(form)) == _fold(claude) and \
                    re.match(r"^settings[^/]*\.json$", os.path.basename(form), re.I if CASE_FOLD else 0):
                return "~/.claude/" + os.path.basename(form)
            xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(base, ".config")
            for cfg, label in ((os.path.join(base, ".gitconfig"), "~/.gitconfig"),
                               (os.path.join(xdg, "git", "config"), "your git config")):
                if _fold(form) == _fold(os.path.normpath(cfg)):
                    return label
        data = os.environ.get("CLAUDE_PLUGIN_DATA")
        if data:
            for d in dict.fromkeys([os.path.normpath(data), os.path.realpath(data)]):
                if _under(form, os.path.join(d, "stats", "consent.json"), tree):
                    return "the plugin's stats consent"
                if _under(form, os.path.join(d, "baselines"), tree):
                    return "the plugin's verify baselines"
                rel = rel_to_root(form, d)
                if rel is not None and re.match(r"^(?:.*/)?switches[^/]*\.json$", rel, re.I):
                    return "the plugin's switches"
        parts = fold_name(form.replace(os.sep, "/")).split("/")
        rel = rel_to_root(form, root) if root else None
        # a folder inside the project (other than .git) cannot hold the git hooks: no git call. The
        # project root itself is left to the hooks' own list (only rm / rmdir / shred count it).
        if root and ("hooks" in parts or (tree and (rel is None or rel.split("/")[0].lower() == ".git"))):
            hooks = _git_path(root, "--git-path", "hooks")
            if hooks and not os.path.isabs(hooks):
                hooks = os.path.join(root, hooks)
            if hooks and (_under(form, hooks, tree) or _under(form, os.path.realpath(hooks), tree)):
                return "the git hooks folder"
        if len(parts) >= 2 and (parts[-2:] in ([".git", "config"], [".git", "config.worktree"]) or (
                len(parts) >= 4 and parts[-4:-2] == [".git", "worktrees"] and parts[-1] in ("config", "config.worktree"))):
            return "a repo's git config"
        if root and parts and parts[-1] in ("config", "config.worktree"):
            common = _git_path(root, "--git-common-dir")
            for c in dict.fromkeys([common, os.path.realpath(common)] if common else []):
                crel = rel_to_root(form, c)
                if crel is not None and GIT_CONFIG_REL.match(fold_name(crel)):
                    return "the repo's git config"
        if root and ".claude" in parts:
            common = _git_path(root, "--git-common-dir")
            main = os.path.dirname(common) if common else None
            if main and _fold(os.path.realpath(main)) != _fold(os.path.realpath(root)):
                rel = rel_to_root(form, main) or rel_to_root(form, os.path.realpath(main))
                if rel and re.match(r"^\.claude/(?:settings|switches)[^/]*\.json$", rel, re.I):
                    return "the main checkout's " + rel
    return None


# --------------------------------------------------------------------------------------------
# Script text that names a protected path (guard-bash inline scripts, guard-files Write content)
# --------------------------------------------------------------------------------------------

PATH_TOKEN = re.compile(r"[\w.{},*?\[\]/~$-]+")      # linear; words with no [./*?] are dropped after
PATH_HINT = re.compile(r"[./*?]")
NAME_CHAR = re.compile(r"[A-Za-z0-9_]")
MAX_BRACE = 32


RANGE_RE = re.compile(r"^(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.(-?\d+))?$")
GROUP_RE = re.compile(r"(?<!\$)\{([^{}]*)\}")


def _alternatives(body):
    """The words one innermost `{...}` group stands for: `a,b` (comma list), `1..5`, `a..e` or
    `1..9..2` (a range, with a step), or None when bash leaves it as text (`{x}`)."""
    if "," in body:
        return body.split(",")
    m = RANGE_RE.match(body)
    if not m:
        return None
    a, b, step = m.group(1), m.group(2), abs(int(m.group(3) or 1)) or 1
    if a.lstrip("-").isdigit() != b.lstrip("-").isdigit():
        return None
    if a.lstrip("-").isdigit():
        lo, hi = int(a), int(b)
        if abs(hi - lo) // step + 1 > MAX_BRACE * 4:
            return [None] * (MAX_BRACE + 1)          # too many: the caller fails closed
        sign = 1 if hi >= lo else -1
        return [str(v) for v in range(lo, hi + sign, sign * step)]
    lo, hi = ord(a), ord(b)
    sign = 1 if hi >= lo else -1
    return [chr(v) for v in range(lo, hi + sign, sign * step)]


def brace_expand_full(word):
    """(words, truncated): shell brace expansion of `word` (comma lists and ranges, nested,
    innermost first; not `${...}`). truncated is True when it has more than MAX_BRACE words."""
    out, todo = [], [word]
    while todo:
        w = todo.pop(0)
        m = None
        for g in GROUP_RE.finditer(w):
            if _alternatives(g.group(1)) is not None:
                m = g
                break
        if not m:
            out.append(w)
            continue
        alts = _alternatives(m.group(1))
        if len(out) + len(todo) + len(alts) > MAX_BRACE or None in alts:
            return (out + todo + [w])[:MAX_BRACE], True
        for alt in alts:
            todo.append(w[:m.start()] + alt + w[m.end():])
    return out[:MAX_BRACE], False


def brace_count(word):
    """How many words `word` brace-expands to; MAX_BRACE + 1 when it is more than the guard reads."""
    words, truncated = brace_expand_full(word)
    return MAX_BRACE + 1 if truncated else len(words)


def brace_expand(word):
    """Shell brace expansion of `{a,b}` groups and `{1..5}` ranges (not `${...}`), at most MAX_BRACE
    results (brace_count tells when there are more)."""
    return brace_expand_full(word)[0]


def _fast_hit(entry, path):
    bare = path.replace(os.sep, "/").lstrip("/")
    if any(rx.match(bare) for rx in entry["globs"]):
        return True
    return entry.get("folder", True) and any(_fold(path.rstrip("/")) == _fold(l.rstrip("/")) for l in entry["literals"])


def mentioned(hay, needle):
    """True when `needle` (already folded like `hay`) appears in `hay` as a whole path or name:
    the character before it and the one after it are not name characters (letters, digits, `_`,
    `.`, `-`). `~/.config/tool` is in `'~/.config/tool/x'` but not in `'~/.config/tool.creds'`
    (issue #30: a protected folder's name inside another file's name is not that folder)."""
    if not needle:
        return False
    start = hay.find(needle)
    while start >= 0:
        end = start + len(needle)
        before = hay[start - 1] if start else ""
        after = hay[end] if end < len(hay) else ""
        if not NAME_EDGE.match(before) and not NAME_EDGE.match(after):
            return True
        start = hay.find(needle, start + 1)
    return False


NAME_EDGE = re.compile(r"[\w.-]")


def script_mentions(entries, text, base):
    """The first entry that script `text` names: a path-like word (after `~` / `$HOME` and brace
    expansion; relative words join `base`) that falls in it or, with wildcards, could name it; for
    an entry without wildcards also its path under the home folder, or its file name together with
    its folder's name (a path built in pieces)."""
    if not entries or not text:
        return None
    fold = (lambda t: t.lower()) if CASE_FOLD else (lambda t: t)
    hay = fold(text)
    home = home_dir()
    for entry in entries:
        if entry.get("wild"):
            continue
        for lit in entry["literals"]:
            spell = [lit]
            rel = hookio.rel_to_root(lit, home)
            if rel:
                spell += ["~/" + rel, "$HOME/" + rel, "${HOME}/" + rel]
            if any(mentioned(hay, fold(t)) for t in spell):
                return entry
            name, parent = os.path.basename(lit), os.path.basename(os.path.dirname(lit))
            if name and parent and mentioned(hay, fold(name)) and mentioned(hay, fold(parent)):
                return entry
    # a path-like word: a `.`, `/` or wildcard and a name character; a wildcard word needs a name
    # character in its last part (`*`, `*/`, `.*`, `**` in code are operators and comments)
    words = [w for w in PATH_TOKEN.findall(text) if PATH_HINT.search(w) and NAME_CHAR.search(w) and
             (not GLOB_CHARS.search(w) or NAME_CHAR.search(w.rstrip("/").rsplit("/", 1)[-1]))][:4000]
    for word in dict.fromkeys(words):
        for w in brace_expand(word.rstrip(".,")):
            w = expand_home(w)
            if not w or w in (".", "..", "/"):
                continue
            absp = os.path.normpath(w if os.path.isabs(w) else os.path.join(base, w))
            if GLOB_CHARS.search(w):
                hit = protected_glob_hit(entries, absp)
                if hit:
                    return hit
                continue
            for entry in entries:
                if _fast_hit(entry, absp):
                    return entry
    return None


def _git_listed(entry, folder, root, ignored_too=False):
    """Files a `**` entry names, as git lists them (tracked and untracked, ignores applied; no
    os.walk through node_modules). [True] when git cannot list them and the entry's folder exists
    (outside a repo nothing is ignored), [] when it does not exist."""
    lit = entry["literals"][0]
    rel = hookio.rel_to_root(entry["pattern"], root) if root else None
    if rel is not None:
        rc, out, _ = hookio.run(["git", "-C", root, "ls-files", "-co", "-z"] +
                                ([] if ignored_too else ["--exclude-standard"]) + ["--", ":(glob)" + rel], timeout=3)
        if rc == 0:
            return [os.path.join(root, p) for p in out.split("\0") if p][:200]
    return [True] if os.path.isdir(lit) else []


def exposed(entry, folder, root, hidden=True, ignored_too=False):
    """True when a file the entry protects exists under `folder` and git does not ignore it: a
    search that honours .gitignore (the Grep tool, rg, ag) of a folder above it reads it. With
    hidden False (rg / ag without --hidden), a file below `folder` inside a dot folder or named
    with a leading dot is skipped too. One `git check-ignore` call; outside a repo nothing is ignored."""
    def below(p):
        for f, q in ((folder, p), (os.path.realpath(folder), os.path.realpath(p))):
            rel = hookio.rel_to_root(q, f)
            if rel:
                return rel
        return None
    found = []
    walk = entry.get("wild") and "**" in entry["pattern"]
    for p in dict.fromkeys((_git_listed(entry, folder, root, ignored_too) if walk else on_disk(entry)) +
                           [s for s in entry.get("samples") or [] if os.path.lexists(s)]):
        if p is True:
            return True          # cannot be listed (outside a repo): its folder exists, so assume so
        rel = below(p)
        if rel and excepted(entry, p):
            continue
        if rel and (hidden or not any(part.startswith(".") for part in rel.split("/"))):
            found.append(p)
    if not found:
        return False
    if ignored_too:
        return True              # a reader that does not honour .gitignore (grep -r, tar, cp -r)
    base = folder if os.path.isdir(folder) else root
    rc, out, _ = hookio.run(["git", "-C", base, "check-ignore", "--"] + found, timeout=3)
    if rc not in (0, 1):
        return True
    ignored = {os.path.normpath(os.path.join(base, line.strip())) for line in out.splitlines() if line.strip()}
    return any(os.path.normpath(p) not in ignored for p in found)


# --------------------------------------------------------------------------------------------
# Other checkouts of the same repo, and protected names found by walking a folder
# --------------------------------------------------------------------------------------------

def worktrees(root):
    """Every checkout of the repo at `root` (main checkout and linked worktrees), from one
    `git worktree list` call per root (cached)."""
    key = ("worktrees", root)
    if key not in _GIT_PATHS:
        rc, out, _ = hookio.run(["git", "-C", root, "worktree", "list", "--porcelain"], timeout=2)
        _GIT_PATHS[key] = [line[len("worktree "):].strip() for line in out.splitlines()
                           if rc == 0 and line.startswith("worktree ")]
    return _GIT_PATHS[key]


def checkout_hit(entry, folder, root):
    """True when a checkout of this repo (main or linked worktree) lies in `folder` (or is it) and
    holds a file the `anywhere` entry's relative glob names: `grep -r KEY <main checkout>` from a
    worktree inside it reads the main checkout's `.env`. One glob per checkout, no walk."""
    if not entry.get("anywhere") or not root or not folder:
        return False
    g = entry["glob"][2:] if entry["glob"].startswith("./") else entry["glob"]
    if os.path.isabs(g) or HOME_RE.match(g):
        return False
    import glob as _glob
    for tree in worktrees(root):
        if not (_under(tree, folder, False) or _under(os.path.realpath(tree), os.path.realpath(folder), False)):
            continue
        for p in _glob.iglob(os.path.join(tree, g), recursive=True):
            if not excepted(entry, p):
                return True
    return False


WALK_LIMIT = 4000
WALK_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", ".cache"}


def found_below(entry, folder, limit=WALK_LIMIT):
    """True when a file under `folder` (outside the project) matches an `anywhere` entry: a walk of
    at most `limit` names that skips .git, node_modules and build folders; None when the folder is
    bigger than that (the caller asks)."""
    if not entry.get("anywhere") or not os.path.isdir(folder):
        return False
    seen = 0
    for base, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in WALK_SKIP]
        for name in files + dirs:
            seen += 1
            p = os.path.join(base, name)
            bare = p.replace(os.sep, "/").lstrip("/")
            if any(rx.match(bare) for rx in entry["globs"]):
                return True
        if seen > limit:
            return None          # too big to walk: unknown (guard-bash asks)
    return False


def rel_to_root(abspath, root):
    """hookio.rel_to_root, and on a case-insensitive file system also when the case of the root's
    own folders differs (`/tmp/Repo` vs `/tmp/repo`)."""
    rel = hookio.rel_to_root(abspath, root)
    if rel is None and CASE_FOLD and abspath and root:
        rel = hookio.rel_to_root(fold_name(abspath), fold_name(root))
    return rel


def control_hit(rel, globs, prof):
    """True when the root-relative `rel` is one of the project's harness controls (`globs`) or a
    check baseline file. Compared case-insensitively on every system: on a case-insensitive file
    system `.CLAUDE/switches.json` IS `.claude/switches.json`, and no real file needs that spelling."""
    key = fold_name(rel)
    return any(hookio.glob_match(key, g) for g in globs) or key in {fold_name(b) for b in baseline_files(prof)}


CONTROL_SAMPLES = (".claude/settings.json", ".claude/settings.local.json", ".claude/switches.json",
                   ".claude/switches.local.json", ".claude/harness-profile.json", ".claude/hooks/x",
                   ".claude/consent.json", ".mcp.json", ".git/config")


# Built-in home secrets (security review 0.3.1): read-protected in every project, for shell
# readers and the Read / Grep / Glob tools. Public keys, known_hosts and the ssh config are free.
HOME_SECRET_FILES = (".aws/credentials", ".netrc", ".git-credentials", ".config/gh/hosts.yml",
                     ".docker/config.json", ".pgpass")
HOME_SECRET_DIRS = (".ssh", ".aws", ".config/gh", ".docker")
SSH_FREE = re.compile(r"^(?:.*\.pub|known_hosts(?:\.old)?|config|authorized_keys|environment)$")


def home_secret_hit(path, tree=False):
    """A short label when the absolute `path` (as written and through realpath) is a built-in home
    secret (a private ssh key, cloud / git / registry credentials); with tree, a folder holding one."""
    if not path:
        return None
    home = home_dir()
    for form in dict.fromkeys([os.path.normpath(path), os.path.realpath(path)]):
        for base in dict.fromkeys([os.path.normpath(home), os.path.realpath(home)]):
            rel = rel_to_root(form, base)
            if rel is None:
                continue
            key = fold_name(rel)
            if key.startswith(".ssh/") and "/" not in key[5:] and not SSH_FREE.match(rel[5:]):
                return "~/" + rel
            if key in HOME_SECRET_FILES:
                return "~/" + rel
            if tree and key in HOME_SECRET_DIRS:
                return "~/" + rel
    return None


def control_glob_hit(rel_pattern, prof, tree=False):
    """The control a shell glob (root-relative, `*?[`) in a write target could expand to
    (`.claude/sw*`, `.claude/s?itches.json`), or None; with tree, also `.claude` / `.claude/hooks`."""
    pat = fold_name(rel_pattern)
    samples = list(CONTROL_SAMPLES) + baseline_files(prof) + ([".claude", ".claude/hooks"] if tree else [])
    for sample in samples:
        try:
            if hookio.glob_match(fold_name(sample), pat):
                return sample
        except re.error:
            return None           # not a glob the shell could expand
    return None


def control_same_file(root, abspath, globs):
    """The control file an existing `abspath` IS (os.path.samefile: any spelling the file system
    resolves to it), or None."""
    if not abspath or not os.path.isfile(abspath):
        return None
    folder = os.path.join(root, ".claude")
    try:
        names = os.listdir(folder)
    except OSError:
        return None
    for name in names:
        rel = ".claude/" + name
        if any(hookio.glob_match(rel, g) for g in globs):
            try:
                if os.path.samefile(abspath, os.path.join(folder, name)):
                    return rel
            except OSError:
                continue
    return None


def baseline_files(prof):
    """Root-relative paths of the profile's check baselines (docs.baselineFile, brain.baselineFile):
    harness controls, so a baseline cannot be grown to hide new findings."""
    out = []
    for section in ("docs", "brain"):
        value = (prof.get(section) or {}).get("baselineFile") if isinstance(prof.get(section), dict) else None
        if isinstance(value, str) and value.strip():
            rel = os.path.normpath(value.strip()).replace(os.sep, "/")
            if not rel.startswith("../") and not os.path.isabs(rel):
                out.append(rel[2:] if rel.startswith("./") else rel)
    return out
