"""Lessons: parsing (both shapes), the privacy scan, index-first recall, usage and lifecycle edits.

Used by bin/harness-learn. Python 3.9 stdlib only; never the network.

Shapes read:
  frontmatter  `---` id/title/scope/ticket/created[/status/status_note/supersedes/superseded_by] `---`
               (what `harness-learn add` writes, and the plugin's own lessons/);
  bullets      `# <ID> — <title>` then `- **Field:** value` lines (brain-ids / older projects).
A lesson with no status is open. Status words: open, promoted, superseded, retired (any case;
a bullets lesson keeps the upper-case words brain-lint checks).

Usage (`last_used`) lives in a sidecar under the plugin data folder, never in the lesson files: a
search from a read-only agent must not dirty tracked files. A `last_used:` frontmatter key is also
read, and the later of the two dates wins.
"""
import datetime
import difflib
import hashlib
import importlib.machinery
import importlib.util
import json
import math
import os
import re

from harness_lib import errors, hookio as io, profile

STATUSES = ("open", "promoted", "superseded", "retired")
HIDDEN = ("superseded", "retired")        # left out of search unless asked
SKIP_FILES = {"INDEX.md", "README.md"}
DEFAULT_RECALL_BUDGET = 2000
DEFAULT_STALE_DAYS = 90
SUMMARY_CHARS = 140
STOP = {"that", "this", "with", "from", "when", "then", "than", "they", "were", "have", "been",
        "into", "only", "does", "while", "which", "their", "there", "about", "after", "before",
        "never", "again"}

# ---------------------------------------------------------------- privacy scan
ALLOW_MARKER = "secret-scan: allow"
# A small fallback for when bin/secret-scan is not available. Only line numbers and types are printed.
FALLBACK_SECRETS = [
    ("stripe-secret-key", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("aws-access-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("generic-secret-assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"]?[^\s'\"]{12,}")),
]
PRIVATE_RE = re.compile(r"<private>.*?</private>", re.I | re.S)
PRIVATE_TAG = re.compile(r"</?private>", re.I)
EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b")
EXAMPLE_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|[\w-]+\.(?:example|test|invalid|localhost))$",
                            re.I)
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.]*\d)")
PHONE_RES = [
    re.compile(r"(?<![\w+])\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}(?!\w)"),
    re.compile(r"(?<!\w)\(\d{3}\)\s?\d{3}[-.\s]\d{4}(?!\w)"),
    re.compile(r"(?<![\w.-])\d{3}[-.]\d{3}[-.]\d{4}(?![\w.-]*\d)"),
]
HOME_PATH_RE = re.compile(r"(?:(?<![\w.])/(?:Users|home)/|\b[A-Za-z]:\\Users\\)([A-Za-z0-9._-]+)")
HOME_PLACEHOLDERS = {"user", "username", "you", "me", "name", "runner", "example", "shared", "someone",
                     "dev", "x", "xxx"}
CARD_RES = [re.compile(r"(?<![\w-])\d{13,19}(?![\w-])"),
            re.compile(r"(?<![\w-])\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?(?![\w-])")]
ACCOUNT_RE = re.compile(r"(?i)\b(?:account|acct|a/c|iban|routing|sort[ -]code)(?:\s*(?:number|num|no\.?|id))?"
                        r"\s*[:#=]?\s*([A-Z]{2}\d{2}[ ]?)?(\d[\d -]{6,}\d)(?![\w-])")
PUBLIC_RESOLVERS = {(8, 8, 8, 8), (8, 8, 4, 4), (1, 1, 1, 1), (1, 0, 0, 1), (9, 9, 9, 9), (149, 112, 112, 112)}
DATE_STAMP = re.compile(r"^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])")


def strip_private(text):
    """(text without <private>...</private> blocks, blocks removed, problem or ''). A tag left
    unclosed (or a stray closing tag) is a problem: the caller refuses rather than guess."""
    out, n = PRIVATE_RE.subn("", text or "")
    if PRIVATE_TAG.search(out):
        return out, n, "an unclosed <private> tag (or a stray </private>)"
    return out, n, ""


def _scanner_module():
    path = os.environ.get("HARNESS_SECRET_SCAN") or os.path.join(io.PLUGIN_ROOT, "bin", "secret-scan")
    if not os.path.isfile(path):
        return None
    try:
        loader = importlib.machinery.SourceFileLoader("harness_lessons_secret_scan", path)
        spec = importlib.util.spec_from_loader("harness_lessons_secret_scan", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod
    except Exception:  # a broken scanner falls back to the built-in patterns
        return None


def secret_hits(text, root=None):
    """[(line_no, type)] for secret-shaped values. The allow marker gives no pass here."""
    text = (text or "").replace(ALLOW_MARKER, "")
    mod = _scanner_module()
    if mod is not None:
        try:
            try:
                mod.configure(root)
            except Exception:
                pass
            return [(int(n), str(t)) for n, t in mod.scan_text(text, path="lesson.md")]
        except Exception:
            pass
    hits = []
    for n, line in enumerate(text.split("\n"), 1):
        for name, rx in FALLBACK_SECRETS:
            if rx.search(line):
                hits.append((n, name))
                break
    return hits


def _luhn(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _ip_ok(parts):
    nums = [int(p) for p in parts]
    if any(n > 255 for n in nums):
        return True                      # not an address (a version string or similar)
    if nums[0] == 127 or nums == [0, 0, 0, 0] or tuple(nums) in PUBLIC_RESOLVERS:
        return True                      # loopback, any, well-known public DNS
    if nums[:3] in ([192, 0, 2], [198, 51, 100], [203, 0, 113]):
        return True                      # RFC 5737 documentation ranges
    return False


def pii_types(line):
    """Personal or identifying data types on one line: email, phone, ip-address, home-path,
    card-number, account-number. Never the value."""
    found = []
    for m in EMAIL_RE.finditer(line):
        if not EXAMPLE_DOMAIN.search(m.group(1)) and m.group(0).split("@")[0].lower() != "git":
            found.append("email")
            break
    for rx in PHONE_RES:
        m = rx.search(line)
        if m and 8 <= len(re.sub(r"\D", "", m.group(0))) <= 15:
            found.append("phone")
            break
    for m in IPV4_RE.finditer(line):
        if not _ip_ok(m.groups()):
            found.append("ip-address")
            break
    for m in HOME_PATH_RE.finditer(line):
        if m.group(1).lower() not in HOME_PLACEHOLDERS and not m.group(1).startswith("<"):
            found.append("home-path")
            break
    for rx in CARD_RES:
        hit = False
        for m in rx.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and not DATE_STAMP.match(digits) and _luhn(digits) \
                    and digits != digits[:4] * (len(digits) // 4):   # 4242 4242 ... test cards
                hit = True
                break
        if hit:
            found.append("card-number")
            break
    if ACCOUNT_RE.search(line):
        found.append("account-number")
    return found


def deny_words(root):
    """The profile's feedback.denyWords (2..64 characters each)."""
    try:
        sect = profile.load(root).get("feedback")
        words = sect.get("denyWords") if isinstance(sect, dict) else None
    except Exception:
        words = None
    if not isinstance(words, list):
        return []
    return [w.strip() for w in words if isinstance(w, str) and 2 <= len(w.strip()) <= 64]


def scan(parts, root=None, shared=False):
    """parts: [(label, text)] e.g. [("title", t), ("body", b)]. -> [finding str]: where and what
    type, never the value. Secrets always; personal data always; denyWords for shared text."""
    words = deny_words(root) if shared else []
    out = []
    for label, text in parts:
        text = (text or "").replace(ALLOW_MARKER, "")
        lines = text.split("\n")
        single = len(lines) == 1
        where = (lambda n: label) if single else (lambda n: "%s line %d" % (label, n))  # noqa: E731
        for n, kind in secret_hits(text, root):
            out.append("%s: %s" % (where(n), kind))
        for n, line in enumerate(lines, 1):
            for kind in pii_types(line):
                out.append("%s: %s" % (where(n), kind))
            for i, w in enumerate(words):
                if re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(w), line, re.I):
                    out.append("%s: word #%d of the profile's feedback.denyWords" % (where(n), i + 1))
    return out


# ---------------------------------------------------------------- parsing
def status_of(raw):
    word = re.split(r"[\s—–→:,(-]+", (raw or "").strip(), maxsplit=1)[0].lower()
    return word if word in STATUSES else "open"


def _unquote(val):
    val = (val or "").strip()
    if len(val) >= 2 and val[0] == val[-1] == '"':
        try:
            return json.loads(val)
        except ValueError:
            return val[1:-1]
    if len(val) >= 2 and val[0] == val[-1] == "'":
        return val[1:-1]
    return val


def _frontmatter(text):
    """(keys, end offset of the closing line) or (None, 0)."""
    if not text.startswith("---\n"):
        return None, 0
    end = text.find("\n---", 3)
    if end < 0:
        return None, 0
    keys, last = {}, None
    for line in text[4:end].splitlines():
        m = re.match(r"^([A-Za-z][\w-]*):\s*(.*)$", line)
        if m:
            last = m.group(1)
            keys[last] = m.group(2).strip()
        elif last and line[:1].isspace() and line.strip():
            keys[last] = (keys[last] + " " + line.strip()).strip()
    stop = text.find("\n", end + 4)
    return {k: _unquote(v) for k, v in keys.items()}, (len(text) if stop < 0 else stop + 1)


BULLET_RE = re.compile(r"^- \*\*([^*]+?):\*\*\s*(.*)$")


def _bullets(body):
    fields = {}
    for line in body.splitlines():
        m = BULLET_RE.match(line)
        if m:
            fields.setdefault(m.group(1).strip(), m.group(2).strip())
    return fields


def _ids(text):
    return [i for i in re.findall(r"L-[\w-]+", text or "") if not i.endswith("-")]


def _summary(meta, fields, body):
    if meta.get("summary"):
        line = meta["summary"]
    elif fields.get("Correct behaviour"):
        line = fields["Correct behaviour"]
    else:
        m = re.search(r"\*\*Do instead\.?\*\*\s*(.+)", body)
        if m:
            line = m.group(1)
        else:
            line = ""
            for ln in body.splitlines():
                ln = ln.strip()
                if ln and not ln.startswith("#") and not ln.startswith("---"):
                    line = ln
                    break
    line = re.sub(r"\*\*([^*]+)\*\*", r"\1", " ".join(line.split()))
    return line if len(line) <= SUMMARY_CHARS else line[:SUMMARY_CHARS - 3].rstrip() + "..."


def parse(path):
    """-> dict or None: id, title, scope, ticket, created, text, body, shape, status, status_raw,
    supersedes [ids], superseded_by [ids], last_used, summary."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    stem = os.path.splitext(os.path.basename(path))[0]
    keys, end = _frontmatter(text)
    meta = {"id": stem, "title": "", "scope": "", "ticket": "", "created": "", "text": text,
            "shape": "frontmatter" if keys is not None else "bullets"}
    body = text[end:] if keys is not None else text
    keys = keys or {}
    for k in ("id", "title", "scope", "ticket", "created"):
        if keys.get(k):
            meta[k] = keys[k]
    if not meta["created"] and keys.get("date"):
        meta["created"] = keys["date"]
    meta["body"] = body
    fields = _bullets(body) if meta["shape"] == "bullets" else {}
    if not meta["title"]:
        m = re.search(r"^#\s+(.+)$", body, re.M)
        if m:
            heading = m.group(1).strip()
            m2 = re.match(r"^(L-[\w-]+?)\s+[—–-]+\s+(.+)$", heading)
            if m2:
                meta["id"], meta["title"] = m2.group(1), m2.group(2).strip()
            else:
                meta["title"] = heading
    if meta["shape"] == "bullets":
        raw = fields.get("Status", "")
        meta["created"] = meta["created"] or (fields.get("Date", "")[:10])
        meta["supersedes"] = _ids(fields.get("Supersedes", ""))
        meta["superseded_by"] = _ids(fields.get("Superseded by", ""))
        meta["last_used_file"] = ""
    else:
        raw = keys.get("status", "")
        meta["supersedes"] = _ids(keys.get("supersedes", ""))
        meta["superseded_by"] = _ids(keys.get("superseded_by", ""))
        meta["last_used_file"] = keys.get("last_used", "")[:10]
    meta["status_raw"] = raw
    meta["status"] = status_of(raw)
    meta["summary"] = _summary(keys, fields, body)
    return meta


# ---------------------------------------------------------------- writing (lessons.format)
FORMATS = ("frontmatter", "bullets")
AUTO_FIELDS = ("ID", "Date", "Status")
LABEL_RE = re.compile(r"^\*\*([^*]+?)[.:]\*\*\s*(.*)$")


def lesson_format(root):
    """(format, problem): profile lessons.format, "frontmatter" (default) or "bullets"; any other
    value gives ("frontmatter", a one-line note naming the key)."""
    try:
        sect = profile.load(root).get("lessons")
        val = sect.get("format", "frontmatter") if isinstance(sect, dict) else "frontmatter"
    except Exception:
        val = "frontmatter"
    if val in FORMATS:
        return val, None
    return "frontmatter", "profile lessons.format is not frontmatter or bullets: wrote frontmatter"


def _body_fields(body, wanted):
    """Split a lesson body into ({field: [lines]}, [field order], free text, [repeated field names]).
    `- **Name:** value` lines (with their indented continuation lines) are fields; a paragraph that
    starts with `**Name.**` or `**Name:**` is a field only when Name is in `wanted` (folded onto one
    line). A field's second value is not kept (a linter rejects a repeated field)."""
    want = {w.lower(): w for w in wanted}
    lines = body.split("\n")
    fields, order, free, repeated = {}, [], [], []
    i = 0
    while i < len(lines):
        line = lines[i]
        m = BULLET_RE.match(line)
        para = LABEL_RE.match(line) if not m and (i == 0 or not lines[i - 1].strip()) else None
        if para and para.group(1).strip().lower() not in want:
            para = None
        if m or para:
            name = (m or para).group(1).strip()
            name = want.get(name.lower(), name)
            j = i + 1
            if m:
                while j < len(lines) and lines[j][:1].isspace() and lines[j].strip():
                    j += 1
                value = [m.group(2).strip()] + lines[i + 1:j]
            else:
                while j < len(lines) and lines[j].strip():
                    j += 1
                value = [" ".join(x.strip() for x in [para.group(2)] + lines[i + 1:j] if x.strip())]
            if name in fields:
                repeated.append(name)
            elif "".join(value).strip():
                fields[name] = value
                order.append(name)
            i = j
            continue
        free.append(line)
        i += 1
    return fields, order, "\n".join(free).strip("\n"), repeated


def bullets_text(lid, title, day, body, required, ticket="", classify=False):
    """(text, missing, dropped): the bullets shape (`# <ID> — <title>`, then one `- **Field:** value` line per
    required field, then any other field and the free text of the body). ID, Date and Status (OPEN)
    are filled in; Ticket from `ticket` when required and absent; Classification UNTRIAGED when
    `classify` and absent. `missing`: required fields the body gives no value for (text is None);
    `dropped`: body fields not kept (ID, Date or Status, which are filled in, and repeats)."""
    names = list(dict.fromkeys(["ID", "Date"] + [str(f) for f in required or []] + ["Status"]))
    fields, order, free, dropped = _body_fields(body, names + ["Classification", "Ticket"])
    auto = {"ID": [lid], "Date": [day], "Status": ["OPEN"]}
    for k in AUTO_FIELDS:
        if fields.pop(k, None) is not None:
            dropped.append(k)
    if ticket and "Ticket" in names and "Ticket" not in fields:
        fields["Ticket"] = [ticket]
    if classify and "Classification" not in fields:
        fields["Classification"] = ["UNTRIAGED"]
        order.append("Classification")
    missing = [n for n in names if n not in auto and n not in fields]
    if missing:
        return None, missing, dropped
    out = []
    for n in names + [o for o in order if o not in names and o not in auto]:
        value = auto.get(n) or fields[n]
        out.append("- **%s:** %s" % (n, value[0]))
        out.extend(value[1:])
    text = "# %s — %s\n\n%s\n" % (lid, title, "\n".join(out))
    return (text + "\n" + free + "\n" if free else text), [], list(dict.fromkeys(dropped))


def lessons_dir(root):
    rel = profile.load(root).get("paths", {}).get("lessons") or "docs/brain/lessons"
    return os.path.join(root, rel)


def plugin_lessons_dir():
    return os.path.join(io.PLUGIN_ROOT, "lessons")


def load_all(root):
    """Project lessons then the plugin's, each with source and path; last_used filled in."""
    out = []
    used = usage_for(root)
    for source, d in (("project", lessons_dir(root)), ("plugin", plugin_lessons_dir())):
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".md") or fn in SKIP_FILES:
                continue
            meta = parse(os.path.join(d, fn))
            if meta:
                meta["source"] = source
                meta["path"] = os.path.join(d, fn)
                meta["last_used"] = max(used.get(meta["id"], ""), meta.get("last_used_file", ""))
                out.append(meta)
    return out


def find(rows, lid):
    """The lesson whose id (or file stem) is lid; a unique prefix also matches."""
    exact = [r for r in rows if r["id"] == lid or os.path.basename(r["path"])[:-3] == lid]
    if exact:
        return exact[0], ""
    pre = [r for r in rows if r["id"].startswith(lid)]
    if len(pre) == 1:
        return pre[0], ""
    if len(pre) > 1:
        return None, "%s matches %d lessons: %s" % (lid, len(pre), ", ".join(r["id"] for r in pre[:5]))
    return None, "no lesson %s" % lid


# ---------------------------------------------------------------- usage sidecar
def _usage_path():
    return os.path.join(errors.data_dir(), "lessons", "usage.json")


def _project_key(root):
    return hashlib.sha256(os.path.realpath(root).encode("utf-8")).hexdigest()[:16]


def _read_usage():
    try:
        with open(_usage_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) and isinstance(data.get("projects"), dict) else {"projects": {}}
    except (OSError, ValueError):
        return {"projects": {}}


def usage_for(root):
    got = _read_usage()["projects"].get(_project_key(root))
    return {k: v for k, v in got.items() if isinstance(v, str)} if isinstance(got, dict) else {}


def mark_used(root, ids, day=None):
    """Record today's date as last_used for ids. Best effort: a failure never fails the caller."""
    if not ids:
        return
    day = (day or datetime.date.today()).isoformat()
    try:
        data = _read_usage()
        proj = data["projects"].setdefault(_project_key(root), {})
        for i in ids:
            proj[i] = day
        path = _usage_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = "%s.%d.tmp" % (path, os.getpid())
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        pass


# ---------------------------------------------------------------- recall
def words(text):
    return {w for w in re.findall(r"[a-z0-9]{4,}", (text or "").lower()) if w not in STOP}


def setting(root, key, default):
    """lessons.<key> from the profile: a positive int, else default."""
    try:
        sect = profile.load(root).get("lessons")
        val = sect.get(key) if isinstance(sect, dict) else None
    except Exception:
        val = None
    return val if isinstance(val, int) and not isinstance(val, bool) and val > 0 else default


def search(rows, terms, include_hidden=False):
    """[(score, row, matching line)] best first; every term must appear in the title or text."""
    hits = []
    for r in rows:
        if r["status"] in HIDDEN and not include_hidden:
            continue
        hay = (r["title"] + "\n" + r["text"]).lower()
        if all(t in hay for t in terms):
            score = sum(hay.count(t) for t in terms) + 5 * sum(t in r["title"].lower() for t in terms)
            if r["status"] == "promoted":
                score = max(1, score - 1)    # its rule now lives elsewhere; keep it, rank it lower
            hits.append((score, r))
    hits.sort(key=lambda h: (-h[0], h[1]["id"]))
    return hits


def index_line(score, r):
    tag = r["source"] if r["status"] == "open" else "%s, %s" % (r["source"], r["status"])
    head = "%s | %s | %s, score %d" % (r["id"], r["title"] or "(no title)", tag, score)
    return head + ("\n    " + r["summary"] if r["summary"] else "")


def fit(hits, budget):
    """(shown lines, shown rows, rest count): index lines added while they fit in budget chars;
    the first one always shows."""
    lines, shown, used = [], [], 0
    for score, r in hits:
        line = index_line(score, r)
        if shown and used + len(line) + 1 > budget:
            break
        lines.append(line)
        shown.append(r)
        used += len(line) + 1
    return lines, shown, len(hits) - len(shown)


# ---------------------------------------------------------------- triage
# Duplicate check. Titles alone miss real duplicates (the same failure written up twice with
# different words), so the whole text is compared too, offline and with the standard library:
#   title   word Jaccard of the two titles (needs 2+ shared words), as before;
#   text    cosine of TF-IDF vectors over normalized tokens (title words count TITLE_WEIGHT
#           times, body words once; IDF over every loaded lesson, the plugin's included, so a
#           word most lessons use weighs little and a rare shared word weighs a lot);
#   phrases word 3-shingle overlap of the bodies over the shorter one (a pasted paragraph).
# A pair is listed when any score reaches its threshold; `similarity` is the highest of the three.
TEXT_MIN_SIM = 0.45
PHRASE_MIN_SIM = 0.5
PHRASE_MIN_SHARED = 4
TITLE_WEIGHT = 2
TEXT_STOP = STOP | {
    "the", "and", "for", "are", "was", "not", "but", "you", "its", "can", "will", "use", "used",
    "has", "had", "one", "all", "any", "our", "out", "who", "how", "why", "what", "each", "did",
    "also", "just", "them", "these", "those", "every", "onto", "over", "under", "very", "more",
    "most", "less", "some", "such", "same", "other", "should", "would", "could", "must", "being",
    "here", "where", "your", "yours", "it's", "isn", "doesn", "didn", "don", "won", "lesson"}
# Bullets-shape field lines that carry no content of their own (ids, dates, status, links).
_META_LINE = re.compile(r"^\s*- \*\*(?:ID|Date|Status|Area|Ticket|Related Brain documents|Supersedes|"
                        r"Superseded by):\*\*", re.I)
_LABEL = re.compile(r"\*\*[^*\n]{1,60}?\*\*")


def _stem(w):
    """A light cut so plural and tense forms meet: stashes/stash, popped/popp, worktrees/worktree."""
    if len(w) > 6 and w.endswith("ing"):
        return w[:-3]
    if len(w) > 5 and w.endswith("ed"):
        return w[:-2]
    if (len(w) > 5 and w.endswith("es") and w[-3] in "sxz") or w.endswith(("ches", "shes")):
        return w[:-2]
    if len(w) > 4 and w.endswith("s") and not w.endswith(("ss", "us", "is")):
        return w[:-1]
    return w


def text_tokens(text):
    """Normalized content words: lower case, 3+ letters, stop words out, a light plural/tense cut."""
    return [_stem(w) for w in re.findall(r"[a-z][a-z0-9_]+", (text or "").lower())
            if len(w) >= 3 and w not in TEXT_STOP]


def content_lines(r):
    """[(line as written, its tokens)] for the lines of a lesson body that say something: no
    headings, no id/date/status/link fields, bold labels removed."""
    out = []
    for raw in (r.get("body") or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line == "---" or _META_LINE.match(line):
            continue
        toks = text_tokens(_LABEL.sub(" ", line))
        if toks:
            out.append((line, toks))
    return out


def _shingles(tokens, k=3):
    return {tuple(tokens[i:i + k]) for i in range(len(tokens) - k + 1)}


def _cosine(a, b):
    if len(a) > len(b):
        a, b = b, a
    return sum(x * b.get(w, 0.0) for w, x in a.items())


class TextIndex(object):
    """TF-IDF vectors, shingles and content lines for a set of lessons (built once per triage)."""

    def __init__(self, rows):
        self.lines, self.vec, self.shingles, counts = {}, {}, {}, {}
        for r in rows:
            lines = content_lines(r)
            body = [t for _, toks in lines for t in toks]
            c = {}
            for t in body:
                c[t] = c.get(t, 0) + 1
            for t in text_tokens(r.get("title")):
                c[t] = c.get(t, 0) + TITLE_WEIGHT
            self.lines[r["id"]], self.shingles[r["id"]], counts[r["id"]] = lines, _shingles(body), c
        n = len(counts)
        df = {}
        for c in counts.values():
            for t in c:
                df[t] = df.get(t, 0) + 1
        self.idf = {t: math.log((n + 1.0) / (d + 1.0)) + 1.0 for t, d in df.items()}
        for i, c in counts.items():
            v = {t: (1.0 + math.log(k)) * self.idf[t] for t, k in c.items()}
            norm = math.sqrt(sum(x * x for x in v.values()))
            self.vec[i] = {t: x / norm for t, x in v.items()} if norm else {}

    def text_similarity(self, a, b):
        return _cosine(self.vec.get(a, {}), self.vec.get(b, {}))

    def phrase_overlap(self, a, b):
        """(shared 3-shingles / shingles of the shorter body, shared count)."""
        sa, sb = self.shingles.get(a, set()), self.shingles.get(b, set())
        if not sa or not sb:
            return 0.0, 0
        shared = len(sa & sb)
        return shared / float(min(len(sa), len(sb))), shared

    def matching_lines(self, a, b, limit=2, width=110):
        """Up to `limit` [line of a, line of b] pairs that share the most weighted words (2+ words,
        each line used once), cut to `width` characters."""
        cands = []
        for i, (la, ta) in enumerate(self.lines.get(a, [])):
            sa = set(ta)
            for j, (lb, tb) in enumerate(self.lines.get(b, [])):
                common = sa & set(tb)
                if len(common) >= 2:
                    cands.append((-sum(self.idf.get(t, 1.0) for t in common), i, j, la, lb))
        cands.sort()
        out, used_a, used_b = [], set(), set()
        for _, i, j, la, lb in cands:
            if i in used_a or j in used_b:
                continue
            used_a.add(i)
            used_b.add(j)
            out.append([_cut(la, width), _cut(lb, width)])
            if len(out) >= limit:
                break
        return out


def _cut(text, width):
    text = " ".join(text.split())
    return text if len(text) <= width else text[:width - 3].rstrip() + "..."


def similarity(a, b):
    """(word Jaccard of two titles, shared word count)."""
    wa, wb = words(a), words(b)
    if not wa or not wb:
        return 0.0, 0
    common = len(wa & wb)
    return common / float(len(wa | wb)), common


def _date(text):
    try:
        return datetime.date.fromisoformat((text or "")[:10])
    except ValueError:
        return None


def triage(rows, days, today=None, min_sim=0.5):
    """{stale: [...], duplicates: [...], broken: [...]} for project lessons. Never writes.
    min_sim is the title threshold; the text and phrase thresholds are TEXT_MIN_SIM and
    PHRASE_MIN_SIM (see the duplicate check above)."""
    today = today or datetime.date.today()
    live = [r for r in rows if r["source"] == "project" and r["status"] not in HIDDEN]
    ids = {r["id"] for r in rows}
    stale = []
    for r in live:
        if r["status"] != "open":
            continue
        last = _date(r.get("last_used")) or _date(r.get("created"))
        if last is None:
            stale.append({"id": r["id"], "title": r["title"], "age": None, "last_used": r.get("last_used") or "",
                          "action": "no created date or use on record: check it, then retire or keep"})
            continue
        age = (today - last).days
        if age >= days:
            stale.append({"id": r["id"], "title": r["title"], "age": age, "last_used": r.get("last_used") or "",
                          "action": "unused %d days: `harness-learn retire %s --reason ...` or promote it into a "
                                    "rule or check (`harness-learn promote %s --to ...`)" % (age, r["id"], r["id"])})
    dups = []
    index = TextIndex(rows) if len(live) > 1 else None
    for i, a in enumerate(live):
        for b in live[i + 1:]:
            title, common = similarity(a["title"], b["title"])
            title = title if common >= 2 else 0.0
            text = index.text_similarity(a["id"], b["id"])
            phrase, shared = index.phrase_overlap(a["id"], b["id"])
            phrase = phrase if shared >= PHRASE_MIN_SHARED else 0.0
            if title < min_sim and text < TEXT_MIN_SIM and phrase < PHRASE_MIN_SIM:
                continue
            old, new = sorted((a, b), key=lambda x: (x.get("created") or "", x["id"]))
            dups.append({"ids": [old["id"], new["id"]], "similarity": round(max(title, text, phrase), 2),
                         "title_similarity": round(title, 2), "text_similarity": round(text, 2),
                         "phrase_overlap": round(phrase, 2),
                         "matching_lines": index.matching_lines(old["id"], new["id"]),
                         "action": "same problem? `harness-learn supersede %s --by %s`" % (old["id"], new["id"])})
    dups.sort(key=lambda d: (-d["similarity"], d["ids"]))
    broken = []
    for r in rows:
        if r["source"] != "project":
            continue
        if r["status"] == "superseded" and not r["superseded_by"]:
            broken.append({"id": r["id"], "problem": "superseded but names no superseded_by"})
        for t in r["superseded_by"] + r["supersedes"]:
            if t not in ids:
                broken.append({"id": r["id"], "problem": "links %s, which does not exist" % t})
    return {"stale": stale, "duplicates": dups, "broken": broken}


# ---------------------------------------------------------------- lifecycle edits
def _set_frontmatter(text, values):
    """Set (or add) frontmatter keys; values {key: str}. Continuation lines of a replaced key go."""
    end = text.find("\n---", 3)
    head = text[4:end].split("\n") if end > 4 else []
    rest = text[end:]
    out, skip = [], False
    seen = set()
    for line in head:
        m = re.match(r"^([A-Za-z][\w-]*):", line)
        if m:
            skip = False
            if m.group(1) in values:
                out.append("%s: %s" % (m.group(1), values[m.group(1)]))
                seen.add(m.group(1))
                skip = True
                continue
        elif skip and line[:1].isspace():
            continue
        out.append(line)
    for k, v in values.items():
        if k not in seen:
            out.append("%s: %s" % (k, v))
    return "---\n" + "\n".join(out) + rest


def _set_bullet(text, name, value, after="Status"):
    """Set (or add) a `- **name:** value` field; continuation lines of a replaced field go. A new
    field goes after the `after` field, else after the last field, else at the end."""
    lines = text.split("\n")
    head = "- **%s:** " % name
    for i, line in enumerate(lines):
        if line.startswith("- **%s:**" % name):
            j = i + 1
            while j < len(lines) and lines[j][:1].isspace() and lines[j].strip():
                j += 1
            lines[i:j] = [head + value]
            return "\n".join(lines)
    anchor = None
    for i, line in enumerate(lines):
        if line.startswith("- **%s:**" % after):
            anchor = i
    if anchor is None:
        for i, line in enumerate(lines):
            if BULLET_RE.match(line):
                anchor = i
    if anchor is None:
        body = text if text.endswith("\n") else text + "\n"
        return body + head + value + "\n"
    j = anchor + 1
    while j < len(lines) and lines[j][:1].isspace() and lines[j].strip():
        j += 1
    lines.insert(j, head + value)
    return "\n".join(lines)


def set_status(r, status, note, day, links=None):
    """New text for lesson r: status set, with a dated note; links {"superseded_by"|"supersedes": [ids]}."""
    text = r["text"]
    links = links or {}
    if r["shape"] == "frontmatter":
        vals = {}
        if status:
            vals["status"] = status
            vals["status_note"] = json.dumps("%s (%s)" % (note, day) if note else day)
        for k, ids in links.items():
            vals[k] = ", ".join(ids)
        return _set_frontmatter(text, vals)
    if status:
        sep = "→" if status in ("promoted", "superseded") else "—"
        text = _set_bullet(text, "Status", "%s %s %s (%s)" % (status.upper(), sep, note, day) if note
                           else "%s (%s)" % (status.upper(), day))
    for k, ids in links.items():
        name = "Superseded by" if k == "superseded_by" else "Supersedes"
        text = _set_bullet(text, name, ", ".join(ids))
    return text


def diff(old, new, name):
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), name, name, n=0))


def write_text(path, text):
    tmp = path + ".tmp-harness-learn"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)
