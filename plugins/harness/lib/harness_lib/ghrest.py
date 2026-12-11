"""The GitHub REST API in place of gh, for the few gh calls the harness makes, when Claude Code's
macOS sandbox blocks gh (see sandbox). curl reads the CA bundle from a file, so it still works
there; without curl, Python's urllib.

The token comes from GH_TOKEN, GITHUB_TOKEN or `gh auth token` (which reads the config file after
`gh auth login --insecure-storage`; it fails while the token is in the keychain). It is never
printed, logged, put in a file or on a command line: curl gets it in its config on stdin.

Supported (as stats.gh and bin/harness-gh call them): `issue list --repo R --label L --state all
--search Q --json number --limit N`, `issue comment N --repo R (--body T | --body-file -)`, `issue
create --repo R --label L... --title T --body-file -`, `pr create --repo R --base B --head H --title
T --body-file - [--draft]`, `pr edit N --repo R [--title T] [--body-file -]`, `pr view N --repo R
--json <state,url,headRefName,headRefOid,isDraft>` and `api <path>` (GET). Anything else: None (no
fallback). The host is always api.github.com.
"""
import json
import os
import re
import shutil
import subprocess

API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9._-]{1,100}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_.-]{20,255}$")
API_PATH_RE = re.compile(r"^/?[A-Za-z0-9_./?&=%:,+-]{1,500}$")
# a branch name (base or head; head may be owner:branch for a fork): no "..", no leading "-"
BRANCH_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9-]{0,38}:)?[A-Za-z0-9_][A-Za-z0-9_./-]{0,254}$")
VALUE_OPTS = {"--repo", "-R", "--label", "-l", "--state", "-s", "--search", "-S", "--json",
              "--limit", "-L", "--title", "-t", "--body", "-b", "--body-file", "-F",
              "--base", "-B", "--head", "-H"}
FLAG_OPTS = {"--draft", "-d"}
ALIASES = {"-R": "--repo", "-l": "--label", "-s": "--state", "-S": "--search", "-L": "--limit",
           "-t": "--title", "-b": "--body", "-F": "--body-file", "-B": "--base", "-H": "--head",
           "-d": "--draft"}
PR_FIELDS = ("state", "url", "headRefName", "headRefOid", "isDraft")


def valid_repo(repo):
    """OWNER/REPO with a real name: not `.`, `..` or a `.git` suffix."""
    if not isinstance(repo, str) or not REPO_RE.match(repo):
        return False
    name = repo.split("/", 1)[1]
    return name not in (".", "..") and not name.lower().endswith(".git")


def valid_branch(name):
    return isinstance(name, str) and bool(BRANCH_RE.match(name)) and ".." not in name \
        and not name.endswith(("/", ".", ".lock")) and "//" not in name


def token(run):
    """The token, or None. run(argv) -> (rc, out, err) runs `gh auth token`."""
    for var in ("GH_TOKEN", "GITHUB_TOKEN"):
        value = (os.environ.get(var) or "").strip()
        if TOKEN_RE.match(value):
            return value
    rc, out, _ = run(["gh", "auth", "token", "--hostname", "github.com"])
    value = (out or "").strip() if rc == 0 else ""
    return value if TOKEN_RE.match(value) else None


def parse(args):
    """(words, {option: [values]}) or None for an option this module does not know."""
    words, opts, i = [], {}, 0
    while i < len(args):
        a = args[i]
        if a.startswith("-"):
            name, eq, val = a.partition("=")
            name = ALIASES.get(name, name)
            if name in FLAG_OPTS and not eq:
                opts.setdefault(name, []).append(True)
                i += 1
                continue
            if name not in VALUE_OPTS:
                return None
            if not eq:
                if i + 1 >= len(args):
                    return None
                val = args[i + 1]
                i += 1
            opts.setdefault(name, []).append(val)
        else:
            words.append(a)
        i += 1
    return words, opts


def plan(args, stdin_text=None):
    """(method, path, json body or None, shape) for a supported gh call, else None."""
    parsed = parse(list(args)) if args and args[0] != "api" else None
    if args and args[0] == "api":
        if len(args) != 2 or not API_PATH_RE.match(args[1]) or ".." in args[1]:
            return None
        return "GET", "/" + args[1].lstrip("/"), None, "raw"
    if parsed is None:
        return None
    words, opts = parsed
    one = lambda k: (opts.get(k) or [None])[-1]  # noqa: E731
    repo = one("--repo")
    if not repo or not valid_repo(repo):
        return None
    if words[:1] == ["pr"]:
        return _plan_pr(words, opts, one, repo, stdin_text)
    if "--draft" in opts or "--base" in opts or "--head" in opts:
        return None
    if words == ["issue", "list"]:
        if (one("--json") or "number") != "number":
            return None
        from urllib.parse import urlencode
        q = ["repo:%s" % repo, "is:issue"] + ['label:"%s"' % lb for lb in opts.get("--label", [])]
        if one("--search"):
            q.append(one("--search"))
        state = one("--state") or "open"
        if state in ("open", "closed"):
            q.append("state:%s" % state)
        limit = one("--limit") or "30"
        limit = int(limit) if limit.isdigit() else 30
        return "GET", "/search/issues?" + urlencode({"q": " ".join(q), "per_page": max(1, min(limit, 100))}), \
            None, "numbers"
    body = one("--body")
    if one("--body-file") == "-":
        body = stdin_text or ""
    elif one("--body-file"):
        return None
    if words[:2] == ["issue", "comment"] and len(words) == 3 and words[2].isdigit() and body is not None:
        return "POST", "/repos/%s/issues/%s/comments" % (repo, words[2]), {"body": body}, "url"
    if words == ["issue", "create"] and one("--title") and body is not None:
        data = {"title": one("--title"), "body": body}
        if opts.get("--label"):
            data["labels"] = opts["--label"]
        return "POST", "/repos/%s/issues" % repo, data, "url"
    return None


def _plan_pr(words, opts, one, repo, stdin_text):
    """pr create / edit / view; the body only from stdin (`--body-file -`)."""
    if "--body" in opts or (one("--body-file") not in (None, "-")):
        return None
    body = (stdin_text or "") if one("--body-file") == "-" else None
    if words == ["pr", "create"]:
        title, base, head = one("--title"), one("--base"), one("--head")
        if not title or body is None or not valid_branch(base) or not valid_branch(head) or ":" in base:
            return None
        if set(opts) - {"--repo", "--title", "--body-file", "--base", "--head", "--draft"}:
            return None
        return "POST", "/repos/%s/pulls" % repo, {"title": title, "head": head, "base": base, "body": body,
                                                   "draft": "--draft" in opts}, "url"
    if len(words) != 3 or not words[2].isdigit() or words[2].startswith("0"):
        return None
    number = words[2]
    if words[:2] == ["pr", "edit"]:
        if set(opts) - {"--repo", "--title", "--body-file"}:
            return None
        data = {}
        if one("--title"):
            data["title"] = one("--title")
        if body is not None:
            data["body"] = body
        return ("PATCH", "/repos/%s/pulls/%s" % (repo, number), data, "url") if data else None
    if words[:2] == ["pr", "view"]:
        if set(opts) - {"--repo", "--json"}:
            return None
        fields = [f for f in (one("--json") or "").split(",") if f]
        if not fields or any(f not in PR_FIELDS for f in fields):
            return None
        return "GET", "/repos/%s/pulls/%s" % (repo, number), None, "pr:" + ",".join(fields)
    return None


def _pr_fields(doc, fields):
    """GitHub's REST pull request as gh's `pr view --json` fields."""
    head = doc.get("head") if isinstance(doc.get("head"), dict) else {}
    state = "MERGED" if doc.get("merged_at") else str(doc.get("state") or "").upper()
    full = {"state": state, "url": doc.get("html_url") or "", "headRefName": head.get("ref") or "",
            "headRefOid": head.get("sha") or "", "isDraft": bool(doc.get("draft"))}
    return {f: full[f] for f in fields}


def _api_message(text):
    """GitHub's own error message (and the first error detail), one line, short; "" if none."""
    try:
        doc = json.loads(text or "")
    except ValueError:
        return ""
    if not isinstance(doc, dict):
        return ""
    parts = [doc.get("message")] if isinstance(doc.get("message"), str) else []
    errs = doc.get("errors") if isinstance(doc.get("errors"), list) else []
    if errs and isinstance(errs[0], dict) and isinstance(errs[0].get("message"), str):
        parts.append(errs[0]["message"])
    line = " ".join(" ".join(p.split()) for p in parts if p)
    return re.sub(r"[^\x20-\x7e]", "", line)[:200]


def _quote(text):
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def _curl(method, url, tok, data, timeout):
    lines = ["url = %s" % _quote(url), "request = %s" % method,
             "header = %s" % _quote("Authorization: Bearer " + tok),
             'header = "Accept: application/vnd.github+json"',
             'header = "X-GitHub-Api-Version: 2022-11-28"', 'user-agent = "harness-report"']
    if data is not None:
        lines += ['header = "Content-Type: application/json"', "data-raw = %s" % _quote(json.dumps(data))]
    try:
        proc = subprocess.run([shutil.which("curl"), "-sS", "-K", "-", "-w", "\n%{http_code}",
                               "--max-time", str(max(1, int(timeout)))],
                              input="\n".join(lines) + "\n", capture_output=True, text=True,
                              timeout=timeout + 5, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None, ""
    text, _, code = (proc.stdout or "").rpartition("\n")
    return (int(code) if code.strip().isdigit() else None), text


def _urllib(method, url, tok, data, timeout):
    import urllib.error
    import urllib.request
    req = urllib.request.Request(url, method=method, data=json.dumps(data).encode() if data is not None else None)
    for k, v in (("Authorization", "Bearer " + tok), ("Accept", "application/vnd.github+json"),
                 ("X-GitHub-Api-Version", "2022-11-28"), ("User-Agent", "harness-report")):
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read().decode("utf-8", "replace")
        except Exception:
            return exc.code, ""
    except Exception:
        return None, ""


def call(args, run, stdin_text=None, timeout=20.0):
    """(rc, stdout, stderr) shaped like gh's for a supported call, or None (unsupported, no
    token). stderr never holds the token or the response."""
    p = plan(args, stdin_text)
    if p is None:
        return None
    tok = token(run)
    if not tok:
        return None
    method, path, data, shape = p
    url = API + path
    status, text = (_curl if shutil.which("curl") else _urllib)(method, url, tok, data, timeout)
    if status is None or not 200 <= status < 300:
        why = _api_message(text) if status else ""
        return 1, "", "GitHub REST API: %s%s" % ("HTTP %d" % status if status else "no answer",
                                                  " (%s)" % why if why else "")
    try:
        doc = json.loads(text) if shape != "raw" else None
    except ValueError:
        return 1, "", "GitHub REST API: unreadable answer"
    if shape == "numbers":
        items = doc.get("items") if isinstance(doc, dict) else None
        return 0, json.dumps([{"number": i["number"]} for i in items or []
                              if isinstance(i, dict) and isinstance(i.get("number"), int)]), ""
    if shape == "url":
        return 0, (doc.get("html_url") if isinstance(doc, dict) else "") or "", ""
    if shape.startswith("pr:"):
        if not isinstance(doc, dict):
            return 1, "", "GitHub REST API: unreadable answer"
        return 0, json.dumps(_pr_fields(doc, shape[3:].split(","))), ""
    return 0, text, ""
