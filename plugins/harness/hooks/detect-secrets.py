#!/usr/bin/env python3
"""harness PreToolUse hook (Bash and the file tools): refuse writing or committing a secret.

What is scanned
    Write: tool_input.content; Edit: new_string; MultiEdit: edits[].new_string;
    NotebookEdit: new_source. The text goes to the scanner on stdin with --path <file path>.
    Bash: the command string itself (--path <bash-command>); when the command runs
    `git commit`, the staged changes are scanned too (`--staged`, run in the project root).
    Base64 runs (16+ characters, standard or URL-safe) that decode to printable text are
    decoded and scanned with the text (hookio.b64_decoded), so `echo <base64> | base64 -d`
    carrying a key is still caught.

Scanner contract (the plugin's bin/secret-scan; HARNESS_SECRET_SCAN overrides the path)
    `secret-scan --stdin --path <path>` (content on stdin) and `secret-scan --staged`.
    Exit 0 = clean; exit 1 = findings, one `path:line: type` line each on stdout (never the
    matched value; the summary line goes to stderr); any other exit = error.

Decisions
    Findings -> DENY, listing at most 10 finding lines (never the matched text).
    Scanner missing, timed out (15 s per scan), crashed or exit 2 -> ASK (fail closed, but a
    person can still approve: the scanner is part of the plugin and its absence must not lock
    every edit).
    Empty text (an Edit that deletes) -> no opinion. Other tools -> no opinion.
    A Bash command with no secret-bearing text (no key prefix or secret-ish name such as token,
    password, auth; no `user:pw@` URL; no private-key header; no long token: 20+ letters and
    digits, or 12+ mixing both) skips the content scan, when the scanner is the plugin's own
    (HARNESS_SECRET_SCAN unset) and the profile has no secrets.extraPatterns and no
    envFiles.valueScan. The staged scan on
    `git commit` still runs.
    Bad stdin JSON -> no opinion (nothing to scan).

Switches: secret_scan_writes (the content/command scan), secret_scan_commits (the staged scan
on `git commit`). off = that scan is skipped; ask = prompt instead of deny.
Failure: errors.guarded(fail="closed"): a crash is logged and the call ASKS.
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_guard_decisions.py' -v
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from harness_lib import hookio as io, errors  # noqa: E402

SCAN_TIMEOUT = 15.0
MAX_LINES = 10
COMMIT_RE = re.compile(
    r"\bgit\s+(?:(?:-C|-c|--git-dir|--work-tree)\s+\S+\s+|--?[A-Za-z][\w-]*(?:=\S+)?\s+)*commit\b"
)


# A Bash command with none of these cannot match a built-in secret type, so the content scan
# (a second interpreter, ~0.15 s) is skipped: a key prefix or a secret-ish name, URL credentials,
# a private-key header, or a long token (every key shape has 14+ characters after its prefix).
SECRETISH = re.compile(r"(?i)secret|token|passw|pwd|api[_-]?key|auth|bearer|credential|private|service_role|"
                       r"sk[-_]|rk_|whsec|xox|AKIA|ASIA|AIza|eyJ|gh[pousr]_|github_pat|SG\.|re_|npg_|ATTA|"
                       r"-----BEGIN|://[^\s/@]*@")
LONG_TOKEN = re.compile(r"[A-Za-z0-9]{20,}|(?=[A-Za-z0-9]{12,})(?=[A-Za-z]*[0-9])(?=[0-9]*[A-Za-z])[A-Za-z0-9]{12,}")


def bash_may_hold_secret(cmd, root):
    """False only when the command text cannot hold a built-in secret type, the scanner is the
    plugin's own (HARNESS_SECRET_SCAN unset) and the profile adds no secrets.extraPatterns."""
    if os.environ.get("HARNESS_SECRET_SCAN"):
        return True
    from harness_lib import profile
    prof = profile.load(root)
    if (prof.get("secrets") or {}).get("extraPatterns") or (prof.get("envFiles") or {}).get("valueScan"):
        return True               # project patterns and exact env values can have any shape
    return bool(SECRETISH.search(cmd) or LONG_TOKEN.search(cmd))


def scanner_path():
    return os.environ.get("HARNESS_SECRET_SCAN") or os.path.join(io.PLUGIN_ROOT, "bin", "secret-scan")


def content_and_path(tool, ti):
    """(text, display path, is_commit) or None for tools this hook ignores."""
    if tool == "Write":
        return io.s(ti.get("content")), io.s(ti.get("file_path")), False
    if tool == "Edit":
        return io.s(ti.get("new_string")), io.s(ti.get("file_path")), False
    if tool == "MultiEdit":
        edits = ti.get("edits") if isinstance(ti.get("edits"), list) else []
        text = "\n".join(io.s(e.get("new_string")) for e in edits if isinstance(e, dict))
        return text, io.s(ti.get("file_path")), False
    if tool == "NotebookEdit":
        return io.s(ti.get("new_source")), io.s(ti.get("notebook_path")), False
    if tool == "Bash":
        cmd = io.s(ti.get("command"))
        return cmd, "<bash-command>", bool(COMMIT_RE.search(cmd))
    return None


def scan(scanner, args, root, stdin_text=""):
    """("clean"|"hits"|"error", lines or error text)."""
    rc, out, err = io.run([sys.executable, scanner] + args, cwd=root, timeout=SCAN_TIMEOUT,
                          stdin_text=stdin_text)
    if rc == 0:
        return "clean", []
    if rc == 1:
        lines = [io.clean(l, 300) for l in out.splitlines() if l.strip()]
        return "hits", lines or ["(scanner reported findings without details)"]
    if rc is None:
        return "error", "timed out" if err == "timeout" else "could not run"
    return "error", "exit %d" % rc


def decide(data):
    tool = io.s(data.get("tool_name"))
    ti = data.get("tool_input")
    if not isinstance(ti, dict):
        return None
    got = content_and_path(tool, ti)
    if got is None:
        return None
    text, path, is_commit = got
    decoded = io.b64_decoded(text)
    if decoded:                   # a secret written in base64 is still a secret
        text = text + "\n" + "\n".join(decoded)
    root = io.project_root(data)
    io.set_switch_root(root)
    scan_text = io.level_decision("secret_scan_writes", "deny")
    scan_staged = io.level_decision("secret_scan_commits", "deny") if is_commit else None
    if scan_text and tool == "Bash" and not bash_may_hold_secret(text, root):
        scan_text = None          # nothing secret-shaped in the command: no content scan
    if not text.strip() and not scan_staged:
        return None
    if not scan_text and not scan_staged:
        return None
    scanner = scanner_path()
    if not os.path.isfile(scanner):
        return ("ask", "harness detect-secrets: the secret scanner is missing (%s); this content "
                       "was not scanned. Approve only if you are sure it holds no secret, and "
                       "reinstall or update the harness plugin." % os.path.basename(scanner))
    if path and not path.startswith("<"):
        path = io.rel_to_root(io.resolve(path, io.input_cwd(data, root)), root) or path
    display = io.clean(path or "<unnamed>", 300).replace("\n", " ")
    hits, failures, levels = [], [], []
    if scan_text and text.strip():
        status, detail = scan(scanner, ["--stdin", "--path", display], root, stdin_text=text)
        if status == "hits":
            hits.extend(detail)
            levels.append(scan_text)
        elif status == "error":
            failures.append("content scan " + detail)
    if scan_staged:
        status, detail = scan(scanner, ["--staged"], root)
        if status == "hits":
            hits.extend(detail)
            levels.append(scan_staged)
        elif status == "error":
            failures.append("staged scan " + detail)
    if hits:
        decision = "deny" if "deny" in levels else "ask"
        shown = hits[:MAX_LINES]
        more = len(hits) - len(shown)
        return (decision, "harness detect-secrets: possible secret (matched text not shown): "
                + "; ".join(shown) + ("; ... %d more" % more if more > 0 else "")
                + ". Use an env var name or a placeholder instead; never write the value.")
    if failures:
        return ("ask", "harness detect-secrets: the secret scan failed (%s); this content was not "
                       "scanned. Approve only if you are sure it holds no secret."
                % ", ".join(failures))
    return None


def main():
    _, data = io.read_input()
    if data is None:
        return
    result = decide(data)
    if result:
        io.pretool_decision(*result)
        from harness_lib import stats       # only when there is a decision (start-up time)
        stats.record("hook_decision", hook="detect-secrets", decision=result[0],
                     rule="secret" if "possible secret" in result[1] else "scan-unavailable")


if __name__ == "__main__":
    errors.guarded("detect-secrets", main, fail="closed")
    sys.exit(0)
