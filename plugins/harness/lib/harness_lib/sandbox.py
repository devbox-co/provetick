"""Claude Code's sandbox: recognise gh failures it causes (macOS keychain, certificate check), the
write it denies, and the sandbox.filesystem.denyWrite list that keeps harness controls safe without
blocking agent worktrees (.claude/worktrees).

Inside the sandbox gh (a Go program) cannot read its token from the macOS keychain ("A Module
Directory Service error has occurred"; gh then reports "The token in default is invalid") and cannot
verify GitHub's certificate through the system trust service ("x509: OSStatus -26276"). The token is
fine, so "log in again" is the wrong advice. git push (file-based CA bundle) and curl still work.
"""
import errno
import os
import re

CERT = "cert"
KEYCHAIN = "keychain"

_CERT_RE = re.compile(r"OSStatus\s*-26276|x509:\s*OSStatus", re.I)
_KEYCHAIN_RE = re.compile(r"Module Directory Service", re.I)
# gh says this for a real dead token too: it means the sandbox only when `gh auth token` (a local
# read, no network) also fails, i.e. gh cannot read the token it has stored
_TOKEN_INVALID_RE = re.compile(r"token in \S+ is invalid", re.I)
TOKEN_ARGV = ["gh", "auth", "token", "--hostname", "github.com"]

PROBLEM = {
    CERT: "the sandbox blocks gh's certificate check (x509 OSStatus -26276), so gh cannot reach GitHub; "
          "your login is fine, do not log in again",
    KEYCHAIN: "the sandbox blocks gh's keychain read, so gh calls a valid token invalid; "
              "do not log in again",
}
FIX = ('run gh outside the sandbox: add "gh *" to sandbox.excludedCommands in ~/.claude/settings.json, '
       "or run it in your own terminal. A harness tool that calls gh itself stays sandboxed, so confirm "
       "with `gh auth status` typed directly. `gh auth login --insecure-storage` fixes only the keychain "
       "read. For API calls pipe `gh auth token` into `curl -K -`, so the token is never on a command "
       "line (docs/SETUP.md, sandboxed sessions)")


def kind(*texts, run=None):
    """CERT, KEYCHAIN or None for gh's output (stdout and stderr). The certificate check wins: it
    still fails after the token moved out of the keychain. "The token in ... is invalid" alone is
    also what gh says for a dead token: it counts as KEYCHAIN only when run (argv -> (rc, out, err))
    is given and `gh auth token` fails too; its output is discarded."""
    text = "\n".join(t for t in texts if isinstance(t, str))
    if _CERT_RE.search(text):
        return CERT
    if _KEYCHAIN_RE.search(text):
        return KEYCHAIN
    if run is not None and _TOKEN_INVALID_RE.search(text):
        try:
            rc = run(list(TOKEN_ARGV))[0]
        except Exception:
            return None
        return KEYCHAIN if rc not in (0, None) else None
    return None


def message(k):
    """One plain line: the problem and the fallback."""
    return "%s. Fix: %s." % (PROBLEM[k], FIX)


def explain(*texts, run=None):
    """message() for gh output that shows the sandbox problem, else None (run: see kind())."""
    k = kind(*texts, run=run)
    return message(k) if k else None


def write_denied_text(tool, exc, data_dir=None):
    """The plain line for a PermissionError (or a read-only file system) on a write, naming the
    folder. None when exc is not that kind of error."""
    denied = isinstance(exc, PermissionError) or getattr(exc, "errno", None) == errno.EROFS
    if not isinstance(exc, OSError) or not denied:
        return None
    path = getattr(exc, "filename", None) or data_dir or ""
    folder = path if path and os.path.isdir(path) else os.path.dirname(path) if path else ""
    where = folder or "the plugin data folder"
    if data_dir and folder and (os.path.realpath(folder) + os.sep).startswith(os.path.realpath(data_dir) + os.sep):
        where = "the plugin data folder %s" % data_dir
    return ("%s: cannot write to %s (%s). If Claude Code's sandbox is on, it blocks writes there: add "
            "that folder to sandbox.filesystem.allowWrite in ~/.claude/settings.json, or run the "
            "command in your own terminal." % (tool, where, exc.__class__.__name__))


# --------------------------------------------------------------------------------------------
# sandbox.filesystem.denyWrite and agent worktrees. Claude Code puts agent worktrees (Agent tool,
# isolation "worktree") under <repo>/.claude/worktrees/, so a denyWrite of `./.claude` (or the repo,
# or any folder above it) makes every Bash write in every worktree fail ("Operation not permitted"),
# and a local allowWrite cannot override a project deny. Deny the controls one by one instead.
# CONTROL_FILES and the hooks folder are the hooks' self_protect list (guard-files / guard-bash
# PROTECTED: .claude/settings*.json, switches*.json, harness-profile.json, hooks/**) spelled out;
# CONTROL_DIRS adds the folders Claude Code loads skills, rules and agents from; ROOT_FILES the
# controls outside .claude/ (.mcp.json). A test pins the hooks' list against this one. GIT_DENY adds
# .git/hooks and .git/config: `git *` is excluded from the sandbox and runs unsandboxed, so a hook or
# config line a sandboxed command wrote would run outside it. git's own writes are unaffected (it
# is excluded); the hooks judge those writes per command.
# --------------------------------------------------------------------------------------------

WORKTREES = ".claude/worktrees"
CONTROL_FILES = ("settings.json", "settings.local.json", "switches.json", "switches.local.json", "consent.json")
ROOT_FILES = (".mcp.json",)
CONTROL_DIRS = ("skills", "rules", "agents", "hooks")
GIT_DENY = ("./.git/hooks", "./.git/config")
PROFILE_FILE = "harness-profile.json"
FACTS_DEFAULT = ".claude/harness-facts.md"


def deny_write_list(facts=None):
    """The denyWrite entries that keep the harness controls safe and leave .claude/worktrees
    writable: never a bare `./.claude`. facts: the profile's paths.facts (default
    .claude/harness-facts.md), listed when it is inside .claude/."""
    out = ["./.claude/" + n for n in CONTROL_FILES + CONTROL_DIRS + (PROFILE_FILE,)]
    rel = (facts if isinstance(facts, str) and facts.strip() else FACTS_DEFAULT).strip()
    rel = rel[2:] if rel.startswith("./") else rel
    if rel.startswith(".claude/") and not rel.startswith(WORKTREES + "/") and ".." not in rel.split("/"):
        out.append("./" + rel)
    return out + ["./" + n for n in ROOT_FILES] + list(GIT_DENY)


# The sandbox settings harness-setup and harness-doctor recommend (shown, never written without
# --write; docs/SETUP.md, "Sandbox defaults"). autoAllowBashIfSandboxed: a command that runs inside
# the sandbox needs no prompt, the sandbox is the boundary (#74). allowUnsandboxedCommands: a command
# that cannot run inside it may be retried outside, through the normal permission flow (and the
# harness guards) instead of failing. GIT_EXCLUDED: see the comment above (#81); "gh *" is the
# keychain / certificate workaround (docs/SETUP.md, sandboxed sessions).
GIT_EXCLUDED = ("git *",)
GH_EXCLUDED = ("gh *",)


def recommended(facts=None):
    """The recommended `sandbox` settings object (user settings), as plain data."""
    return {
        "autoAllowBashIfSandboxed": True,
        "allowUnsandboxedCommands": True,
        "excludedCommands": list(GIT_EXCLUDED + GH_EXCLUDED),
        "filesystem": {"denyWrite": deny_write_list(facts)},
    }


def _resolve(entry, root, home):
    """A denyWrite entry as an absolute path: `~/` home, `//` or `/` absolute, else relative to
    the project root. A trailing `/**` or `/*` is dropped. None for an empty entry."""
    e = entry.strip()
    while e.endswith(("/**", "/*")):
        e = e.rsplit("/", 1)[0]
    if not e:
        return None
    if e == "~" or e.startswith("~/"):
        p = os.path.join(home, e[2:])
    elif e.startswith("/"):
        p = "/" + e.lstrip("/")
    else:
        p = os.path.join(root, e[2:] if e.startswith("./") else e)
    return os.path.realpath(os.path.normpath(p))


def worktree_blockers(entries, root, home=None):
    """The denyWrite entries that cover <root>/.claude/worktrees: that folder, any folder above it
    (`./.claude`, `.`, the home folder, `/`) or one inside it."""
    if not isinstance(entries, list):
        return []
    home = home or os.path.expanduser("~")
    wt = os.path.realpath(os.path.join(root, WORKTREES))
    hits = []
    for entry in entries:
        p = _resolve(entry, root, home) if isinstance(entry, str) else None
        if p and (p == wt or (wt + os.sep).startswith(p.rstrip(os.sep) + os.sep) or p.startswith(wt + os.sep)):
            hits.append(entry)
    return hits
