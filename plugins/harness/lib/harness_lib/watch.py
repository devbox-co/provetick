"""Claude Code version lookup (stdlib only, Python 3.9), used by session-start
(session.minClaudeCode) and harness-doctor.

    claude_code_version(timeout) -> "X.Y.Z" or None: `$CLAUDE_CODE_EXECPATH --version`, else
    `claude --version` on PATH, else the `claude-code_X-Y-Z` form of the AI_AGENT variable that
    Claude Code sets for its children. None when none answers (unknown, never a guess).

(0.4.0 removed the control-file effect check that used to live here.)
"""

import os
import re

VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")
AGENT_RE = re.compile(r"^claude-code_(\d+)-(\d+)-(\d+)(?:_|$)")


def _ask_version(argv, timeout):
    import subprocess
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=timeout, errors="replace")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if proc.returncode != 0:
        return None
    m = VERSION_RE.search(proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "")
    return ".".join(m.groups()) if m else None


def claude_code_version(timeout=1.0):
    """The running Claude Code version "X.Y.Z", or None when it cannot be found."""
    import shutil
    exe = os.environ.get("CLAUDE_CODE_EXECPATH", "")
    if exe and os.path.isfile(exe) and os.access(exe, os.X_OK):
        v = _ask_version([exe, "--version"], timeout)
        if v:
            return v
    found = shutil.which("claude")
    if found:
        v = _ask_version([found, "--version"], timeout)
        if v:
            return v
    m = AGENT_RE.match(os.environ.get("AI_AGENT", ""))
    return ".".join(m.groups()) if m else None
