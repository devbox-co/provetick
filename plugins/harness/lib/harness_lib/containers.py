"""Containers a verify run starts: find the new ones by name prefix and stop them (#78).

A check that runs `docker run --name <verify.containerPrefix><check>-<pid> ...` leaves its container
running when verify kills the client (timeout, SIGINT, SIGTERM). verify snapshots the running
containers named <prefix>* right before each check and, when that check is killed, stops the ones that
were not there before it started: a container an earlier check left running on purpose is kept. Two
verify runs sharing one prefix at the same time can still stop each other's containers started in the
same check window. Only a profile that sets verify.containerPrefix opts in: a guessed prefix
could stop a developer's own container. Python 3.9 stdlib only; every docker call is time-limited
and a missing, stopped or blocked docker is silent (nothing to stop).
"""

import re
import shutil
import subprocess

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
LIST_TIMEOUT = 10
STOP_TIMEOUT = 40


def prefix(prof):
    """verify.containerPrefix when the profile sets a valid one, else None."""
    v = prof.get("verify") if isinstance(prof.get("verify"), dict) else {}
    p = v.get("containerPrefix")
    return p.strip() if isinstance(p, str) and NAME_RE.match(p.strip()) else None


def running(pfx):
    """{container id: name} of the running containers named <pfx>*, or None when docker cannot say."""
    exe = shutil.which("docker")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "ps", "--filter", "name=^" + pfx, "--format", "{{.ID}}\t{{.Names}}"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                           timeout=LIST_TIMEOUT, universal_newlines=True)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    out = {}
    for ln in p.stdout.splitlines():
        cid, _, name = ln.partition("\t")
        if cid.strip() and NAME_RE.match(name.strip()):
            out[cid.strip()] = name.strip()
    return out


def stop_new(pfx, before):
    """Stop the running <pfx>* containers that are not in `before` (a dict, or None = unknown: stop
    none). Returns the names asked to stop."""
    if before is None:
        return []
    now = running(pfx)
    new = sorted((n, i) for i, n in (now or {}).items() if i not in before)
    if not new:
        return []
    try:
        subprocess.run([shutil.which("docker") or "docker", "stop", "-t", "10"] + [i for _, i in new],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                       timeout=STOP_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        pass
    return [n for n, _ in new]
