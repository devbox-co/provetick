#!/usr/bin/env python3
"""harness Stop hook: block a stop that reports a ticket complete without passing checks.

Input (stdin JSON): transcript_path, cwd, stop_hook_active, and possibly
last_assistant_message.

Checkouts (#48)
    The session's checkout is the git toplevel of the input cwd when that is a checkout of this
    repository (the main one or a linked worktree), else the project root. A ticket is judged on
    its copy last written (newest `updated`; ties: more closed, then the session's checkout)
    among the session's checkout and every other `git worktree list` checkout
    (harness_lib.checkouts), so a ticket closed in a worktree with its PR open is judged there,
    not on the stale active copy in the main checkout. done-check still runs on that copy:
    being closed elsewhere never skips the gate. ticket-state runs with TICKET_STATE_ROOT set to
    the checkout it judges (Claude Code sets CLAUDE_PROJECT_DIR to the main one).
Candidates
    (a) every active ticket of mine with status `done-pending` in the session's checkout
        (`ticket-state list --json --mine`, a JSON array of objects with at least id, status,
        phase, run within the time left and at most LIST_TIMEOUT seconds; when it fails or times
        out there are no (a) candidates, never every owner's tickets, and (b) still judges the
        tickets the message names through their files); other developers' tickets
        that arrive with a pull are not this session's to close. Of those, only the ones this
        session touched: named in a tool_use input of its transcript or of a subagent
        transcript (<transcript minus .jsonl>/subagents/*.jsonl), or marked as the session's
        ticket (stats.session_ticket), or claimed in the message (b). A stale done-pending
        ticket from another session no longer blocks every stop. When the transcript cannot be
        read in full (missing, unreadable, over TOUCH_MAX_BYTES or TOUCH_BUDGET seconds), every
        one of them is judged, as before;
    (b) every `<prefix>-<n>` (profile ticketPrefix, default T) named in the last assistant
        message in the same sentence as a completion claim (done, complete(d), finished, ready
        to merge/ship/commit/push, all set), unless that clause is negated (not done, not
        verified, unverified, blocked, pending, incomplete). "T-1 is done, but T-2 is not
        done" claims T-1 only. An id with no ticket file (<paths.work>/active or archive) in
        any checkout is ignored: `done-check` exits 1 for it, the same as a real failure.
    The message is `last_assistant_message` when present, else the last assistant entry with
    text in the JSONL transcript (last 2 MB).
Each candidate runs `ticket-state done-check <id>` (exit 0 pass; 1 fail, reasons on stdout).
A fail blocks with the ids, the reasons and the verify command for the ticket's verify_tiers
(from the list row, which carries them; else, for a ticket not in the list, its file's frontmatter). For a done-pending ticket a timeout
or an unexpected exit also blocks ("verification state unknown"); for a ticket only named in
the message it is ignored.

The ticket-state tool is hookio.ticket_state_cli() (HARNESS_TICKET_STATE overrides it).
Profile completionGate (optional): claims "done" (default: the claim words above) or "pr-ready"
(only ready to merge / ready to ship / ready for merge / merge-ready / PR (is) ready count in the
message; done-pending tickets are checked either way); onCrash "allow" (default) or "block": a
crash inside the check then blocks the stop with a "cannot be checked" reason (never when
stop_hook_active is true, so it cannot loop; when the profile itself cannot be read, allow).
Switch: completion_gate; "off" = no opinion.
Never loops: stop_hook_active true -> no opinion. ticket-state missing -> no opinion.
Failure: errors.guarded(fail="open"): a crash is logged and the stop is allowed.
Output: {"decision": "block", "reason": ...} and exit 0; no opinion = no output.
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_hooks_runtime.py' -v
"""

import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from harness_lib import hookio as io, profile, errors, stats, checkouts  # noqa: E402

BUDGET = 25.0
LIST_TIMEOUT = 8.0
TOUCH_MAX_BYTES = 256 * 1024 * 1024   # transcripts read in full; larger: judge every done-pending
TOUCH_BUDGET = 8.0
CLAIM_RE = re.compile(
    r"\b(?:done|complete(?:d)?|finished|ready to (?:merge|ship|commit|push)|all set)\b", re.I)
# completionGate.claims "pr-ready": only a merge-ready claim counts (not done / complete / finished)
PR_READY_RE = re.compile(
    r"\b(?:ready to (?:merge|ship)|ready for merge|merge[- ]ready|(?:the )?PR (?:is )?ready)\b", re.I)
NEG_RE = re.compile(
    r"\bnot (?:yet )?(?:done|verified|complete(?:d)?|finished|ready)\b|\bunverified\b|"
    r"\bincomplete\b|\bblocked\b|\bpending\b|\bnot all set\b", re.I)
SENTENCE_SPLIT = re.compile(r"\n+|(?<=[.!?])\s+")
CLAUSE_SPLIT = re.compile(r"(,|;|\s+but\s+)", re.I)
STD_TIERS = ("harness", "app", "db")
TIERS_LINE = re.compile(r"^verify_tiers:\s*(.*)$", re.M)


def ticket_re(prefix="T"):
    prefix = prefix if isinstance(prefix, str) and re.match(r"^[A-Za-z][A-Za-z0-9]*$", prefix) else "T"
    return re.compile(r"\b%s-\d+\b" % re.escape(prefix))


def claimed_ids(message, prefix="T", claim_re=None):
    """Ticket ids claimed complete in message (clause-level negation, see module doc)."""
    rx = ticket_re(prefix)
    claim_re = claim_re or CLAIM_RE
    seen = []
    for sentence in SENTENCE_SPLIT.split(message or ""):
        parts = CLAUSE_SPLIT.split(sentence)
        clauses = parts[0::2]
        seps = parts[1::2] + [""]
        got = [[] for _ in clauses]
        carry = []
        for i, clause in enumerate(clauses):
            ids = rx.findall(clause)
            neg = bool(NEG_RE.search(clause))
            if neg and not ids and i > 0 and seps[i - 1].strip().lower() == "but":
                got[i - 1] = []
                carry = []
                continue
            if claim_re.search(clause) and not neg:
                got[i] = carry + ids
                carry = []
            elif neg:
                carry = []
            else:
                carry.extend(ids)
        for ids in got:
            for t in ids:
                if t not in seen:
                    seen.append(t)
    return seen


def _split_tiers(v):
    if isinstance(v, str) and v.strip():
        v = [x.strip() for x in v.split(",")]
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str) and re.match(r"^[a-z][a-z0-9_-]*$", x)]
    return []


def work_dir(prof):
    return prof.get("paths", {}).get("work") or "docs/work"


def ticket_file(root, prof, tid):
    return checkouts.ticket_path(root, work_dir(prof), tid)


def session_checkout(data, root, trees):
    """The git toplevel of the input cwd when it is a checkout of this repository, else root."""
    top = checkouts.toplevel(io.s(data.get("cwd")))
    return top if top and (top == root or top in trees) else root


def judged_copy(here, trees, prof, tid):
    """(checkout, path) of the copy of tid to judge (checkouts.latest_copy, the session's checkout
    first), or None when no checkout holds it."""
    return checkouts.latest_copy([here] + [t for t in trees if t != here], work_dir(prof), tid)


def transcript_files(path):
    """The session transcript and its subagents' transcripts, or None when the session's own
    cannot be read."""
    path = io.s(path)
    if not path or not os.path.isfile(path):
        return None
    sub = os.path.join(os.path.splitext(path)[0], "subagents")
    try:
        extra = sorted(os.path.join(sub, n) for n in os.listdir(sub) if n.endswith(".jsonl"))
    except OSError:
        extra = []
    return [path] + [p for p in extra if os.path.isfile(p)]


def _names(value, tid, depth=0):
    """True when a string anywhere in value (a tool_use input) names tid as a whole id."""
    if isinstance(value, str):
        return re.search(r"(?<![A-Za-z0-9])%s(?![0-9])" % re.escape(tid), value) is not None
    if depth > 20:
        return False
    if isinstance(value, dict):
        return any(_names(v, tid, depth + 1) for v in value.values())
    if isinstance(value, list):
        return any(_names(v, tid, depth + 1) for v in value)
    return False


def _tool_use_names(line, tid):
    """True when the JSONL transcript line is an entry whose tool_use input names tid."""
    try:
        entry = json.loads(line.decode("utf-8", "replace"))
    except ValueError:
        return False
    msg = entry.get("message") if isinstance(entry, dict) else None
    content = msg.get("content") if isinstance(msg, dict) else None
    for item in content if isinstance(content, list) else []:
        if isinstance(item, dict) and item.get("type") == "tool_use" and \
                _names(item.get("input"), tid):
            return True
    return False


def _blob_touches(blob, tid):
    needle = tid.encode("ascii", "replace")
    i = blob.find(needle)
    while i != -1:
        start = blob.rfind(b"\n", 0, i) + 1
        end = blob.find(b"\n", i)
        end = len(blob) if end == -1 else end
        line = blob[start:end]
        if b'"tool_use"' in line and _tool_use_names(line, tid):
            return True
        i = blob.find(needle, end)
    return False


def touched_ids(data, ids, roots, start):
    """The ids of `ids` this session touched (module doc, candidates (a)); None when that cannot
    be told, and the caller then judges them all."""
    if not ids:
        return set()
    session = io.s(data.get("session_id"))
    found = {stats.session_ticket(session, r) for r in roots} & set(ids) if session else set()
    files = transcript_files(data.get("transcript_path"))
    if files is None:
        return None
    try:
        if sum(os.path.getsize(f) for f in files) > TOUCH_MAX_BYTES:
            return None
        for f in files:
            left = [t for t in ids if t not in found]
            if not left:
                break
            if time.time() - start > TOUCH_BUDGET:
                return None
            with open(f, "rb") as fh:
                blob = fh.read()
            found.update(t for t in left if _blob_touches(blob, t))
    except OSError:
        return None
    return found


def ticket_tiers(ticket, path=None):
    """verify_tiers from the `list --json` row; a ticket the list does not carry (archived, or
    another owner's) is read from its file's frontmatter."""
    tiers = _split_tiers(ticket.get("verify_tiers"))
    if tiers or not path:
        return tiers
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            head = fh.read(8192)
    except OSError:
        return []
    m = TIERS_LINE.search(head.split("\n---", 1)[0] if head.startswith("---") else "")
    return _split_tiers(m.group(1)) if m else []


def hint(tid, tiers):
    if tiers:
        cmds = " ; then ".join(("verify --%s --ticket %s" if t in STD_TIERS else
                                "verify --tiers %s --ticket %s") % (t, tid) for t in tiers)
    else:
        cmds = "verify --<tier> --ticket %s" % tid
    return "Run %s and fix the failing checks, or state plainly that it is NOT complete." % cmds


def message_of(data):
    msg = data.get("last_assistant_message")
    if isinstance(msg, str) and msg.strip():
        return msg
    return io.last_assistant_text(data.get("transcript_path")) or ""


def gate_setting(prof, key, allowed, default):
    """completionGate.<key> when it is one of `allowed`, else `default`."""
    cfg = prof.get("completionGate") if isinstance(prof, dict) else None
    value = cfg.get(key) if isinstance(cfg, dict) else None
    return value if value in allowed else default


def on_crash(data):
    """completionGate.onCrash for this project: "block" or "allow" (the default, and the answer
    whenever the setting cannot be read)."""
    try:
        if data.get("stop_hook_active") is True:
            return "allow"
        return gate_setting(profile.load(io.project_root(data)), "onCrash", ("allow", "block"), "allow")
    except Exception:
        return "allow"


def decide(data, start):
    if data.get("stop_hook_active") is True:
        return None
    root = io.project_root(data)
    io.set_switch_root(root)
    if io.switch("completion_gate") == "off":
        return None
    cli = io.ticket_state_cli(root)
    if not os.path.isfile(cli):
        return None
    trees = checkouts.worktrees(root)
    here = session_checkout(data, root, trees)
    prof = profile.load(here)

    def ticket_state(checkout, *args, timeout=5.0):
        return io.run([sys.executable, cli] + list(args), cwd=checkout, timeout=timeout,
                      env=dict(os.environ, TICKET_STATE_ROOT=checkout))

    tickets = {}
    # My tickets only, within the time left (at most 8 s). A timeout or failure gives no list (never
    # every owner's tickets): the tickets the reply names are still judged through their files.
    rc, out, _ = ticket_state(here, "list", "--json", "--mine",
                              timeout=min(LIST_TIMEOUT, max(1.0, BUDGET - (time.time() - start))))
    if rc == 0:
        try:
            parsed = json.loads(out)
        except ValueError:
            parsed = []
        for t in parsed if isinstance(parsed, list) else []:
            if isinstance(t, dict) and isinstance(t.get("id"), str):
                tickets[t["id"]] = t
    claim_re = PR_READY_RE if gate_setting(prof, "claims", ("done", "pr-ready"), "done") == "pr-ready" \
        else CLAIM_RE
    claimed = claimed_ids(message_of(data), prof.get("ticketPrefix") or "T", claim_re)
    pending = [tid for tid, t in tickets.items() if t.get("status") == "done-pending"]
    if pending:
        touched = touched_ids(data, [t for t in pending if t not in claimed], {here, root, *trees}, start)
        if touched is not None:
            pending = [t for t in pending if t in claimed or t in touched]
    copies = {}
    for tid in pending + [t for t in claimed if t not in pending]:
        copies[tid] = judged_copy(here, trees, prof, tid)
    msg_only = [tid for tid in claimed if tid not in pending and (tid in tickets or copies[tid])]
    if not pending and not msg_only:
        return None

    blocks = []
    for tid, kind in [(t, "pending") for t in pending] + [(t, "msg") for t in msg_only]:
        checkout, path = copies[tid] or (here, None)
        row = tickets.get(tid, {}) if checkout == here else {}
        tiers = ticket_tiers(row, path)
        where = "" if checkout == here else " (judged the copy in %s, the one last written)" % checkout
        left = BUDGET - (time.time() - start)
        if left < 2:
            if kind == "pending":
                blocks.append("%s: verification state unknown (time budget used up)%s. %s"
                              % (tid, where, hint(tid, tiers)))
            continue
        rc, out, err = ticket_state(checkout, "done-check", tid, timeout=min(10.0, left))
        if rc == 0:
            continue
        if rc == 1:
            reasons = [l.strip().lstrip("-").strip() for l in (out or err).splitlines() if l.strip()]
            text = io.clean("; ".join(reasons[:8]) or "done-check failed", 700)
            blocks.append("%s cannot be reported complete%s: %s. %s" % (tid, where, text, hint(tid, tiers)))
        elif kind == "pending":
            state = "timeout" if rc is None else "exit %d" % rc
            blocks.append("%s: verification state unknown (done-check %s)%s. %s"
                          % (tid, state, where, hint(tid, tiers)))
    if not blocks:
        return None
    return "harness completion-gate: " + "\n".join(blocks)


def main():
    start = time.time()
    _, data = io.read_input()
    if data is None:
        return
    try:
        reason = decide(data, start)
    except Exception as exc:
        if on_crash(data) != "block":
            raise                    # errors.guarded logs it and allows the stop (fail open)
        errors.record("completion-gate", exc, decision="block")
        io.block("harness completion-gate crashed (logged), and this project's profile sets "
                 "completionGate.onCrash \"block\": the completion claim cannot be checked. Do not "
                 "report the work complete; run the ticket's verify and `ticket-state done-check <id>` "
                 "by hand, or say plainly that it is NOT verified. Run /harness:report to file it.")
        return
    if reason:
        io.block(reason)
        stats.record("hook_decision", hook="completion-gate", rule="done-claim", decision="block")
    stats.observe_stop(data)        # stats only: main-session cost, hook faults; never raises


if __name__ == "__main__":
    errors.guarded("completion-gate", main, fail="open")
    sys.exit(0)
