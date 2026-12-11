"""Local usage stats for the harness: an allowlisted event log, a summary, and the transport
helpers that bin/harness-report and dev/bin/harness-stats-admin (source repo) share.

    from harness_lib import stats
    stats.record("hook_decision", hook="guard-bash", rule="merge-main", decision="ask")
    stats.record("verify_run", tier="app", result="PASSED", seconds=41)
    stats.observe_stop(stop_hook_input)     # session_cost (main session), ticket_cost, hook_fault
    stats.record_timing("guard-bash", 42)   # per-hook timings (errors.guarded calls it)
    stats.summarize(since, until)                            # the 10 starter metrics

Where: <errors.data_dir()>/stats/events-YYYY-MM.jsonl (UTC month). One line per event:
{"at": "<UTC ISO>", "kind": "<kind>", "project": "<profile project, else the main repo's folder
name (worktrees fold in), else other>", ...}. Per-hook timings are bucket counts in
<stats>/hook-timings.json, not events.

Privacy rule: only the kinds and fields in KINDS are written, and every field has its own
validator: an enum (decision, result, event, mode, scope, switch, value, source), a registry
(hook, component), or a tight pattern (rule, tier, agent_type, model, error, version, reason,
session, ticket). Numbers are bounded (usd, usd_delta, seconds, token counts). An unknown kind is not recorded, an unknown field is dropped, and a required field that
is missing or invalid drops the whole event. The project name is capped at 32 characters and
becomes "unknown" when it looks like a secret. Lines read back from the log go through the same
validators, so a line written under older, looser rules is never summarized or sent. Callers
cannot set "at" or "project". Pass one verify_run per tier ("app,db" is not a value).

Switch "stats" (on by default, hookio.DEFAULT_SWITCHES falls back to "on"): "off" records
nothing. record() never raises; a failure goes to errors.jsonl (component "stats").
"""

import base64
import datetime
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import shutil
import subprocess

from harness_lib import errors, ghrest, sandbox, hookio, profile

# --------------------------------------------------------------------------------------------
# Registries and validators (one place; tests pin them against the callers)
# --------------------------------------------------------------------------------------------

HOOKS = ("guard-bash", "guard-files", "detect-secrets", "egress-guard", "prompt-secrets",
         "completion-gate", "subagent-stop", "session-start")
TOOLS = ("brain-ids", "brain-lint", "docs-check", "docs-lint", "harness-bootstrap", "harness-check", "harness-doctor",
         "harness-env", "harness-eval", "harness-gh", "harness-guardrails", "harness-init",
         "harness-learn", "harness-propose", "harness-report", "harness-setup",
         "harness-stats-admin", "harness-statusline", "instructions-check", "md-location-check",
         "harness-worktrees", "secret-scan", "ticket-state", "verify")
COMPONENTS = HOOKS + TOOLS + ("stats",)
DECISIONS = ("ask", "deny", "block", "none-uncertain")
BUILTIN_TIERS = ("harness", "app", "db")
RESULTS = ("PASSED", "FAILED", "INCOMPLETE")
TICKET_EVENTS = ("created", "mode", "retry", "escalate", "done", "reopened",
                 "done_check_fail", "reproduced", "grilled")
MODES = tuple(profile.MODES)
SCOPES = ("project", "shared")
LESSON_EVENTS = ("added", "search_hit")
SWITCHES = tuple(sorted(hookio.DEFAULT_SWITCHES))
SWITCH_VALUES = tuple(hookio.SWITCH_LEVELS)
SOURCES = ("panel", "file")
MODEL_FAMILIES = ("opus", "sonnet", "haiku", "fable", "mythos", "inherit")

TIER_RE = re.compile(r"^[a-z][a-z0-9_-]{0,23}$")
AGENT_RE = re.compile(r"^[a-z][a-z0-9:_-]{0,40}$")
RULE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,40}$")
# A leading "_" is a private class (hooks/_guard_bash.py _PatternTimeout): before 0.3.1 it was
# refused here, so crash_lines() and the hook_crash event dropped every such crash.
ERROR_RE = re.compile(r"^_?[A-Z][A-Za-z]{0,40}(Error|Exception|Exit|Interrupt|Warning)?$")
COMPONENT_SUFFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
REASON_RE = re.compile(r"^[a-z_]{1,24}$")
SESSION_RE = re.compile(r"^[0-9a-f]{12}$")
# Privacy: a ticket id (T-123) is never written to the event log or a report. ticket_cost carries
# ticket_key(): the first 12 hex of HMAC-SHA256 under a random per-install salt, so it cannot be
# reversed by hashing T-1, T-2, ... (an unsalted hash of a short id could). It is stable for one
# developer, which is all the per-ticket sums need; the same ticket on two laptops counts twice.
TICKET_KEY_RE = re.compile(r"^[0-9a-f]{12}$")
# A raw ticket id, accepted only for the local session marker (never logged or sent).
TICKET_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,15}-\d{1,20}$")
MODEL_RE = re.compile(r"^claude-(opus|sonnet|haiku|fable|mythos)(-[a-z0-9]{1,8}){0,4}(\[1m\])?$")
PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
WEEK_RE = re.compile(r"^\d{4}-W\d{2}$")
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
WHERE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,40}:\d{1,6}$")

SECRET_PREFIX_RE = re.compile(
    r"^(sk|rk|pk)[_-]|^(ghp|gho|ghs|ghu|ghr)_|^github_pat_|^xox[abposr]-|^(AKIA|ASIA)|^AIza|"
    r"^eyJ|^whsec_|^re_[A-Za-z0-9]|^SG\.|^npg_|^ATTA", re.I)


def _digit_run(text):
    runs = re.findall(r"\d+", text)
    return max((len(r) for r in runs), default=0)


def _entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_secret(text):
    """True for a token that could be a key, a token or an id: a known secret prefix, a run of 6+
    digits, or 16+ characters of mixed letters and digits (3+ digits) with high entropy."""
    if not isinstance(text, str):
        return True
    if SECRET_PREFIX_RE.search(text) or _digit_run(text) >= 6:
        return True
    digits = sum(ch.isdigit() for ch in text)
    letters = sum(ch.isalpha() for ch in text)
    return len(text) >= 16 and digits >= 3 and letters >= 3 and _entropy(text) >= 3.5


def _enum(*values):
    def check(v):
        return v if isinstance(v, str) and v in values else None
    return check


def _pattern(rx, max_digit_run=5, lower=False, secretish=True):
    def check(v):
        if not isinstance(v, str):
            return None
        if lower:
            v = v.lower()
        if not rx.match(v) or _digit_run(v) > max_digit_run:
            return None
        if secretish and looks_secret(v):
            return None
        return v
    return check


def v_bool(v):
    return v if isinstance(v, bool) else None


def v_seconds(v):
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return v if 0 <= v <= 10 ** 7 else None


def v_usd(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    if not math.isfinite(v) or v < 0 or v > 10 ** 6:
        return None
    return round(v, 4)


def v_count(v):
    """A token count: a whole number 0..1e10 (bools refused)."""
    if isinstance(v, bool) or not isinstance(v, int):
        return None
    return v if 0 <= v <= 10 ** 10 else None


def v_tier(v, declared=None):
    """A built-in tier, or one of the profile's declared tiers (declared=None: shape only)."""
    if not isinstance(v, str) or not TIER_RE.match(v):
        return None
    if v in BUILTIN_TIERS or declared is None or v in declared:
        return v
    return None


def v_component(v):
    """A known component, or "<known>:<suffix>" (guard-bash:hardStops, harness-report:encrypt)."""
    if not isinstance(v, str):
        return None
    base, sep, suffix = v.partition(":")
    if base not in COMPONENTS:
        return None
    if sep and not COMPONENT_SUFFIX_RE.match(suffix):
        return None
    return v


def v_model(v):
    if not isinstance(v, str):
        return None
    v = v.lower()
    return v if v in MODEL_FAMILIES or MODEL_RE.match(v) else None


v_hook = _enum(*HOOKS)
v_decision = _enum(*DECISIONS)
v_result = _enum(*RESULTS)
v_ticket_event = _enum(*TICKET_EVENTS)
v_mode = _enum(*MODES)
v_scope = _enum(*SCOPES)
v_lesson_event = _enum(*LESSON_EVENTS)
v_switch = _enum(*SWITCHES)
v_switch_value = _enum(*SWITCH_VALUES)
v_source = _enum(*SOURCES)
v_rule = _pattern(RULE_RE)
BASES = ("main",)
FAULTS = ("timeout", "exit")
v_basis = _enum(*BASES)
v_fault = _enum(*FAULTS)
v_event = _enum(*errors.HOOK_EVENTS)


def rule_token(text, fallback):
    """A hook_decision rule token from a profile id (hard stops and protected paths may have ids
    up to 60 characters): lowercase, every character outside [a-z0-9_-] becomes '-', '-' stripped
    from both ends, "r-" in front when it does not start with a letter, cut to 41 (RULE_RE).
    `fallback` (a fixed token) when nothing usable is left or v_rule still refuses it."""
    t = re.sub(r"[^a-z0-9_-]", "-", str(text or "").lower()).strip("-")
    if t and not t[0].isalpha():
        t = "r-" + t
    t = t[:41].rstrip("-")
    return v_rule(t) or fallback
v_agent = _pattern(AGENT_RE, max_digit_run=3, lower=True)
v_error = _pattern(ERROR_RE, secretish=False)
v_reason = _pattern(REASON_RE, secretish=False)
v_version = _pattern(VERSION_RE, max_digit_run=4, secretish=False)
v_session = _pattern(SESSION_RE, max_digit_run=12, secretish=False)
v_ticket = _pattern(TICKET_KEY_RE, max_digit_run=12, secretish=False)
v_kind = None  # set below KINDS


def v_project(v):
    if not isinstance(v, str) or not PROJECT_RE.match(v) or looks_secret(v):
        return None
    return v


# kind -> {field: (validator, required)}
KINDS = {
    # outdated: the caller's flag (against the profile's minVersion); summarize ignores it since
    # 0.3.1 and compares version with latest, the newest release in the marketplace clone when the
    # session started (record() fills latest and cc_version, the Claude Code version).
    "session_start": {"version": (v_version, True), "outdated": (v_bool, True),
                      "latest": (v_version, False), "cc_version": (v_version, False)},
    "hook_decision": {"hook": (v_hook, True), "rule": (v_rule, True),
                      "decision": (v_decision, True)},
    "hook_crash": {"component": (v_component, True), "error": (v_error, True)},
    "switch_change": {"switch": (v_switch, True), "value": (v_switch_value, True),
                      "source": (v_source, True)},
    "verify_run": {"tier": (v_tier, True), "result": (v_result, True),
                   "seconds": (v_seconds, True)},
    "ticket_event": {"event": (v_ticket_event, True), "mode": (v_mode, True),
                     "reason": (v_reason, False)},
    # agent_run numbers come from the subagent's own transcript (subagent-stop): wall seconds from
    # its first to last timestamp, the token counts of its API calls and their list-price USD
    # (each call priced on its own, so a long-prompt tier applies per call). usd_partial true: a
    # call that used tokens had no known price, so the run has no usd and no role cost. No text
    # is kept.
    "agent_run": {"agent_type": (v_agent, True), "model": (v_model, False),
                  "seconds": (v_seconds, False), "in_tokens": (v_count, False),
                  "out_tokens": (v_count, False), "cache_read_tokens": (v_count, False),
                  "cache_write_tokens": (v_count, False), "usd": (v_usd, False),
                  "usd_partial": (v_bool, False)},
    "lesson": {"event": (v_lesson_event, True), "scope": (v_scope, True)},
    # basis "main" (0.3.1): the main session's own API calls, read from its transcript at Stop
    # (observe_stop); no basis: the status line's running total (before 0.3.1; it includes the
    # subagents, and the status line does not run in the VS Code chat).
    "session_cost": {"usd": (v_usd, True), "session": (v_session, True),
                     "basis": (v_basis, False)},
    # A harness hook Claude Code cut off (timeout) or that exited non-zero (exit), read from the
    # transcript's hook entries at Stop. Only the hook's name; never its command or output.
    "hook_fault": {"hook": (v_hook, True), "fault": (v_fault, True), "event": (v_event, False)},
    # Cost the status line saw while a ticket was active, as an increase (not a running total).
    "ticket_cost": {"mode": (v_mode, True), "usd_delta": (v_usd, True), "ticket": (v_ticket, True)},
}
v_kind = _enum(*KINDS)

_BUSY = []  # re-entrancy guard: a failing record() that logs to errors must not record again


def stats_dir():
    d = os.path.join(errors.data_dir(), "stats")
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
    except OSError:
        pass
    return d


def short_hash(text, n=12):
    """First n hex characters of sha256(text): use it for a session id, never the raw id."""
    return hashlib.sha256(str(text).encode("utf-8", "replace")).hexdigest()[:n]


def clean_event(kind, fields, tiers=None):
    """The allowlisted fields of an event, or None when the event must not be written.
    tiers: the profile's declared verify tiers (None: any tier of the right shape)."""
    if not isinstance(kind, str) or not isinstance(fields, dict):
        return None
    spec = KINDS.get(kind)
    if spec is None:
        return None
    out = {}
    for name, (check, required) in spec.items():
        value = None
        if name in fields:
            value = v_tier(fields[name], tiers) if check is v_tier else check(fields[name])
        if value is None:
            if required:
                return None
            continue
        out[name] = value
    return out


def declared_tiers(root=None):
    try:
        tiers = profile.load(root or hookio.project_root()).get("verify", {}).get("tiers") or {}
        return set(t for t in tiers if isinstance(t, str)) | set(BUILTIN_TIERS)
    except Exception:
        return set(BUILTIN_TIERS)


_REPO_NAMES = {}     # realpath -> main repo folder name or None, per process


def _common_dir(gitdir):
    """The common git dir of a git dir: its `commondir` link (a linked worktree's points at the
    main .git), else the git dir itself. The same rule `git rev-parse --git-common-dir` uses."""
    try:
        with open(os.path.join(gitdir, "commondir"), encoding="utf-8") as fh:
            rel = fh.read(4096).strip()
    except OSError:
        return gitdir
    return os.path.normpath(os.path.join(gitdir, rel)) if rel else gitdir


def repo_name(root):
    """The main repo's folder name for a folder in a repo or in any of its linked worktrees (so
    `../app-wt/feature` folds into `app`), else None. Reads the .git links git itself follows
    (.git dir, or a .git file's "gitdir:" and that dir's commondir), no subprocess."""
    try:
        key = os.path.realpath(root)
    except Exception:
        return None
    if key in _REPO_NAMES:
        return _REPO_NAMES[key]
    name, d = None, key
    for _ in range(64):
        dot = os.path.join(d, ".git")
        gitdir = None
        if os.path.isdir(dot):
            gitdir = dot
        elif os.path.isfile(dot):
            try:
                with open(dot, encoding="utf-8") as fh:
                    first = fh.read(4096).strip()
            except OSError:
                first = ""
            if first.startswith("gitdir:"):
                gitdir = os.path.normpath(os.path.join(d, first[7:].strip()))
        if gitdir:
            common = _common_dir(gitdir)
            base = os.path.basename(common)
            if base == ".git":
                name = os.path.basename(os.path.dirname(common))
            elif base.endswith(".git") and len(base) > 4:     # a bare repo's worktree
                name = base[:-4]
            else:                                               # a submodule: its own folder
                name = os.path.basename(d)
            break
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    _REPO_NAMES[key] = name
    return name


def project_name(root=None):
    """The profile's "project", else the main repo's folder name (repo_name: a worktree folds
    into its repo), else "other" (a folder outside any repo): [A-Za-z0-9_.-], at most 32
    characters; "unknown" when nothing is left or it looks like a secret."""
    name = ""
    try:
        root = root or hookio.project_root()
        name = str(profile.load(root).get("project") or "") or repo_name(root) or "other"
    except Exception:
        name = ""
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", name).strip("-.")[:32].strip("-.")
    return v_project(name) or "unknown"


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


NO_STATS_ENV = "HARNESS_NO_STATS"


def enabled(root=None):
    """False when the stats switch is off, or when HARNESS_NO_STATS=1 is set for this process
    (probe runs, scripted checks and demos then leave the developer's counts alone)."""
    if os.environ.get(NO_STATS_ENV) == "1":
        return False
    if root and not hookio._ROOT_OVERRIDE:
        hookio.set_switch_root(root)
    return hookio.switch("stats") != "off"


def record(kind, root=None, **fields):
    """Append one allowlisted event. Never raises. root: the project root (default: the hook's
    switch root, else hookio.project_root())."""
    if _BUSY:
        return False
    _BUSY.append(1)
    try:
        if not enabled(root):
            return False
        where = root or (hookio._ROOT_OVERRIDE[0] if hookio._ROOT_OVERRIDE else None)
        tiers = declared_tiers(where) if kind == "verify_run" else None
        if kind == "session_start":
            fields = dict(fields)
            fields.setdefault("cc_version", errors.cc_version())
            fields.setdefault("latest", newest_release())
        clean = clean_event(kind, fields, tiers)
        if clean is None:
            return False
        now = _now()
        line = {"at": _iso(now), "kind": kind, "project": project_name(where)}
        line.update(clean)
        path = os.path.join(stats_dir(), "events-%s.jsonl" % now.strftime("%Y-%m"))
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, (json.dumps(line, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except Exception as exc:
        try:
            errors.record("stats", exc)
        except Exception:
            pass
        return False
    finally:
        _BUSY.pop()


# --------------------------------------------------------------------------------------------
# Cost per ticket and per role
# --------------------------------------------------------------------------------------------

# USD per million tokens: (base input, 5-minute cache write, cache read, output). First-party list
# prices from https://platform.claude.com/docs/en/about-claude/pricing (read 2026-12-08). Keys are
# exact family + version after a date suffix and "[1m]" are cut: a model not listed here gets no
# dollar figure, only its token counts. A 1-hour cache write costs 2x the base input on every
# model and tier (same page), so it is derived (CACHE_1H_FACTOR), not listed.
CACHE_1H_FACTOR = 2.0
PRICES = {
    "claude-opus-5-5": (4.0, 5.0, 0.20, 20.0),
    "claude-opus-5": (5.0, 6.25, 0.50, 25.0),
    "claude-opus-4-8": (5.0, 6.25, 0.50, 25.0),
    "claude-opus-4-7": (5.0, 6.25, 0.50, 25.0),
    "claude-opus-4-6": (5.0, 6.25, 0.50, 25.0),
    "claude-opus-4-5": (5.0, 6.25, 0.50, 25.0),
    "claude-sonnet-5-5": (2.0, 2.50, 0.10, 10.0),
    "claude-sonnet-5": (2.0, 2.50, 0.20, 10.0),
    "claude-sonnet-4-6": (3.0, 3.75, 0.30, 15.0),
    "claude-haiku-5-5": (0.10, 0.125, 0.01, 0.50),
    "claude-haiku-4-5": (1.0, 1.25, 0.10, 5.0),
    "claude-fable-5-2": (8.0, 10.0, 0.20, 40.0),
    "claude-fable-5-1": (10.0, 12.5, 0.25, 50.0),
    "claude-fable-5": (10.0, 12.5, 1.0, 50.0),
    "claude-mythos-5-2": (8.0, 10.0, 0.20, 40.0),
    "claude-mythos-5-1": (10.0, 12.5, 0.25, 50.0),
    "claude-mythos-5": (10.0, 12.5, 1.0, 50.0),
}

# Models priced by prompt length: {key: (threshold, rates)}. A request whose prompt (input + cache
# read + cache write tokens of that one request) is over `threshold` pays `rates` (same order as
# PRICES) for all its tokens; at or under it, PRICES. Each request is priced on its own. Same
# source and date as PRICES; the other models charge one rate across their whole context window.
LONG_PROMPT_PRICES = {
    "claude-haiku-5-5": (100000, (0.50, 0.625, 0.05, 2.50)),
}


def price_key(model):
    """The PRICES key for a model id ("claude-sonnet-5-5-20261001[1m]" -> "claude-sonnet-5-5"),
    or None when the model is not priced."""
    if not isinstance(model, str):
        return None
    m = re.sub(r"\[1m\]$", "", model.lower())
    m = re.sub(r"-\d{8}$", "", m)
    return m if m in PRICES else None


def num_or_0(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else 0


def rates(key, prompt_tokens=None):
    """The PRICES row for a key, or its LONG_PROMPT_PRICES row when prompt_tokens (one request's
    input + cache read + cache write) is over that model's threshold."""
    long_tier = LONG_PROMPT_PRICES.get(key)
    if long_tier and num_or_0(prompt_tokens) > long_tier[0]:
        return long_tier[1]
    return PRICES[key]


def _usd(model, in_tokens, out_tokens, cache_read_tokens, cache_write_tokens, prompt_tokens,
         write_1h_tokens=0):
    """Unrounded USD; write_1h_tokens is the part of cache_write_tokens written to the 1-hour
    cache (the rest is the 5-minute rate)."""
    key = price_key(model)
    if key is None:
        return None
    p_in, p_write, p_read, p_out = rates(key, prompt_tokens)
    writes = num_or_0(cache_write_tokens)
    w1h = min(num_or_0(write_1h_tokens), writes)
    return (num_or_0(in_tokens) * p_in + (writes - w1h) * p_write + w1h * p_in * CACHE_1H_FACTOR
            + num_or_0(cache_read_tokens) * p_read + num_or_0(out_tokens) * p_out) / 1e6


def estimate_usd(model, in_tokens=0, out_tokens=0, cache_read_tokens=0, cache_write_tokens=0,
                 prompt_tokens=None):
    """List-price USD for token counts of one model (4 decimals); None when it is not priced.
    prompt_tokens is the prompt size of the single request these counts belong to and picks a
    long-prompt tier; without it (sums over many requests) the base rate is used, as a sum says
    nothing about the size of each request."""
    total = _usd(model, in_tokens, out_tokens, cache_read_tokens, cache_write_tokens, prompt_tokens)
    return None if total is None else round(total, 4)


def request_usd(model, usage):
    """List-price USD of one API request from its usage dict, unrounded (the long-prompt tier, if
    the model has one, chosen by this request's own prompt size; 1-hour cache writes from
    usage.cache_creation.ephemeral_1h_input_tokens at their own rate); None when not priced."""
    t_in = num_or_0(usage.get("input_tokens"))
    t_read = num_or_0(usage.get("cache_read_input_tokens"))
    t_write = num_or_0(usage.get("cache_creation_input_tokens"))
    split = usage.get("cache_creation")
    w1h = num_or_0(split.get("ephemeral_1h_input_tokens")) if isinstance(split, dict) else 0
    return _usd(model, t_in, num_or_0(usage.get("output_tokens")), t_read, t_write,
                t_in + t_read + t_write, w1h)


def transcript_usage(path, max_bytes=32 * 1024 * 1024):
    """{model, seconds, in_tokens, out_tokens, cache_read_tokens, cache_write_tokens, usd} from a
    subagent's JSONL transcript (only the keys that were found). Reads numbers and the model id
    only, never text; the last `max_bytes` at most. Usage is counted once per message id (one
    reply split into several entries repeats the same usage). usd sums each request priced on its
    own with that message's model (request_usd), so a request over a long-prompt threshold pays
    that tier; it is left out when no request had a priced model. A request that used tokens on a
    model with no price makes the sum partial: then usd_partial is True and usd is left out (a
    request with no tokens, and a "<synthetic>" message, which Claude Code writes itself and no
    API call bills, are ignored). Never raises."""
    out = {}
    try:
        if not isinstance(path, str) or not path or not os.path.isfile(path):
            return out
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            blob = fh.read().decode("utf-8", errors="replace")
        first = last = None
        seen = set()
        tokens = {"in_tokens": 0, "out_tokens": 0, "cache_read_tokens": 0, "cache_write_tokens": 0}
        model = None
        usd, priced, unpriced = 0.0, False, False
        for ln in blob.splitlines():
            ln = ln.strip()
            if not ln.startswith("{"):
                continue
            try:
                entry = json.loads(ln)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            ts = entry.get("timestamp")
            if isinstance(ts, str):
                try:
                    dt = _to_dt(ts)
                    first = dt if first is None or dt < first else first
                    last = dt if last is None or dt > last else last
                except Exception:
                    pass
            msg = entry.get("message")
            if entry.get("type") != "assistant" or not isinstance(msg, dict):
                continue
            if v_model(msg.get("model")):
                model = v_model(msg.get("model"))
            usage = msg.get("usage")
            mid = msg.get("id") if isinstance(msg.get("id"), str) else None
            if not isinstance(usage, dict) or (mid and mid in seen):
                continue
            seen.add(mid or len(seen))
            tokens["in_tokens"] += num_or_0(usage.get("input_tokens"))
            tokens["out_tokens"] += num_or_0(usage.get("output_tokens"))
            tokens["cache_read_tokens"] += num_or_0(usage.get("cache_read_input_tokens"))
            tokens["cache_write_tokens"] += num_or_0(usage.get("cache_creation_input_tokens"))
            cost = request_usd(msg.get("model"), usage)
            if cost is not None:
                usd += cost
                priced = True
            elif msg.get("model") != "<synthetic>" and any(
                    num_or_0(usage.get(k)) for k in ("input_tokens", "output_tokens",
                                                     "cache_read_input_tokens",
                                                     "cache_creation_input_tokens")):
                unpriced = True             # tokens on a model with no price: a partial sum
        if model:
            out["model"] = model
        if first is not None and last is not None:
            out["seconds"] = int((last - first).total_seconds())
        if seen:
            out.update({k: int(v) for k, v in tokens.items()})
        if unpriced:
            out["usd_partial"] = True
        elif priced:
            out["usd"] = round(usd, 4)
    except Exception:
        return {}
    return out


def _salt():
    """The per-install salt for ticket_key (32 random bytes, created once, mode 0600)."""
    path = os.path.join(stats_dir(), "ticket-salt")
    try:
        with open(path, encoding="ascii") as fh:
            text = fh.read().strip()
        if re.match(r"^[0-9a-f]{64}$", text):
            return bytes.fromhex(text)
    except OSError:
        pass
    salt = secrets.token_bytes(32)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, salt.hex().encode("ascii"))
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)          # first writer wins; a racing second one reads its salt
    except OSError:
        pass
    os.unlink(tmp)
    with open(path, encoding="ascii") as fh:
        return bytes.fromhex(fh.read().strip())


def ticket_key(ticket_id, root=None):
    """The salted 12-hex key of a ticket (see TICKET_KEY_RE for why it is salted); the project
    name is part of it so T-1 of two projects stays apart. None for a bad id."""
    if not isinstance(ticket_id, str) or not TICKET_ID_RE.match(ticket_id):
        return None
    msg = ("%s|%s" % (project_name(root), ticket_id)).encode("utf-8")
    return hmac.new(_salt(), msg, hashlib.sha256).hexdigest()[:12]


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path, data):
    tmp = "%s.%d.tmp" % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(data, sort_keys=True).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)


class _Lock:
    """An exclusive flock on <path>.lock, tried for up to `wait` seconds; .ok is False when it was
    not got (the caller then skips this round: a status line must not wait)."""

    def __init__(self, path, wait=0.2):
        self.path, self.wait, self.fd, self.ok = path + ".lock", wait, None, False

    def __enter__(self):
        try:
            import fcntl
            import time
            self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600)
            end = time.time() + self.wait
            while True:
                try:
                    fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.ok = True
                    break
                except OSError:
                    if time.time() >= end:
                        break
                    time.sleep(0.01)
        except Exception:
            self.ok = False
        return self

    def __exit__(self, *exc):
        if self.fd is not None:
            try:
                os.close(self.fd)       # closing the descriptor releases the flock
            except OSError:
                pass
        return False


SESSION_TICKET_FILE = "session-ticket.json"
MARKER_DAYS = 3


def note_session_ticket(root, ticket_id, session_id=None):
    """Mark `ticket_id` as the ticket this Claude Code session works on (ticket-state calls it on
    create and set; the status line prefers it over "newest open ticket that is mine"). The
    session comes from env CLAUDE_CODE_SESSION_ID (Claude Code sets it for Bash commands) and is
    stored hashed. The raw ticket id stays in this local file in the plugin data folder, never in
    the event log or a report. Switch `stats` "off": nothing is written. Never raises; False when
    nothing was written."""
    try:
        session_id = session_id or os.environ.get("CLAUDE_CODE_SESSION_ID", "")
        if not session_id or not isinstance(ticket_id, str) or not TICKET_ID_RE.match(ticket_id):
            return False
        if not enabled(root):
            return False
        path = os.path.join(errors.data_dir(), SESSION_TICKET_FILE)
        now = _now().timestamp()
        with _Lock(path) as lock:
            if not lock.ok:
                return False
            data = _read_json(path)
            data = {k: v for k, v in data.items() if isinstance(v, dict)
                    and isinstance(v.get("at"), (int, float))
                    and now - v["at"] < MARKER_DAYS * 86400}
            data[short_hash(session_id)] = {"ticket": ticket_id, "at": now,
                                            "root": os.path.realpath(root or hookio.project_root())}
            if len(data) > 500:
                data = dict(sorted(data.items(), key=lambda kv: -kv[1]["at"])[:500])
            _write_json(path, data)
        return True
    except Exception as exc:
        try:
            errors.record("stats", exc)
        except Exception:
            pass
        return False


def session_ticket(session_id, root):
    """The ticket id the session marked for this root (note_session_ticket), else None."""
    try:
        if not isinstance(session_id, str) or not session_id:
            return None
        entry = _read_json(os.path.join(errors.data_dir(), SESSION_TICKET_FILE)).get(
            short_hash(session_id))
        if not isinstance(entry, dict) or entry.get("root") != os.path.realpath(root):
            return None
        if not isinstance(entry.get("at"), (int, float)) or \
                _now().timestamp() - entry["at"] >= MARKER_DAYS * 86400:
            return None
        tid = entry.get("ticket")
        return tid if isinstance(tid, str) and TICKET_ID_RE.match(tid) else None
    except Exception:
        return None


TICKET_COST_FILE = "ticket-cost.json"
STALE_FLUSH_SECONDS = 3600


def _flush(st, root):
    """Write the session state's pending delta as one ticket_cost event, then clear it."""
    pending = st.get("pending")
    if isinstance(pending, (int, float)) and pending > 0 and st.get("ticket") and st.get("mode"):
        record("ticket_cost", root=root, mode=st["mode"], usd_delta=float(pending),
               ticket=st["ticket"])
    st["pending"] = 0.0
    st["flushed"] = _now().timestamp()


def _ticket_usd(tickets, key):
    t = tickets.get(key) if key else None
    usd = t.get("usd") if isinstance(t, dict) else None
    return float(usd) if isinstance(usd, (int, float)) and not isinstance(usd, bool) else None


def track_ticket_cost(session_id, usd_total, ticket_id, mode, root=None, **_ignored):
    """The status line's view: this ticket's cost so far on this machine (all sessions), or None.
    Since 0.3.1 it writes nothing: the Stop hook is the only writer (observe_stop calls
    attribute_ticket_cost with the main session's own cost), so two sources with different
    running totals can never feed one session. Switch `stats` "off": None. Never raises."""
    try:
        if not ticket_id or not enabled(root):
            return None
        key = ticket_key(ticket_id, root)
        data = _read_json(os.path.join(stats_dir(), TICKET_COST_FILE))
        tickets = data.get("tickets") if isinstance(data.get("tickets"), dict) else {}
        return _ticket_usd(tickets, key)
    except Exception:
        return None


def attribute_ticket_cost(session_id, usd_total, ticket_id, mode, root=None, min_seconds=300,
                          min_delta=0.05):
    """Attribute the session's cost increase since the last call to the active ticket, and return
    that ticket's cost so far on this machine (all sessions), or None.

    usd_total is the session's running cost (since 0.3.1 the main session's own cost from its
    transcript, observe_stop; before, the status line's cost.total_cost_usd). The increase since the last value
    seen for this session goes to ticket_id: added at once to the local per-ticket total (what the
    status line shows) and to a pending amount, written as ticket_cost{mode, usd_delta, ticket}
    when it is at least min_delta and min_seconds have passed since the last write, when the
    session moves to another ticket or mode (flushed to the old one first), or when a session has
    been quiet for an hour (flushed by the next call from any session). A total lower than the
    last one (a restarted process) counts from 0. No ticket (None): the increase is not
    attributed. A new session counts from 0, so cost spent before the first call goes to the
    ticket active then. Limit: a session that switches tickets between two calls credits
    the new one. State: <data>/stats/ticket-cost.json (keys and numbers only). Switch `stats`
    "off": nothing is read or written (None), so no local cost file appears. Never raises."""
    try:
        if not isinstance(usd_total, (int, float)) or isinstance(usd_total, bool) or \
                not math.isfinite(usd_total) or usd_total < 0 or \
                not isinstance(session_id, str) or not session_id:
            return None
        if not enabled(root):
            return None
        key = ticket_key(ticket_id, root) if ticket_id else None
        mode = mode if mode in MODES else "lean"
        path = os.path.join(stats_dir(), TICKET_COST_FILE)
        now = _now().timestamp()
        with _Lock(path) as lock:
            data = _read_json(path)
            tickets = data.get("tickets") if isinstance(data.get("tickets"), dict) else {}
            sessions = data.get("sessions") if isinstance(data.get("sessions"), dict) else {}
            if not lock.ok:         # nothing is lost: "last" is not moved, the next call counts it
                return _ticket_usd(tickets, key)
            sess = short_hash(session_id)
            st = sessions.get(sess) if isinstance(sessions.get(sess), dict) else {}
            last = st.get("last") if isinstance(st.get("last"), (int, float)) else 0.0
            delta = float(usd_total) - last if usd_total >= last else float(usd_total)
            if st.get("ticket") and (st.get("ticket") != key or st.get("mode") != mode):
                _flush(st, root)
            if key:
                st.update(ticket=key, mode=mode)
                if delta > 0:
                    st["pending"] = float(st.get("pending") or 0.0) + delta
                    t = tickets.get(key) if isinstance(tickets.get(key), dict) else {}
                    t["usd"] = round(float(t.get("usd") or 0.0) + delta, 6)
                    t["seen"] = now
                    tickets[key] = t
                flushed = st.get("flushed") if isinstance(st.get("flushed"), (int, float)) else 0.0
                if float(st.get("pending") or 0.0) >= min_delta and now - flushed >= min_seconds:
                    _flush(st, root)
            else:
                st.pop("ticket", None)
                st.pop("mode", None)
                st["pending"] = 0.0
            st["last"], st["seen"] = float(usd_total), now
            sessions[sess] = st
            for name, other in list(sessions.items()):
                if not isinstance(other, dict) or not isinstance(other.get("seen"), (int, float)):
                    sessions.pop(name, None)
                elif name != sess and now - other["seen"] >= STALE_FLUSH_SECONDS and \
                        float(other.get("pending") or 0.0) > 0:
                    _flush(other, root)
                elif now - other["seen"] >= 3 * 86400:
                    sessions.pop(name, None)
            tickets = {k: v for k, v in tickets.items() if isinstance(v, dict)
                       and isinstance(v.get("seen"), (int, float)) and now - v["seen"] < 90 * 86400}
            if len(tickets) > 500:
                tickets = dict(sorted(tickets.items(), key=lambda kv: -kv[1]["seen"])[:500])
            _write_json(path, {"sessions": sessions, "tickets": tickets})
            return _ticket_usd(tickets, key)
    except Exception as exc:
        try:
            errors.record("stats", exc)
        except Exception:
            pass
        return None


# --------------------------------------------------------------------------------------------
# Per-hook timings, the main session's cost at Stop, hook faults, the newest release (0.3.1)
# --------------------------------------------------------------------------------------------

TIMING_FILE = "hook-timings.json"
# Upper bounds in ms; a run over the last bound goes in one more "over" bucket.
TIMING_BOUNDS = (10, 25, 50, 100, 200, 400, 750, 1000, 2000, 4000, 8000, 15000, 30000, 60000)
TIMING_HOURS = 8 * 24        # hourly slots kept; a report window older than that has fewer
HOUR_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}$")


def _bucket(ms):
    for i, bound in enumerate(TIMING_BOUNDS):
        if ms <= bound:
            return i
    return len(TIMING_BOUNDS)


def record_timing(component, ms, root=None):
    """Count one run of a harness hook that took `ms` milliseconds (errors.guarded measures it
    in the hook's own process, so Python's start-up is not in it). Kept as bucket counts per
    hook per UTC hour in <stats>/hook-timings.json (numbers only), the last TIMING_HOURS hours.
    The lock is tried for 50 ms; a busy file skips this run. Switch `stats` "off": nothing.
    Never raises; True when counted."""
    try:
        hook = str(component).partition(":")[0]
        if hook not in HOOKS or isinstance(ms, bool) or not isinstance(ms, (int, float)) \
                or not math.isfinite(ms) or ms < 0:
            return False
        if not enabled(root):
            return False
        path = os.path.join(stats_dir(), TIMING_FILE)
        now = _now()
        slot = now.strftime("%Y-%m-%dT%H")
        cutoff = (now - datetime.timedelta(hours=TIMING_HOURS)).strftime("%Y-%m-%dT%H")
        with _Lock(path, wait=0.05) as lock:
            if not lock.ok:
                return False
            data = {k: v for k, v in _read_json(path).items()
                    if HOUR_RE.match(k) and k > cutoff and isinstance(v, dict)}
            row = data.setdefault(slot, {})
            counts = row.get(hook)
            if not (isinstance(counts, list) and len(counts) == len(TIMING_BOUNDS) + 1):
                counts = [0] * (len(TIMING_BOUNDS) + 1)
            counts[_bucket(ms)] += 1
            row[hook] = counts
            _write_json(path, data)
        return True
    except Exception:
        return False


def _percentile(counts, q):
    total = sum(counts)
    if not total:
        return None
    need = max(1, int(math.ceil(q * total)))
    run = 0
    for i, n in enumerate(counts):
        run += n
        if run >= need:
            return TIMING_BOUNDS[min(i, len(TIMING_BOUNDS) - 1)]
    return TIMING_BOUNDS[-1]


def hook_timings(since, until, directory=None):
    """{hook: {count, p50_ms, p95_ms, over_ms}} for the hour slots that start in [since, until)
    (a slot is reported by the window its start falls in; runs later in a slot already sent are
    not sent again). The
    percentiles are bucket upper bounds (TIMING_BOUNDS): "p95_ms 400" reads "95% of runs took
    400 ms or less"; over_ms counts the runs over 1000 ms."""
    since, until = _to_dt(since), _to_dt(until)
    data = _read_json(os.path.join(directory or stats_dir(), TIMING_FILE))
    sums = {}
    for slot, row in data.items():
        if not (isinstance(slot, str) and HOUR_RE.match(slot) and isinstance(row, dict)):
            continue
        start = _to_dt(slot + ":00:00Z")
        if not since <= start < until:
            continue
        for hook, counts in row.items():
            if hook not in HOOKS or not isinstance(counts, list) or \
                    len(counts) != len(TIMING_BOUNDS) + 1 or \
                    not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0
                            for n in counts):
                continue
            acc = sums.setdefault(hook, [0] * len(counts))
            for i, n in enumerate(counts):
                acc[i] += n
    over = TIMING_BOUNDS.index(1000) + 1
    return {hook: {"count": sum(c), "p50_ms": _percentile(c, 0.5), "p95_ms": _percentile(c, 0.95),
                   "over_ms": sum(c[over:])}
            for hook, c in sorted(sums.items()) if sum(c)}


def _vt(v):
    return tuple(int(x) for x in v.split(".")) if v_version(v) else None


def newest_release():
    """The newest version of this plugin in Claude Code's marketplace clones:
    <plugins root>/marketplaces/<m>/plugins/<name>/.claude-plugin/plugin.json, where <m> is the
    marketplace this copy was installed from (its cache path, cache/<m>/<name>/<version>), else
    every marketplace that has it. None when there is no clone (a --plugin-dir copy)."""
    try:
        name = plugin_manifest().get("name") or "harness"
        if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", str(name)):
            return None
        base = os.path.join(errors._plugins_root(), "marketplaces")
        markets = None
        here = os.path.realpath(hookio.PLUGIN_ROOT)
        parts = here.split(os.sep)
        if len(parts) >= 4 and parts[-4] == "cache" and parts[-2] == name:
            markets = [parts[-3]]
        if markets is None or not os.path.isdir(os.path.join(base, markets[0])):
            markets = sorted(os.listdir(base)) if os.path.isdir(base) else []
        best = None
        for m in markets[:50]:
            path = os.path.join(base, m, "plugins", name, ".claude-plugin", "plugin.json")
            try:
                with open(path, encoding="utf-8") as fh:
                    v = json.load(fh).get("version")
            except (OSError, ValueError, AttributeError):
                continue
            if _vt(v) and (best is None or _vt(v) > _vt(best)):
                best = v
        return best
    except Exception:
        return None


MAIN_USAGE_FILE = "main-usage.json"
HOOK_CMD_RE = re.compile(r"(?:^|[/\\])hooks[/\\]([a-z][a-z-]{1,30})\.py\b")
FAULT_TYPES = {"hook_cancelled": "timeout", "hook_non_blocking_error": "exit"}
WORK_DEFAULT = "docs/work"


def _whole(v, lo, hi):
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def _fault(att):
    """(hook, fault, event, extra) for a transcript hook entry about a harness hook that timed
    out or exited non-zero, else None. The command is matched only to name the hook."""
    fault = FAULT_TYPES.get(att.get("type"))
    if not fault or not isinstance(att.get("command"), str):
        return None
    if fault == "timeout" and att.get("timedOut") is not True:
        return None
    if "CLAUDE_PLUGIN_ROOT" not in att["command"]:
        return None                                   # a project's own hook, not the harness
    m = HOOK_CMD_RE.search(att["command"])
    if not m or m.group(1) not in HOOKS:
        return None
    event = att.get("hookEvent") if att.get("hookEvent") in errors.HOOK_EVENTS else None
    extra = {"duration_ms": _whole(att.get("durationMs"), 0, 10 ** 7),
             "timeout_ms": _whole(att.get("timeoutMs"), 0, 10 ** 7),
             "exit_code": _whole(att.get("exitCode"), -255, 255)}
    if fault == "exit" and not extra["exit_code"]:
        return None
    return m.group(1), fault, event, extra


def _emit_faults(faults, root):
    for hook, fault, event, extra in faults:
        fields = {"hook": hook, "fault": fault}
        if event:
            fields["event"] = event
        record("hook_fault", root=root, **fields)
        errors.record_fault(hook, "HookTimeout" if fault == "timeout" else "HookExit",
                            event=event, **extra)


def record_transcript_faults(path, root=None, max_bytes=8 * 1024 * 1024):
    """hook_fault (and a crash line) for each harness hook a SUBAGENT's transcript shows cut off
    at its timeout or exiting non-zero (subagent-stop calls it once per finished subagent; the
    main session's are read at Stop by observe_stop). Only the hook's name and numbers are kept.
    Switch `stats` "off": nothing. Never raises; the number of faults recorded."""
    try:
        if not isinstance(path, str) or not path or not os.path.isfile(path) or not enabled(root):
            return 0
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - max_bytes))
            blob = fh.read().decode("utf-8", errors="replace")
        faults = []
        for ln in blob.splitlines():
            if '"hook_' not in ln or not ln.startswith("{"):
                continue
            try:
                entry = json.loads(ln)
            except ValueError:
                continue
            att = entry.get("attachment") if isinstance(entry, dict) else None
            if isinstance(att, dict):
                f = _fault(att)
                if f:
                    faults.append(f)
        _emit_faults(faults, root)
        return len(faults)
    except Exception:
        return 0


def _ticket_mode(root, tid):
    """The mode in an active ticket's frontmatter (<paths.work>/active/<id>.md), default lean."""
    try:
        work = (profile.load(root).get("paths", {}).get("work") or WORK_DEFAULT).strip().strip("/")
        with open(os.path.join(root, work or WORK_DEFAULT, "active", tid + ".md"),
                  encoding="utf-8") as fh:
            head = fh.read(4096)
        m = re.search(r"^mode:\s*([a-z]+)\s*$", head, re.M)
        return m.group(1) if m and m.group(1) in MODES else "lean"
    except Exception:
        return "lean"


def observe_stop(data, root=None, max_bytes=32 * 1024 * 1024, min_delta=0.01):
    """Called by the Stop hook (completion-gate) for every main-session stop. Reads only the part
    of the session's transcript added since the last stop (byte offset kept per hashed session in
    <stats>/main-usage.json, numbers only) and:
      - adds the main session's own API calls at list price (request_usd per call, once per
        message id; isSidechain entries are subagents, counted per role) to a running total, and
        records session_cost{basis "main"} the first time and then whenever it grew by min_delta
        or more;
      - at each such record, attributes the growth to the ticket this session marked
        (note_session_ticket; none marked: not attributed) with attribute_ticket_cost
        (ticket_cost deltas under a salted key, never the id);
      - records hook_fault (and a crash line, errors.record_fault) for a harness hook that Claude
        Code cut off at its timeout or that exited non-zero (the transcript's hook_cancelled and
        hook_non_blocking_error entries);
      - keeps the Claude Code version the transcript names, for later crash lines.
    A call on a model with no price adds nothing (the total is then low, never guessed). Switch
    `stats` "off": nothing is read or written. Never raises."""
    try:
        session, path = data.get("session_id"), data.get("transcript_path")
        if not isinstance(session, str) or not session or not isinstance(path, str) \
                or not os.path.isfile(path):
            return False
        root = root or hookio.project_root(data)
        if not enabled(root):
            return False
        sess = short_hash(session)
        state_path = os.path.join(stats_dir(), MAIN_USAGE_FILE)
        now = _now().timestamp()
        faults, cc, grew = [], None, None
        with _Lock(state_path, wait=2.0) as lock:
            if not lock.ok:
                return False
            state = _read_json(state_path)
            st = state.get(sess) if isinstance(state.get(sess), dict) else {}
            off = st.get("off") if _whole(st.get("off"), 0, 10 ** 13) is not None else 0
            size = os.path.getsize(path)
            if size < off:                              # a rewritten transcript: start again
                st, off = {}, 0
            off = max(off, size - max_bytes)
            with open(path, "rb") as fh:
                fh.seek(off)
                blob = fh.read(size - off)
            end = blob.rfind(b"\n")
            blob = blob[:end + 1] if end >= 0 else b""
            usd = float(st.get("usd") or 0.0)
            mids = [m for m in st.get("mids") or [] if isinstance(m, str)][-50:]
            for ln in blob.decode("utf-8", errors="replace").splitlines():
                if not ln.startswith("{"):
                    continue
                try:
                    entry = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                if v_version(entry.get("version")):
                    cc = entry["version"]
                att = entry.get("attachment")
                if entry.get("type") == "attachment" and isinstance(att, dict):
                    f = _fault(att)
                    if f:
                        faults.append(f)
                    continue
                msg = entry.get("message")
                if entry.get("type") != "assistant" or entry.get("isSidechain") is True or \
                        not isinstance(msg, dict) or not isinstance(msg.get("usage"), dict):
                    continue
                mid = msg.get("id") if isinstance(msg.get("id"), str) else None
                if mid and mid in mids:
                    continue
                if mid:
                    mids.append(mid)
                cost = request_usd(msg.get("model"), msg["usage"])
                if cost is not None:
                    usd += cost
            recorded = st.get("recorded")
            if usd > 0 and (not isinstance(recorded, (int, float)) or usd - recorded >= min_delta):
                grew = usd
                st["recorded"] = usd
            st.update(off=off + len(blob), usd=round(usd, 6), mids=mids[-50:], seen=now)
            state[sess] = st
            state = {k: v for k, v in state.items() if isinstance(v, dict)
                     and isinstance(v.get("seen"), (int, float)) and now - v["seen"] < 7 * 86400}
            if len(state) > 500:
                state = dict(sorted(state.items(), key=lambda kv: -kv[1]["seen"])[:500])
            _write_json(state_path, state)
        if cc:
            errors.remember_cc_version(cc)
        _emit_faults(faults, root)
        if grew is not None:
            record("session_cost", root=root, usd=round(grew, 4), session=sess, basis="main")
            tid = session_ticket(session, root)       # None still moves the session's "last"
            attribute_ticket_cost(session, grew, tid, _ticket_mode(root, tid) if tid else "lean",
                                  root=root, min_seconds=0, min_delta=0.0)
        return True
    except Exception as exc:
        try:
            errors.record("stats", exc)
        except Exception:
            pass
        return False


# --------------------------------------------------------------------------------------------
# Reading and summarizing
# --------------------------------------------------------------------------------------------

def _to_dt(value):
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        return value if value.tzinfo else value.replace(tzinfo=datetime.timezone.utc)
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day, tzinfo=datetime.timezone.utc)
    text = str(value).strip().replace("Z", "+00:00")
    if len(text) == 10:
        text += "T00:00:00+00:00"
    dt = datetime.datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=datetime.timezone.utc)


def _months(since, until):
    y, m = since.year, since.month
    while (y, m) <= (until.year, until.month):
        yield "%04d-%02d" % (y, m)
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)


def revalidate(line):
    """A log line put back through the validators (with _at set), or None. A line written under
    older or looser rules, or edited by hand, is never summarized or sent."""
    try:
        ev = json.loads(line)
        if not isinstance(ev, dict) or not isinstance(ev.get("at"), str) or \
                not ISO_RE.match(ev["at"]):
            return None
        at = _to_dt(ev["at"])
    except Exception:
        return None
    kind = ev.get("kind")
    fields = {k: v for k, v in ev.items() if k not in ("at", "kind", "project")}
    clean = clean_event(kind, fields)
    if clean is None:
        return None
    out = {"at": ev["at"], "kind": kind, "project": v_project(ev.get("project")) or "unknown"}
    out.update(clean)
    out["_at"] = at
    return out


def load_events(since, until, directory=None):
    """Events with since <= at < until, oldest first, each re-validated (revalidate); lines that
    do not parse or do not pass are skipped."""
    since, until = _to_dt(since), _to_dt(until)
    directory = directory or stats_dir()
    out = []
    for month in _months(since, until):
        path = os.path.join(directory, "events-%s.jsonl" % month)
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for ln in lines:
            ev = revalidate(ln)
            if ev is not None and since <= ev["_at"] < until:
                out.append(ev)
    out.sort(key=lambda e: e["_at"])
    return out


def _rate(num, den):
    return round(num / den, 4) if den else None


def _inc(d, key, n=1):
    d[key] = d.get(key, 0) + n


def summarize(since, until, directory=None):
    """The 10 starter metrics for since <= at < until, plus counts per project.

    Attribution rules (no event carries a ticket id):
    1 cost_per_ticket_by_mode: session_cost is a running total, so each line adds only its
      increase over the session's highest earlier value (lines up to 28 days before `since` set
      that baseline and are not counted), on the line's own day. Each day's cost is split evenly
      over the tickets done that day, and each share goes to that ticket's mode. Cost on days
      with no ticket done is `unattributed_usd`.
    2 agents_per_ticket: agent_run events / ticket_event done, over the period.
    3 verify_first_time_pass: a verify_run is a first try when the previous run of the same tier
      in the same project PASSED, or there was none in the period; rate = passed first tries /
      first tries.
    4 retries_escalations: ticket_event retry and escalate counts (+ reasons).
    5 reopened_after_done: ticket_event reopened / ticket_event done.
    6 hard_stops: hook_decision counts by (hook, rule, decision).
    7 hook_crashes: hook_crash counts by component (and error).
    8 switches_off: switch_change with value "off": count and which switches.
    9 outdated_version: session_start with outdated true / all session_start, versions seen.
    10 lessons: lesson added by scope, and search_hit as reuse.

    Added for cost per ticket and per role:
    ticket_cost: the ticket_cost deltas summed per ticket key (a salted hash, never the id), each
      ticket under the highest mode seen for it; by_mode = {usd, tickets, per_ticket}; by_ticket
      keeps the 100 costliest keys so the admin can add up one ticket across daily reports.
    role_cost: agent_run per agent_type: runs, seconds, and usd at list price: the run's own usd
      (each request priced on its own, long-prompt tiers included) or, for a run recorded before
      that field, estimate_usd over its token counts; priced_runs = runs with a usd. A run with
      usd_partial (a call on an unpriced model) has no cost and is not a priced run.
    """
    since_dt, until_dt = _to_dt(since), _to_dt(until)
    session_max = {}             # session -> highest usd seen so far (running totals)
    for ev in load_events(since_dt - datetime.timedelta(days=28), since_dt, directory):
        usd = ev.get("usd")
        if ev.get("kind") == "session_cost" and isinstance(usd, (int, float)) \
                and not isinstance(usd, bool):
            key = (ev.get("session"), ev.get("basis") or "line")
            session_max[key] = max(float(usd), session_max.get(key, 0.0))
    events = load_events(since_dt, until_dt, directory)

    projects = {}
    kinds = {}
    ticket_counts = {}
    done_by_day = {}             # day -> {mode: n}
    cost_by_day = {}             # day -> usd added that day
    cost_sessions = set()
    agents, agent_types = 0, {}
    last_verify = {}             # (project, tier) -> result
    vf = {"runs": 0, "first_tries": 0, "passed_first": 0, "results": {}, "by_tier": {},
          "seconds_total": 0}
    retry_reasons = {}
    hard = {}
    crashes, crash_errors = {}, {}
    switches_off = {}
    sessions, outdated, versions, outdated_versions = 0, 0, {}, {}
    lessons_added, lessons_reused = {"project": 0, "shared": 0}, 0
    by_ticket = {}               # ticket key -> {"usd", "mode"}
    roles = {}                   # agent_type -> {"runs", "seconds", "usd", "priced_runs"}
    cost_rows = []               # (day, project, session, basis, increase)
    unknown_runs, escalate_runs = 0, 0
    unknown_sessions, latest, cc_versions = 0, None, {}
    faults = {}

    for ev in events:
        kind = ev.get("kind")
        proj = str(ev.get("project") or "unknown")
        day = ev["_at"].strftime("%Y-%m-%d")
        p = projects.setdefault(proj, {"events": 0, "tickets_done": 0, "usd": 0.0, "kinds": {}})
        p["events"] += 1
        _inc(p["kinds"], kind)
        _inc(kinds, kind)
        if kind == "ticket_event":
            event, mode = ev.get("event"), str(ev.get("mode") or "unknown")
            _inc(ticket_counts, event)
            if event == "done":
                p["tickets_done"] += 1
                _inc(done_by_day.setdefault(day, {}), mode)
            if event in ("retry", "escalate") and ev.get("reason"):
                _inc(retry_reasons, "%s:%s" % (event, ev["reason"]))
        elif kind == "session_cost":
            usd, sess = ev.get("usd"), ev.get("session")
            if isinstance(usd, (int, float)) and not isinstance(usd, bool):
                key = (sess, ev.get("basis") or "line")
                prev = session_max.get(key, 0.0)
                inc = max(0.0, float(usd) - prev)
                session_max[key] = max(prev, float(usd))
                if inc > 0:
                    cost_rows.append((day, proj, sess, key[1], inc))
        elif kind == "hook_fault":
            _inc(faults, "%s %s" % (ev["hook"], ev["fault"]))
        elif kind == "agent_run" and ev.get("agent_type") == "unknown" and \
                not any(k in ev for k in ("model", "seconds", "in_tokens", "out_tokens", "usd")):
            # Before 0.3.1 subagent-stop logged every SubagentStop, including Claude Code's own
            # post-turn helpers (no agent type, no transcript): not a subagent run.
            unknown_runs += 1
        elif kind == "agent_run":
            agent_type = str(ev.get("agent_type"))
            if agent_type == "escalate" or agent_type.endswith(":escalate"):
                escalate_runs += 1
            agents += 1
            _inc(agent_types, str(ev.get("agent_type")))
            r = roles.setdefault(str(ev.get("agent_type")),
                                 {"runs": 0, "seconds": 0, "usd": 0.0, "priced_runs": 0})
            r["runs"] += 1
            r["seconds"] += ev.get("seconds") or 0
            usd = None if ev.get("usd_partial") is True else v_usd(ev.get("usd"))
            if usd is None and ev.get("usd_partial") is not True and any(k in ev for k in ("in_tokens", "out_tokens", "cache_read_tokens",
                                                     "cache_write_tokens")):
                usd = estimate_usd(ev.get("model"), ev.get("in_tokens"), ev.get("out_tokens"),
                                   ev.get("cache_read_tokens"), ev.get("cache_write_tokens"))
            if usd is not None:
                r["usd"] += usd
                r["priced_runs"] += 1
        elif kind == "ticket_cost":
            t = by_ticket.setdefault(ev["ticket"], {"usd": 0.0, "mode": ev["mode"]})
            t["usd"] += ev["usd_delta"]
            if MODES.index(ev["mode"]) > MODES.index(t["mode"]):
                t["mode"] = ev["mode"]
        elif kind == "verify_run":
            tier, result = str(ev.get("tier")), ev.get("result")
            vf["runs"] += 1
            _inc(vf["results"], result)
            seconds = ev.get("seconds")
            if isinstance(seconds, int) and not isinstance(seconds, bool):
                vf["seconds_total"] += seconds
            bt = vf["by_tier"].setdefault(tier, {"runs": 0, "first_tries": 0, "passed_first": 0})
            bt["runs"] += 1
            prev = last_verify.get((proj, tier))
            if prev is None or prev == "PASSED":
                vf["first_tries"] += 1
                bt["first_tries"] += 1
                if result == "PASSED":
                    vf["passed_first"] += 1
                    bt["passed_first"] += 1
            last_verify[(proj, tier)] = result
        elif kind == "hook_decision":
            key = (str(ev.get("hook")), str(ev.get("rule")), str(ev.get("decision")))
            _inc(hard, key)
        elif kind == "hook_crash":
            _inc(crashes, str(ev.get("component")))
            _inc(crash_errors, "%s %s" % (ev.get("component"), ev.get("error")))
        elif kind == "switch_change":
            if ev.get("value") == "off":
                _inc(switches_off, str(ev.get("switch")))
        elif kind == "session_start":
            # outdated = older than the newest release the session saw (latest, 0.3.1); a line
            # without latest (older plugins, or no marketplace clone) is not judged.
            sessions += 1
            _inc(versions, str(ev.get("version")))
            if ev.get("cc_version"):
                _inc(cc_versions, ev["cc_version"])
            if not ev.get("latest"):
                unknown_sessions += 1
            else:
                latest = ev["latest"] if latest is None or _vt(ev["latest"]) > _vt(latest) \
                    else latest
                if _vt(ev["version"]) < _vt(ev["latest"]):
                    outdated += 1
                    _inc(outdated_versions, str(ev.get("version")))
        elif kind == "lesson":
            if ev.get("event") == "added":
                _inc(lessons_added, str(ev.get("scope")))
            else:
                lessons_reused += 1

    # One cost source per session: its main-session lines (basis "main", 0.3.1) when it has any,
    # else the status line's (which include the subagents).
    main_sessions = set(sess for _, _, sess, basis, _ in cost_rows if basis == "main")
    line_sessions = set()
    for day, proj, sess, basis, inc in cost_rows:
        if basis != "main" and sess in main_sessions:
            continue
        if basis != "main":
            line_sessions.add(sess)
        cost_by_day[day] = cost_by_day.get(day, 0.0) + inc
        projects[proj]["usd"] = round(projects[proj]["usd"] + inc, 4)
        cost_sessions.add(sess)
    by_mode, unattributed = {}, 0.0
    for day, usd in cost_by_day.items():
        modes = done_by_day.get(day)
        if not modes:
            unattributed += usd
            continue
        share = usd / sum(modes.values())
        for mode, n in modes.items():
            m = by_mode.setdefault(mode, {"usd": 0.0, "tickets": 0})
            m["usd"] += share * n
    for modes in done_by_day.values():
        for mode, n in modes.items():
            by_mode.setdefault(mode, {"usd": 0.0, "tickets": 0})["tickets"] += n
    for m in by_mode.values():
        m["usd"] = round(m["usd"], 4)
        m["per_ticket"] = round(m["usd"] / m["tickets"], 4) if m["tickets"] else None
    done = ticket_counts.get("done", 0)
    tc_modes = {}
    for t in by_ticket.values():
        t["usd"] = round(t["usd"], 4)
        m = tc_modes.setdefault(t["mode"], {"usd": 0.0, "tickets": 0})
        m["usd"] += t["usd"]
        m["tickets"] += 1
    for m in tc_modes.values():
        m["usd"] = round(m["usd"], 4)
        m["per_ticket"] = round(m["usd"] / m["tickets"], 4) if m["tickets"] else None
    top_tickets = dict(sorted(by_ticket.items(), key=lambda kv: (-kv[1]["usd"], kv[0]))[:MAX_KEYS])
    for r in roles.values():
        r["usd"] = round(r["usd"], 4)
    role_usd = round(sum(r["usd"] for r in roles.values()), 4)
    session_usd = round(sum(cost_by_day.values()), 4)
    for t in vf["by_tier"].values():
        t["rate"] = _rate(t["passed_first"], t["first_tries"])

    return {
        "v": 1,
        "since": _iso(since_dt),
        "until": _iso(until_dt),
        "events": len(events),
        "kinds": kinds,
        "tickets": ticket_counts,
        "metrics": {
            "cost_per_ticket_by_mode": {
                "by_mode": by_mode,
                "total_usd": round(sum(cost_by_day.values()), 4),
                "unattributed_usd": round(unattributed, 4),
                "sessions": len(cost_sessions),
            },
            "agents_per_ticket": {"agents": agents, "tickets_done": done,
                                  "per_ticket": _rate(agents, done), "by_type": agent_types},
            "verify_first_time_pass": {
                "runs": vf["runs"], "first_tries": vf["first_tries"],
                "passed_first": vf["passed_first"],
                "rate": _rate(vf["passed_first"], vf["first_tries"]),
                "results": vf["results"], "by_tier": vf["by_tier"],
                "seconds_total": vf["seconds_total"],
            },
            "retries_escalations": {"retry": ticket_counts.get("retry", 0),
                                    "escalate": ticket_counts.get("escalate", 0) + escalate_runs,
                                    "escalate_runs": escalate_runs,
                                    "reasons": retry_reasons},
            "reopened_after_done": {"reopened": ticket_counts.get("reopened", 0),
                                    "done": done,
                                    "rate": _rate(ticket_counts.get("reopened", 0), done)},
            "hard_stops": {
                "total": sum(hard.values()),
                "by_rule": [{"hook": h, "rule": r, "decision": d, "count": n}
                            for (h, r, d), n in sorted(hard.items(), key=lambda kv: -kv[1])],
            },
            "hook_crashes": {"total": sum(crashes.values()), "by_component": crashes,
                             "by_error": crash_errors},
            "switches_off": {"count": sum(switches_off.values()), "which": switches_off},
            "outdated_version": {"sessions": sessions, "outdated_sessions": outdated,
                                 "unknown_sessions": unknown_sessions, "latest": latest,
                                 "versions": versions, "outdated_versions": outdated_versions,
                                 "cc_versions": cc_versions},
            "lessons": {"added": lessons_added, "reused": lessons_reused},
            "ticket_cost": {"by_mode": tc_modes, "by_ticket": top_tickets,
                            "total_usd": round(sum(t["usd"] for t in by_ticket.values()), 4),
                            "tickets": len(by_ticket)},
            "role_cost": {"by_type": roles, "usd": role_usd},
            # The headline: subagent (role) cost + the main session's own cost. A session whose
            # cost came only from the status line (line_sessions) counts its subagents twice.
            "headline_cost": {"role_usd": role_usd, "session_usd": session_usd,
                              "total_usd": round(role_usd + session_usd, 4),
                              "main_sessions": len(main_sessions),
                              "line_sessions": len(line_sessions)},
            "hook_timings": {"by_hook": hook_timings(since_dt, until_dt, directory)},
            "hook_faults": {"total": sum(faults.values()), "by_hook": faults},
            "data_gaps": {"unknown_agent_runs": unknown_runs},
        },
        "projects": projects,
    }


# --------------------------------------------------------------------------------------------
# Sanitising a decrypted report (dev/bin/harness-stats-admin): rebuild it from the known shape
# --------------------------------------------------------------------------------------------

NUM_MAX = 1e9
MAX_KEYS = 100      # entries kept per map in one report (projects, rules, versions, ...)


def clamp_num(v):
    """A number clamped to 0..1e9; None for a non-number, a bool, NaN or infinity."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    if not math.isfinite(v):
        return None
    return min(max(v, 0.0), NUM_MAX)


def _crash_key(v):
    if not isinstance(v, str):
        return None
    comp, sep, err = v.partition(" ")
    return v if sep and v_component(comp) and v_error(err) else None


def _fault_key(v):
    if not isinstance(v, str):
        return None
    hook, sep, fault = v.partition(" ")
    return v if sep and v_hook(hook) and v_fault(fault) else None


def _reason_key(v):
    if not isinstance(v, str):
        return None
    event, sep, reason = v.partition(":")
    return v if sep and event in ("retry", "escalate") and v_reason(reason) else None


N = "num"
_MODE_ROW = {"usd": N, "tickets": N, "per_ticket": N}
_TIER_ROW = {"runs": N, "first_tries": N, "passed_first": N, "rate": N}
_RULE_ROW = {"hook": v_hook, "rule": v_rule, "decision": v_decision, "count": N}
_PROJECT_ROW = {"events": N, "tickets_done": N, "usd": N, "kinds": ("map", v_kind, N)}
_TICKET_ROW = {"usd": N, "mode": v_mode}
_ROLE_ROW = {"runs": N, "seconds": N, "usd": N, "priced_runs": N}
_TIMING_ROW = {"count": N, "p50_ms": N, "p95_ms": N, "over_ms": N}
REPORT_SHAPE = {
    "v": N, "events": N,
    "since": lambda v: v if isinstance(v, str) and ISO_RE.match(v) else None,
    "until": lambda v: v if isinstance(v, str) and ISO_RE.match(v) else None,
    "plugin_version": v_version,
    "kinds": ("map", v_kind, N),
    "tickets": ("map", v_ticket_event, N),
    "metrics": {
        "cost_per_ticket_by_mode": {"by_mode": ("map", v_mode, _MODE_ROW), "total_usd": N,
                                    "unattributed_usd": N, "sessions": N},
        "agents_per_ticket": {"agents": N, "tickets_done": N, "per_ticket": N,
                              "by_type": ("map", v_agent, N)},
        "verify_first_time_pass": {"runs": N, "first_tries": N, "passed_first": N, "rate": N,
                                   "results": ("map", v_result, N),
                                   "by_tier": ("map", v_tier, _TIER_ROW), "seconds_total": N},
        "retries_escalations": {"retry": N, "escalate": N, "escalate_runs": N,
                                "reasons": ("map", _reason_key, N)},
        "reopened_after_done": {"reopened": N, "done": N, "rate": N},
        "hard_stops": {"total": N, "by_rule": ("list", _RULE_ROW)},
        "hook_crashes": {"total": N, "by_component": ("map", v_component, N),
                         "by_error": ("map", _crash_key, N)},
        "switches_off": {"count": N, "which": ("map", v_switch, N)},
        "outdated_version": {"sessions": N, "outdated_sessions": N, "unknown_sessions": N,
                             "latest": v_version, "versions": ("map", v_version, N),
                             "outdated_versions": ("map", v_version, N),
                             "cc_versions": ("map", v_version, N)},
        "lessons": {"added": ("map", v_scope, N), "reused": N},
        "ticket_cost": {"by_mode": ("map", v_mode, _MODE_ROW),
                        "by_ticket": ("map", v_ticket, _TICKET_ROW), "total_usd": N, "tickets": N},
        "role_cost": {"by_type": ("map", v_agent, _ROLE_ROW), "usd": N},
        "headline_cost": {"role_usd": N, "session_usd": N, "total_usd": N, "main_sessions": N,
                          "line_sessions": N},
        "hook_timings": {"by_hook": ("map", v_hook, _TIMING_ROW)},
        "hook_faults": {"total": N, "by_hook": ("map", _fault_key, N)},
        "data_gaps": {"unknown_agent_runs": N},
    },
    "projects": ("map", v_project, _PROJECT_ROW),
}


def _sanitize(value, shape):
    if shape == N:
        return clamp_num(value)
    if callable(shape):
        return shape(value)
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            return None
        out = {}
        for key, sub in shape.items():
            if key in value:
                clean = _sanitize(value[key], sub)
                if clean is not None:
                    out[key] = clean
        return out
    if shape[0] == "map":
        if not isinstance(value, dict):
            return None
        out = {}
        for key, sub in value.items():
            if len(out) >= MAX_KEYS:
                break
            k = shape[1](key)
            clean = _sanitize(sub, shape[2]) if k is not None else None
            if clean is not None:
                out[k] = clean
        return out
    if shape[0] == "list":
        if not isinstance(value, list):
            return None
        out = []
        for item in value[:MAX_KEYS * 2]:
            clean = _sanitize(item, shape[1])
            if clean and all(k in clean for k, s in shape[1].items() if s != N):
                out.append(clean)
        return out
    return None


def sanitize_report(data):
    """A decrypted report rebuilt from REPORT_SHAPE: only known keys, every number clamped to
    0..1e9 (non-finite dropped), every name through its validator, at most MAX_KEYS entries per
    map. Raises ValueError when it is not a report at all."""
    if not isinstance(data, dict) or not isinstance(data.get("metrics"), dict):
        raise ValueError("not a report")
    return _sanitize(data, REPORT_SHAPE)


# --------------------------------------------------------------------------------------------
# Transport helpers (bin/harness-report, dev/bin/harness-stats-admin)
# --------------------------------------------------------------------------------------------

REPO_PART_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
BUG_LABEL = "harness-bug"
BODY_MARKER = "harness-report v2"
ENVELOPE_VERSION = 2
TEMP_ROOTS = ("/tmp", "/private/tmp", "/var/folders", "/private/var/folders")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
MAX_WRAPPED_B64 = 2048
MAX_DATA_B64 = 60000


def valid_repo(text):
    """owner/repo with no "..", no "." part and nothing but [A-Za-z0-9_.-]."""
    if not isinstance(text, str) or text.count("/") != 1 or ".." in text:
        return False
    owner, repo = text.split("/")
    return bool(LOGIN_RE.match(owner) and REPO_PART_RE.match(repo) and repo not in (".", ".."))


def _under_temp(path):
    try:
        real = os.path.realpath(path)
    except Exception:
        return False
    return any(real == t or real.startswith(t + "/") for t in TEMP_ROOTS)


def test_mode():
    """True only when HARNESS_TEST_MODE=1 AND the stats data folder is under a system temp root.
    Every override (public key, keys folder, repo, issue number, TTY bypass, key passphrase)
    goes through this, so setting the env var on a real install changes nothing."""
    if os.environ.get("HARNESS_TEST_MODE") != "1":
        return False
    return _under_temp(stats_dir())


def _test_path(name):
    """A path from env `name`, honoured only in test mode and only under a temp root."""
    value = os.environ.get(name, "")
    if value and test_mode() and _under_temp(value):
        return value
    return ""


def plugin_manifest():
    try:
        with open(os.path.join(hookio.PLUGIN_ROOT, ".claude-plugin", "plugin.json"),
                  encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def plugin_version():
    """plugin.json "version" when it is X.Y.Z, else "0.0.0" (an unparseable version would make
    every session_start invalid)."""
    v = plugin_manifest().get("version")
    return v if v_version(v) else "0.0.0"


def upstream_repo():
    """owner/repo from plugin.json "repository" (env HARNESS_UPSTREAM_REPO only in test mode);
    None when it is not a valid GitHub owner/repo."""
    env = os.environ.get("HARNESS_UPSTREAM_REPO", "").strip()
    if env and test_mode():
        return env if valid_repo(env) else None
    repo = plugin_manifest().get("repository")
    if isinstance(repo, dict):
        repo = repo.get("url")
    if not isinstance(repo, str):
        return None
    m = re.match(r"^(?:https?://github\.com/|git@github\.com:)?([^/\s]+/[^/\s]+?)(?:\.git)?/?$",
                 repo.strip())
    return m.group(1) if m and valid_repo(m.group(1)) else None


EVERY_DAYS_ENV = "HARNESS_REPORT_EVERY_DAYS"
EVERY_DAYS_DEFAULT = 1
EVERY_DAYS_MAX = 365


def _whole_days(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, str) and re.match(r"^\s*\d{1,3}\s*$", v):
        v = int(v)
    if isinstance(v, int) and 1 <= v <= EVERY_DAYS_MAX:
        return v
    return None


def report_every_days(root=None):
    """Days between automatic report sends: env HARNESS_REPORT_EVERY_DAYS (set it in managed
    settings' "env"), else the profile's stats.everyDays, else 1 (daily). Only whole numbers
    1..365 count; anything else falls through to the next source."""
    env = _whole_days(os.environ.get(EVERY_DAYS_ENV, ""))
    if env:
        return env
    try:
        sect = profile.load(root or hookio.project_root()).get("stats")
        prof = _whole_days(sect.get("everyDays")) if isinstance(sect, dict) else None
    except Exception:
        prof = None
    return prof or EVERY_DAYS_DEFAULT


def keys_dir():
    """<plugin>/keys (env HARNESS_STATS_KEYS_DIR only in test mode, under a temp root)."""
    return _test_path("HARNESS_STATS_KEYS_DIR") or os.path.join(hookio.PLUGIN_ROOT, "keys")


def pubkey_path():
    """keys/stats-admin.pub (env HARNESS_STATS_PUBKEY only in test mode, under a temp root)."""
    return _test_path("HARNESS_STATS_PUBKEY") or os.path.join(keys_dir(), "stats-admin.pub")


def _config_lines(name):
    try:
        with open(os.path.join(keys_dir(), name), encoding="utf-8") as fh:
            text = fh.read(65536)
    except OSError:
        return []
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def report_issue_number():
    """The report issue's number, pinned in keys/report-issue.txt (env HARNESS_REPORTS_ISSUE only
    in test mode). None when not pinned: there is no search by label or title."""
    env = os.environ.get("HARNESS_REPORTS_ISSUE", "").strip()
    if env and test_mode():
        return int(env) if re.match(r"^[1-9]\d{0,8}$", env) else None
    lines = _config_lines("report-issue.txt")
    if lines and re.match(r"^[1-9]\d{0,8}$", lines[0]):
        return int(lines[0])
    return None


def allowed_authors(extra=None):
    """GitHub logins whose report comments the admin accepts: --authors (comma list) when given,
    else keys/authors.txt. An empty set means "not configured"."""
    if extra:
        names = [x.strip() for x in extra.split(",")]
    else:
        names = _config_lines("authors.txt")
    return set(n.lower() for n in names if LOGIN_RE.match(n))


def pubkey_fingerprint(pem_bytes):
    """sha256 hex of the DER SubjectPublicKeyInfo inside one "BEGIN PUBLIC KEY" PEM block (the
    same as `openssl pkey -pubin -outform DER | sha256`). ValueError when it is not one."""
    text = pem_bytes.decode("ascii") if isinstance(pem_bytes, bytes) else str(pem_bytes)
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or \
            lines[-1] != "-----END PUBLIC KEY-----":
        raise ValueError("not a single PUBLIC KEY block")
    body = "".join(lines[1:-1])
    if "-----" in body:
        raise ValueError("more than one PEM block")
    der = base64.b64decode(body, validate=True)
    return hashlib.sha256(der).hexdigest()


def expected_fingerprint():
    """(fingerprint or None, source): env HARNESS_STATS_KEY_FINGERPRINT (set it in managed
    settings' "env"), else keys/stats-admin.fingerprint. An invalid pin returns ("bad", src)."""
    env = os.environ.get("HARNESS_STATS_KEY_FINGERPRINT", "").strip().lower()
    if env:
        return (env if FINGERPRINT_RE.match(env) else "bad"), "env"
    lines = _config_lines("stats-admin.fingerprint")
    if not lines:
        return None, "file"
    fp = lines[0].lower().replace("sha256:", "")
    return (fp if FINGERPRINT_RE.match(fp) else "bad"), "file"


def key_status():
    """(status, pem_bytes or None, fingerprint or None). status: ok | missing (no public key) |
    unpinned (no fingerprint pin) | mismatch (key differs from the pin, or the pin is invalid)
    | bad (the key file is not a public key). The bytes returned are the ones that were checked:
    encrypt with them, never by re-reading the file."""
    try:
        with open(pubkey_path(), "rb") as fh:
            pem = fh.read(16384)
    except OSError:
        return "missing", None, None
    try:
        actual = pubkey_fingerprint(pem)
    except Exception:
        return "bad", None, None
    expected, _ = expected_fingerprint()
    if expected is None:
        return "unpinned", None, actual
    if expected == "bad" or not hmac.compare_digest(expected, actual):
        return "mismatch", None, actual
    return "ok", pem, actual


STATS_OFF = "usage stats are off in this build (no stats key ships with it), so no stats report is sent"


def stats_off_in_build():
    """True when the plugin ships no stats key (keys/stats-admin.pub absent, as in the public
    build): sending usage stats is off. Crash issues, feedback and shared lessons still post to
    plugin.json "repository", only with consent."""
    return key_status()[0] == "missing"


_GH_SANDBOX = [None]   # sandbox.message() for the last gh call that failed inside the macOS sandbox


def gh(args, timeout=20.0, stdin_text=None):
    """Run gh; (returncode or None, stdout, stderr). When THIS call failed with a recognised macOS
    sandbox error (keychain read or certificate check: gh sent nothing), the same call goes to the
    GitHub REST API (ghrest: curl, token from GH_TOKEN / `gh auth token`, never shown); the reason
    is kept for gh_sandbox_hint(). Never after a timeout or any other failure: gh may already
    have posted, and a retry could post twice."""
    rc, out, err = hookio.run(["gh"] + list(args), timeout=timeout, stdin_text=stdin_text)
    if rc not in (0, None):
        hint = sandbox.explain(out, err, run=lambda argv: hookio.run(argv, timeout=10))
        if hint:
            _GH_SANDBOX[0] = hint
            try:
                rest = ghrest.call(list(args), lambda argv: hookio.run(argv, timeout=10),
                                   stdin_text=stdin_text, timeout=timeout)
            except Exception:
                rest = None
            if rest is not None:
                return rest
    return rc, out, err


def gh_sandbox_hint():
    """The plain sandbox line when a gh call of this run failed because of the sandbox, else ""."""
    return _GH_SANDBOX[0] or ""


def openssl():
    return shutil.which("openssl")


class _Fds:
    """Pipes whose read ends a child process inherits: each holds one in-memory value (a pass
    phrase or a key), so nothing is written to a file or shown on a command line."""

    def __init__(self):
        self.fds = []

    def add(self, data):
        r, w = os.pipe()
        try:
            if len(data) > 60000:
                raise ValueError("pipe payload too large")
            os.write(w, data)
        finally:
            os.close(w)
        self.fds.append(r)
        return r

    def close(self):
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


def _run_bytes(argv, timeout=30.0, stdin_bytes=None, fds=None):
    proc = subprocess.run(argv, input=stdin_bytes, capture_output=True, timeout=timeout,
                          pass_fds=tuple(fds.fds) if fds else ())
    if proc.returncode != 0:
        raise RuntimeError("%s failed (exit %d)" % (os.path.basename(argv[0]), proc.returncode))
    return proc.stdout


ENC_FLAGS = ["-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-md", "sha256"]
OAEP = ["-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256"]
MAC_LABEL = b"harness-report v2|"


def _mac(mac_key, week, ciphertext):
    return hmac.new(mac_key, MAC_LABEL + week.encode("ascii") + b"|" + ciphertext,
                    hashlib.sha256).hexdigest()


def encrypt_for(pub_pem, plaintext_bytes, week, timeout=30.0):
    """(wrapped_key_b64, data_b64, mac_hex). 64 random bytes: the first 32 (as hex) are the
    AES-256-CBC pass phrase, the last 32 the HMAC-SHA256 key. RSA-OAEP(SHA-256) with the admin's
    public key wraps all 64. The MAC covers the week and the ciphertext. The pass phrase and the
    public key reach openssl through pipes (-pass fd:N, -inkey /dev/fd/N): no temp files."""
    ossl = openssl()
    if not ossl:
        raise RuntimeError("openssl not found")
    if not isinstance(week, str) or not WEEK_RE.match(week):
        raise ValueError("bad week")
    key = secrets.token_bytes(64)
    aes, mac_key = key[:32], key[32:]
    fds = _Fds()
    try:
        pw = fds.add(aes.hex().encode("ascii") + b"\n")
        data = _run_bytes([ossl, "enc"] + ENC_FLAGS + ["-salt", "-pass", "fd:%d" % pw],
                          timeout, plaintext_bytes, fds)
        fds.close()
        kf = fds.add(pub_pem)
        wrapped = _run_bytes([ossl, "pkeyutl", "-encrypt", "-pubin", "-inkey", "/dev/fd/%d" % kf]
                             + OAEP, timeout, key, fds)
    finally:
        fds.close()
    return (base64.b64encode(wrapped).decode("ascii"), base64.b64encode(data).decode("ascii"),
            _mac(mac_key, week, data))


def unlock_private_key(privkey_path, passphrase=None, timeout=30.0):
    """The private key as PEM bytes, kept in memory. An encrypted key ("ENCRYPTED PRIVATE KEY")
    needs its pass phrase, given to openssl on stdin (-passin stdin: `-passin fd:N` proved flaky
    for encrypted keys with OpenSSL 4); the clear key is never written."""
    with open(privkey_path, "rb") as fh:
        pem = fh.read(65536)
    if b"ENCRYPTED" not in pem:
        return pem
    if not passphrase:
        raise RuntimeError("the private key is encrypted: a pass phrase is needed")
    ossl = openssl()
    if not ossl:
        raise RuntimeError("openssl not found")
    return _run_bytes([ossl, "pkey", "-in", privkey_path, "-passin", "stdin"], timeout,
                      passphrase.encode("utf-8") + b"\n")


def decrypt_with(key_pem, env, timeout=30.0):
    """The plaintext bytes of a v2 envelope. The MAC is checked (constant time) before anything
    is decrypted; a mismatch raises ValueError."""
    ossl = openssl()
    if not ossl:
        raise RuntimeError("openssl not found")
    wrapped = base64.b64decode(env["wrapped_key"], validate=True)
    data = base64.b64decode(env["data"], validate=True)
    fds = _Fds()
    try:
        kf = fds.add(key_pem)
        key = _run_bytes([ossl, "pkeyutl", "-decrypt", "-inkey", "/dev/fd/%d" % kf] + OAEP,
                         timeout, wrapped, fds)
    finally:
        fds.close()
    if len(key) != 64:
        raise ValueError("wrapped key has the wrong length")
    if not hmac.compare_digest(_mac(key[32:], env["week"], data), env["mac"]):
        raise ValueError("MAC mismatch")
    fds = _Fds()
    try:
        pw = fds.add(key[:32].hex().encode("ascii") + b"\n")
        return _run_bytes([ossl, "enc", "-d"] + ENC_FLAGS + ["-pass", "fd:%d" % pw],
                          timeout, data, fds)
    finally:
        fds.close()


def make_envelope(week, wrapped_b64, data_b64, mac_hex):
    """base64 of {v, week, wrapped_key, data, mac}. No sender field: GitHub shows the poster."""
    env = {"v": ENVELOPE_VERSION, "week": week, "wrapped_key": wrapped_b64, "data": data_b64,
           "mac": mac_hex}
    return base64.b64encode(json.dumps(env, sort_keys=True).encode("utf-8")).decode("ascii")


def parse_envelope(text):
    """The v2 envelope dict from a comment body or a bare base64 string; None when it is not one
    (v1 envelopes, which had no MAC, are refused)."""
    if not isinstance(text, str) or len(text) > 65536:
        return None
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if lines and lines[0] == BODY_MARKER:
        lines = lines[1:]
    elif len(lines) != 1:
        return None
    blob = "".join(ln for ln in lines if not ln.startswith("```") and " " not in ln)
    try:
        env = json.loads(base64.b64decode(blob, validate=True).decode("utf-8"))
    except Exception:
        return None
    return valid_envelope(env)


def valid_envelope(env):
    """env when it is a well-formed v2 envelope dict, else None."""
    if not isinstance(env, dict) or env.get("v") != ENVELOPE_VERSION:
        return None
    if set(env) != {"v", "week", "wrapped_key", "data", "mac"}:
        return None
    if not all(isinstance(env.get(k), str) for k in ("week", "wrapped_key", "data", "mac")):
        return None
    if not WEEK_RE.match(env["week"]) or not re.match(r"^[0-9a-f]{64}$", env["mac"]):
        return None
    if len(env["wrapped_key"]) > MAX_WRAPPED_B64 or len(env["data"]) > MAX_DATA_B64:
        return None
    return env


def comment_body(envelope_b64):
    return "%s\n\nEncrypted harness stats (only the harness admin can read it).\n\n```\n%s\n```\n" % (
        BODY_MARKER, envelope_b64)


def iso_week(dt):
    y, w, _ = _to_dt(dt).isocalendar()
    return "%04d-W%02d" % (y, w)
