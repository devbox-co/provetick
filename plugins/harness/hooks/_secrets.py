"""Shared secret checks for the harness hooks (guard-bash, egress-guard, prompt-secrets).

    from _secrets import secret_types, env_value_hit
    secret_types(text, root, label)   # ["aws-access-key-id", ...]: the TYPES found, never values
    env_value_hit(text, root)         # True when text holds a secret-named value from an env file

secret_types runs the plugin's scanner (bin/secret-scan, overridden by HARNESS_SECRET_SCAN) as
`secret-scan --stdin --path <label>` (exit 0 clean, 1 findings as `path:line: type` lines, never
the value). When the scanner is missing or fails, a small built-in pattern set plus the profile's
`secrets.extraPatterns` is used instead, so a check never silently passes.

Scope: an extraPatterns entry may carry `scope` (write, commit, prompt, egress; a name or a list).
secret_types picks the caller's scope from its label (`<prompt>` = prompt, `<WebFetch-...>`,
`<WebSearch-...>` and `<prog-args>` = egress, else write) unless one is given, and passes it to the
plugin's own scanner as `--scope` (never to a HARNESS_SECRET_SCAN replacement). An entry without a
scope, or with one that is not understood, applies everywhere.

env_value_hit compares the values of every env file (envFiles `local` and `also`, through
harness_lib.envfile.secret_values): only keys whose NAME looks secret (SECRET, KEY, TOKEN,
PASSWORD, ...), skipping public-looking names (VITE_, NEXT_PUBLIC_, ANON, PUBLISHABLE, PUBLIC,
SITE_KEY), values shorter than 12 characters, plain URLs or hosts with no credentials, UUIDs and
e-mail addresses: the project's own URL in a request is not a leak. Nothing here returns or
prints a value.
"""

import base64
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from harness_lib import hookio as io, profile  # noqa: E402

SCAN_TIMEOUT = 10.0

KEY_PLACEHOLDER = re.compile(r"(?i)x{6,}|your|example|placeholder|redacted|0{8,}|1234567890|abcdefghij")


def _real(m):
    return not KEY_PLACEHOLDER.search(m.group(0))


def _jwt_ok(m):
    """A JWT whose payload role is "anon" is a public client key by design; others count."""
    try:
        seg = m.group(0).split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)).decode("utf-8"))
        return not (isinstance(payload, dict) and payload.get("role") == "anon")
    except Exception:
        return True


LOCAL_DB_HOST = re.compile(r"(?i)^(?:localhost|127\.0\.0\.1|\[::1\]|(?:.+\.)?(?:localhost|test|example|invalid)|"
                           r"(?:.+\.)?example\.(?:com|net|org))(?::\d+)?$")
COMPOSE_HOST = re.compile(r"(?i)^(?:postgres|postgresql|db|database|mysql|mariadb|mongo|mongodb|redis|cache|"
                          r"rabbitmq|rabbit|broker|amqp)(?::\d+)?$")
DEFAULT_PW = {"postgres", "root", "guest", "admin", "mysql", "redis", "mongo", "rabbitmq"}
PLACEHOLDER_PW = re.compile(r"(?i)^(?:\$.*|<.*>|\[.*\]|\{.*\}|%.*|\*+|x+|\.\.\.|password|pass|pw|secret|"
                            r"your[_-]?password)$|your[_-]|changeme|example|placeholder|dummy|redacted|fake")
PLACEHOLDER_VALUE = re.compile(r"(?i)\$\{|\{\{|<[^>]*>|process\.env|import\.meta|Deno\.env|os\.environ|x{6,}|"
                               r"\*{3,}|\.{3}|your[_-]|your|example|placeholder|changeme|dummy|redacted|replace[_-]?me|"
                               r"^test[_-]|fake|0{8,}|1234567890|abcdefghij")
CODE_VALUE = re.compile(r"[()\[\]{}<>$`\\]|^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$|"
                        r"^(?i:true|false|null|none|undefined)$|"
                        r"^[a-z]+(?:[A-Z][a-z]+)+[0-9]*$|^[a-z]+(?:_[a-z0-9]+)+$")
NOT_SECRET_NAME = re.compile(r"_(?:ARN|NAME|ID|IDS|URL|URI|PATH|FILE|DIR|HEADER|TTL|EXPIRY|EXPIRES|TYPE|"
                             r"KIND|LENGTH|LEN|COUNT|SIZE|VERSION|REF|ENDPOINT|PREFIX)=")


def _db_url_ok(m):
    """A database URL whose password is real: not a placeholder, not on a local or reserved host,
    not a stock login on a compose service host."""
    user, pw, host = m.group(1), m.group(2), m.group(3)
    if PLACEHOLDER_PW.search(pw) or LOCAL_DB_HOST.match(host):
        return False
    return not ((pw == user or pw.lower() in DEFAULT_PW) and COMPOSE_HOST.match(host))


def _literal(value, min_len):
    """A value that reads as a literal secret, not code or a placeholder (same rule as bin/secret-scan)."""
    value = value.rstrip(".,;:")
    if len(value) < min_len or CODE_VALUE.search(value) or PLACEHOLDER_VALUE.search(value) or "://" in value:
        return False
    if value[0] in "/.#~-":
        return False
    return len(set(value)) >= 6 and re.search(r"[0-9]", value) is not None and re.search(r"[A-Za-z]", value) is not None


def _env_assign_ok(m):
    return not NOT_SECRET_NAME.search(m.group(0)) and _literal(m.group(3) or m.group(4), 12)


# Each needs 10+ key characters after its prefix, so this source file does not match itself.
BUILTIN = [
    ("anthropic-api-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), _real),
    ("openai-api-key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"), _real),
    ("stripe-secret-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"), _real),
    ("stripe-webhook-secret", re.compile(r"\bwhsec_[A-Za-z0-9+/=]{20,}"), _real),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})"), _real),
    ("slack-token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}"), _real),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), _real),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}"), _real),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}"), _jwt_ok),
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), None),
    ("twilio-api-key-sid", re.compile(r"\bSK[a-f0-9]{32}\b"), None),
    ("trello-token", re.compile(r"\bATTA[0-9a-fA-F]{64}\b"), _real),
    ("postgres-url-with-password",
     re.compile(r"(?i)\bpostgres(?:ql)?://([^\s:/@'\"`<>]*):([^\s@'\"`/]{3,})@"
                r"(\[[0-9A-Fa-f:.]+\]|[^\s/'\"`?]+?)(?=[/\s'\"`?]|$)"),
     _db_url_ok),
    ("db-url-password",
     re.compile(r"(?i)\b(?:mongodb(?:\+srv)?|mysql|rediss?|amqps?)://"
                r"([^\s:/@'\"`<>]*):([^\s@'\"`/]+)@(\[[0-9A-Fa-f:.]+\]|[^\s/'\"`?]+?)(?=[/\s'\"`?]|$)"),
     _db_url_ok),
    ("resend-api-key", re.compile(r"\bre_[A-Za-z0-9_]{20,}"),
     lambda m: re.search(r"[A-Z0-9]", m.group(0)[3:]) is not None and _real(m)),
    ("sendgrid-api-key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"), _real),
    ("password-assignment",
     re.compile(r"(?i)(passw(?:or)?d|pwd)[A-Za-z0-9_]*\s*[:=]\s*([^\s'\"`,;&]{8,})"),
     lambda m: _literal(m.group(2), 8)),
    ("secret-env-assignment",
     re.compile(r"(?<![A-Za-z0-9_])(?=[A-Z])[A-Z0-9_]*(SECRET|TOKEN|SERVICE_ROLE|API_KEY)[A-Z0-9_]*="
                r"(?:(['\"])([^\s'\"`]{12,})\2|([^\s'\"`,;&]{12,}))"),
     _env_assign_ok),
]

HIT_LINE = re.compile(r"^.*:\d+: ([A-Za-z0-9_.-]+)\s*$")
SCOPES = ("write", "commit", "prompt", "egress")


PASSWORD_ASSIGNMENT = dict((n, rx) for n, rx, _ in BUILTIN)["password-assignment"]
MASK = "********"


def mask_password_assignments(text):
    """text with each password-assignment VALUE replaced by a placeholder, unless that value is itself
    another secret shape (a key or token stays visible to the scan). Used by prompt-secrets when the
    prompt matches a profile secrets.promptAllowMarkers entry; every other pattern still runs."""
    def sub(m):
        value = m.group(2)
        if builtin_types(value):
            return m.group(0)
        start, end = m.start(2) - m.start(0), m.end(2) - m.start(0)
        return m.group(0)[:start] + MASK + m.group(0)[end:]
    return PASSWORD_ASSIGNMENT.sub(sub, text or "")


def scanner_path():
    return os.environ.get("HARNESS_SECRET_SCAN") or os.path.join(io.PLUGIN_ROOT, "bin", "secret-scan")


def _scope_applies(item, scope):
    """True when an extraPatterns entry applies in `scope` (None = every scope). A missing scope, or
    one that is not a known name or list of names, applies everywhere (never weaker)."""
    want = item.get("scope")
    if scope is None or want is None:
        return True
    names = [want] if isinstance(want, str) else want
    if not isinstance(names, list) or not names or not all(n in SCOPES for n in names):
        return True
    return scope in names


def _extra_patterns(root, scope=None):
    out = []
    try:
        extra = profile.load(root).get("secrets", {}).get("extraPatterns") or []
    except Exception:
        extra = []
    for item in extra:
        if not isinstance(item, dict) or not _scope_applies(item, scope):
            continue
        try:
            out.append((io.s(item.get("name")) or "extra-pattern", re.compile(io.s(item.get("regex"))), None))
        except re.error:
            continue
    return out


def builtin_types(text, root=None, scope=None):
    found = []
    for name, rx, ok in BUILTIN + (_extra_patterns(root, scope) if root else []):
        if name in found:
            continue
        for m in rx.finditer(text or ""):
            if ok is None or ok(m):
                found.append(name)
                break
    if "secret-env-assignment" in found and len(found) > 1:
        found.remove("secret-env-assignment")  # the same value already reported under a sharper type
    return found


def scope_of(label):
    """The scope a caller's label implies: prompt, egress or write."""
    if label == "<prompt>":
        return "prompt"
    if label.startswith(("<WebFetch-", "<WebSearch-")) or label.endswith("-args>"):
        return "egress"
    return "write"


def scan_with_tool(text, root, label, scope=None):
    """(status, types): status clean|hits|unavailable."""
    scanner = scanner_path()
    if not os.path.isfile(scanner):
        return "unavailable", []
    argv = [sys.executable, scanner, "--stdin", "--path", label]
    if scope and not os.environ.get("HARNESS_SECRET_SCAN"):
        argv += ["--scope", scope]
    rc, out, _ = io.run(argv, cwd=root, timeout=SCAN_TIMEOUT, stdin_text=text)
    if rc == 0:
        return "clean", []
    if rc == 1:
        types = []
        for line in out.splitlines():
            m = HIT_LINE.match(line.strip())
            if m:
                t = io.clean(m.group(1), 60)
                if t not in types:
                    types.append(t)
        return "hits", types or ["secret"]
    return "unavailable", []


def secret_types(text, root, label="<text>", scope=None):
    """Secret TYPES found in text (scanner first, built-in set when it is unavailable)."""
    if not (text or "").strip():
        return []
    scope = scope or scope_of(label)
    status, types = scan_with_tool(text, root, label, scope)
    if status == "unavailable":
        return builtin_types(text, root, scope)
    return types


def env_value_hit(text, root):
    """True when text contains the literal value of a secret-named key from any env file."""
    if not text:
        return False
    try:
        from harness_lib import envfile
        values = envfile.secret_values(root)
    except Exception:
        return False
    return any(value in text for value in values)


def env_lookup(name, root):
    """Value of NAME from the process env, else the env file (used only to resolve URL hosts)."""
    if name in os.environ:
        return os.environ[name]
    try:
        from harness_lib import envfile
        return envfile.read(root).get(name, "")
    except Exception:
        return ""
