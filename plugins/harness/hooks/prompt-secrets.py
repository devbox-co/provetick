#!/usr/bin/env python3
"""harness UserPromptSubmit hook: block a prompt that contains a secret.

A pasted key, token or password would land in the transcript and in every request the model
makes from then on. When the prompt holds a secret shape (bin/secret-scan types, or the
built-in set and the profile's secrets.extraPatterns when the scanner is unavailable), the
prompt is blocked with {"decision": "block", "reason": ...}: Claude Code shows the reason to
the user and keeps the prompt out of the model's context. The reason names only the secret
TYPE, never the value, and tells the user to put the value in the env file (profile
envFiles key `local`, default .env.local) as NAME=value and to ask Claude to use NAME from there.
A prompt holding the literal VALUE of a secret-named key from that env file is blocked too
(_secrets.env_value_hit, the same rule as guard-bash egress); that reason names no key and no value.
A clean prompt, an empty prompt or bad input: no output.

Profile secrets.promptAllowMarkers (list of regex, default []): when one matches at the START of the
prompt or of any line in it (the marker is tried at offset 0 and after every newline, with re.M, so
`^` also means a line start; text in the middle of a line never counts), the
`password-assignment` pattern is skipped (its values are masked before the scan, unless a value is
itself a key or token); every other secret type and the env-value check still run. An invalid
marker regex is ignored (never a crash, which would block every prompt).

Switch: prompt_secrets (off = no check).
Failure: a crash is logged to CLAUDE_PLUGIN_DATA/errors.jsonl and the prompt is BLOCKED (fail
closed); the reason says how to switch the check off if the crash persists.
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_guard_decisions.py' -v
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
from harness_lib import hookio as io, profile, errors, stats  # noqa: E402

REASON = ("Prompt blocked: it looks like it contains a secret (type: {types}). The value was not "
          "sent to the model. Put it in {env} as NAME=value (a line of its own), then ask me to "
          "use NAME from {env}. If it is a live credential and you pasted it anywhere else, "
          "rotate it.")
REASON_ENV = ("Prompt blocked: it contains the value of a secret from {env}. The value was not sent "
              "to the model. Refer to the key by its NAME in {env} instead of pasting its value. If you "
              "pasted it anywhere else, rotate it.")
REASON_CRASH = ("Prompt blocked: the harness prompt-secrets check crashed (logged; run "
                "/harness:report). If it keeps happening, set \"prompt_secrets\": \"off\" "
                "in .claude/switches.local.json and resend.")


def decide(data):
    prompt = io.s(data.get("prompt"))
    if not prompt.strip():
        return None
    root = io.project_root(data)
    io.set_switch_root(root)
    if io.switch("prompt_secrets") == "off":
        return None
    import _secrets
    scanned = _secrets.mask_password_assignments(prompt) if _allow_marker_hit(prompt, root) else prompt
    types = _secrets.secret_types(scanned, root, "<prompt>")
    if types:
        return REASON.format(types=", ".join(types[:5]), env=_env_name(root))
    if _secrets.env_value_hit(prompt, root):
        return REASON_ENV.format(env=_env_name(root))
    return None


def _allow_marker_hit(prompt, root):
    try:
        markers = profile.load(root).get("secrets", {}).get("promptAllowMarkers") or []
    except Exception:
        return False
    if not isinstance(markers, list):
        return False
    starts = [0] + [m.end() for m in re.finditer(r"\n", prompt)]
    for marker in markers:
        if not isinstance(marker, str) or not marker:
            continue
        try:
            rx = re.compile(marker, re.M)
        except re.error:
            continue
        if any(rx.match(prompt, pos) for pos in starts):
            return True
    return False


def _env_name(root):
    return profile.load(root).get("envFiles", {}).get("local") or ".env.local"


def main():
    _, data = io.read_input()
    if data is None:
        return
    reason = decide(data)
    if reason:
        io.block(reason)
        stats.record("hook_decision", hook="prompt-secrets", rule="prompt-secret", decision="block")


def _crash_block():
    io.block(REASON_CRASH)


if __name__ == "__main__":
    errors.guarded("prompt-secrets", main, fail=_crash_block)
    sys.exit(0)
