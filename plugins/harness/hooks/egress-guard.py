#!/usr/bin/env python3
"""harness PreToolUse hook (WebFetch|WebSearch): no secrets in outgoing web requests.

Checks WebFetch tool_input.url and WebSearch tool_input.query. DENY when the text holds a
secret shape (bin/secret-scan types, or the built-in set; base64 runs are decoded and scanned
too) or the literal value of a
secret-named key from the env file (harness_lib.envfile; values of 12+ characters, public
names and plain URLs skipped). The reason names the type only, never the value or the key.
Anything else: no opinion.

Switch: egress_guard (off = no check; ask = prompt instead of deny).
Failure: errors.guarded(fail="closed"): a crash is logged and the call ASKS.
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_guard_decisions.py' -v
"""

import os
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
from harness_lib import hookio as io, errors, stats  # noqa: E402

FIELDS = {"WebFetch": "url", "WebSearch": "query"}
REASON_SHAPE = ("harness egress-guard: this {tool} {field} carries a secret-shaped value ({types}; "
                "value not shown). Secrets must not leave in web requests. (switch: egress_guard)")
REASON_ENV = ("harness egress-guard: this {tool} {field} carries the literal value of a secret from "
              "the env file (value and name not shown). (switch: egress_guard)")


def decide(data):
    tool = io.s(data.get("tool_name"))
    field = FIELDS.get(tool)
    ti = data.get("tool_input")
    if not field or not isinstance(ti, dict):
        return None
    text = io.s(ti.get(field))
    if not text.strip():
        return None
    root = io.project_root(data)
    io.set_switch_root(root)
    decision = io.level_decision("egress_guard", "deny")
    if not decision:
        return None
    import _secrets
    decoded = io.b64_decoded(text)
    if decoded:                   # a secret sent in base64 is still a secret
        text = text + "\n" + "\n".join(decoded)
    types = _secrets.secret_types(text, root, "<%s-%s>" % (tool, field))
    if types:
        return decision, REASON_SHAPE.format(tool=tool, field=field, types=", ".join(types[:5]))
    if _secrets.env_value_hit(text, root):
        return decision, REASON_ENV.format(tool=tool, field=field)
    return None


def main():
    _, data = io.read_input()
    if data is None:
        return
    result = decide(data)
    if result:
        io.pretool_decision(*result)
        stats.record("hook_decision", hook="egress-guard", decision=result[0],
                     rule="egress-env-value" if "from the env file" in result[1] else "egress-secret")


if __name__ == "__main__":
    errors.guarded("egress-guard", main, fail="closed")
    sys.exit(0)
