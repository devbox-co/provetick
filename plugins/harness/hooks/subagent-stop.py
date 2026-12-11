#!/usr/bin/env python3
"""harness SubagentStop hook: hold the `verifier` agent to its fixed report format.

Input (stdin JSON): agent_type, agent_transcript_path, stop_hook_active, and possibly
last_assistant_message. Only the verifier is checked (agent_type "verifier" or a plugin-scoped
name ending in ":verifier", e.g. "harness:verifier"); every other agent gets no opinion. The
final report is, in order: the `message` input of the last SubagentHandback tool call in
agent_transcript_path (JSONL; a subagent hands its report back through that tool, and then
last_assistant_message holds only its closing line), else last_assistant_message, else the last
assistant entry with text in the transcript.

The report must contain these five sections, each as a Markdown heading (`## Files changed`)
or a bold line (`**Files changed**`, `**Files changed:**`), case-insensitive:
    Files changed / Checks run / Results per acceptance criterion / Unresolved risks /
    Out-of-scope observations
Missing any -> {"decision": "block", "reason": "... missing: ..."} and exit 0.

Stats: every finished subagent (not a re-stop after our block) records agent_run{agent_type,
model, seconds, in_tokens, out_tokens, cache_read_tokens, cache_write_tokens, usd}. The payload
carries no model, duration or usage, so they are read from agent_transcript_path
(stats.transcript_usage: numbers and the model id only, never text); a payload "model" string,
if Claude Code ever sends one, is used first. usd is the list price of the run's API calls, each
priced on its own (stats.request_usd), and feeds the per-role cost. Switch `stats` "off" records
nothing.

Switch: verifier_format; "off" = no opinion.
Loop-safe: stop_hook_active true -> no opinion. No message or bad input -> no opinion.
Failure: errors.guarded(fail="open").
Tests: cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_hooks_runtime.py' -v
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
from harness_lib import hookio as io, errors, stats  # noqa: E402

SECTIONS = [
    ("Files changed", r"files\s+changed"),
    ("Checks run", r"checks\s+run"),
    ("Results per acceptance criterion", r"results\s+per\s+acceptance\s+criteri(?:on|a)"),
    ("Unresolved risks", r"unresolved\s+risks"),
    ("Out-of-scope observations", r"out[-\s]of[-\s]scope\s+observations"),
]


def heading_re(body):
    return re.compile(
        r"^[ \t]*(?:[-*>][ \t]+)?(?:#{1,6}[ \t]+(?:\*\*|__)?|\*\*|__)[ \t]*(?:\d+[.)][ \t]*)?"
        + body + r"\b", re.I | re.M)


PATTERNS = [(name, heading_re(body)) for name, body in SECTIONS]


def missing_sections(message):
    return [name for name, rx in PATTERNS if not rx.search(message or "")]


def is_verifier(agent_type):
    return agent_type == "verifier" or agent_type.endswith(":verifier")


HANDBACK_TOOL = "SubagentHandback"
TAIL_BYTES = 2 * 1024 * 1024


def handback_message(path, max_bytes=TAIL_BYTES):
    """The `message` input of the last SubagentHandback tool call in the JSONL transcript (its
    last `max_bytes`), or None."""
    path = io.s(path)
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - max_bytes))
            blob = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    last = None
    for line in blob.splitlines():
        line = line.strip()
        if not line.startswith("{") or HANDBACK_TOOL not in line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        msg = entry.get("message") if isinstance(entry, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        for block in content if isinstance(content, list) else []:
            if isinstance(block, dict) and block.get("type") == "tool_use" and block.get("name") == HANDBACK_TOOL:
                text = (block.get("input") or {}).get("message") if isinstance(block.get("input"), dict) else None
                if isinstance(text, str) and text.strip():
                    last = text
    return last


def decide(data):
    if data.get("stop_hook_active") is True:
        return None
    io.set_switch_root(io.project_root(data))
    if io.switch("verifier_format") == "off":
        return None
    if not is_verifier(io.s(data.get("agent_type"))):
        return None
    msg = handback_message(data.get("agent_transcript_path"))
    if not msg:
        msg = data.get("last_assistant_message")
    if not (isinstance(msg, str) and msg.strip()):
        msg = io.last_assistant_text(data.get("agent_transcript_path"))
    if not msg:
        return None
    missing = missing_sections(msg)
    if not missing:
        return None
    return ("Verifier report is missing required section(s): %s. Resend the full report with "
            "these five headings: Files changed, Checks run, Results per acceptance criterion, "
            "Unresolved risks, Out-of-scope observations." % ", ".join(missing))


AGENT_TOKEN_RE = re.compile(r"[^A-Za-z0-9_.:-]")


def meta_agent_type(transcript_path):
    """agentType from the agent-<id>.meta.json Claude Code writes beside a subagent's transcript
    (only that one field is read), else ''."""
    import json
    path = io.s(transcript_path)
    if not path.endswith(".jsonl"):
        return ""
    try:
        with open(path[:-len(".jsonl")] + ".meta.json", encoding="utf-8") as fh:
            meta = json.loads(fh.read(65536))
        return io.s(meta.get("agentType")) if isinstance(meta, dict) else ""
    except (OSError, ValueError):
        return ""


def record_run(data):
    """agent_run for a subagent that finished (not a re-stop after our own block). The agent type
    is the payload's, else the meta file's. A stop with neither a type nor a readable transcript
    is not recorded: Claude Code also fires SubagentStop for its own post-turn helpers (seen
    0-3 s after a main-session Stop, with no type and no transcript); before 0.3.1 they were
    logged as 624 "unknown" runs with no model, seconds or cost."""
    if data.get("stop_hook_active") is True:
        return
    root = io.project_root(data)
    if not stats.enabled(root):
        return
    path = io.s(data.get("agent_transcript_path"))
    raw = io.s(data.get("agent_type")) or meta_agent_type(path)
    fields = stats.transcript_usage(path)
    if stats.v_model(data.get("model")):
        fields["model"] = data["model"]
    if not raw and not fields:
        return
    agent = AGENT_TOKEN_RE.sub("-", raw)[:64].strip("-") or "unknown"
    stats.record("agent_run", root=root, agent_type=agent, **fields)
    stats.record_transcript_faults(path, root)   # hooks cut off or failing inside the subagent


def main():
    _, data = io.read_input()
    if data is None:
        return
    record_run(data)
    reason = decide(data)
    if reason:
        io.block(reason)
        stats.record("hook_decision", hook="subagent-stop", rule="verifier-format", decision="block")


if __name__ == "__main__":
    errors.guarded("subagent-stop", main, fail="open")
    sys.exit(0)
