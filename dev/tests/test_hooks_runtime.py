"""Runtime tests of the harness hooks: hooks.json wiring, the hook processes (JSON on stdin and
stdout, bad input, agent_id), crash handling (logged; security hooks fail closed, the others fail
open), the session-start banner, completion-gate, subagent-stop and the lib helpers they use.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_hooks_runtime.py' -v
The decisions themselves (what asks, denies or blocks) are rows in test_guard_decisions.py; this
file runs a hook as a subprocess only where the process is what is tested. Each test copies a
template git repo (built once) with .claude/harness-profile.json; bin tools other agents own
(secret-scan, ticket-state) are stubbed through HARNESS_SECRET_SCAN / HARNESS_TICKET_STATE;
CLAUDE_PLUGIN_DATA is a temp dir. Secret samples are built by concatenation. No network.
"""

import datetime
import importlib.util
import io as stdio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
HOOKS = os.path.join(PLUGIN, "hooks")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
sys.path.insert(0, HOOKS)

from harness_lib import hookio, errors  # noqa: E402


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HOOKS, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = _load("rt_completion_gate", "completion-gate.py")

AWS_KEY = "AKIA" + "QX7RT2LM9PZ4WK3N"

TICKET_STUB = r'''
import json, os, sys
# the checkout it serves, in bin/ticket-state find_root's order; <root>/.stub-tickets.json, when
# present, is that checkout's data, else the shared stubs/tickets.json
root = os.environ.get("TICKET_STATE_ROOT") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
own = os.path.join(root, ".stub-tickets.json")
cfg = json.load(open(own if os.path.isfile(own) else
                     os.path.join(os.path.dirname(os.path.abspath(__file__)), "tickets.json")))
a = sys.argv[1:]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "calls.log"), "a") as log:
    log.write(" ".join(a) + "\n")
if a[:1] == ["list"] and "--mine" in a and "mine_sleep" in cfg:
    import time
    time.sleep(cfg["mine_sleep"])
if a[:1] == ["list"] and "--mine" in a and "mine_rc" in cfg:
    sys.exit(cfg["mine_rc"])
if a[:1] == ["list"] and "--mine" in a and "mine" in cfg:
    print(json.dumps(cfg["mine"]))
    sys.exit(0)
if a[:1] == ["list"]:
    print(json.dumps(cfg.get("tickets", [])))
    sys.exit(0)
if a[:1] == ["done-check"]:
    r = cfg.get("checks", {}).get(a[1], {"rc": 1, "out": "done-check %s: no such ticket\n" % a[1]})
    sys.stdout.write(r.get("out", ""))
    sys.exit(r["rc"])
if a[:1] == ["summary"]:
    print("\n".join(cfg.get("summary", [])))
    sys.exit(cfg.get("summary_rc", 0))
sys.exit(2)
'''

SCAN_STUB = r'''
import os, sys
a = sys.argv[1:]
if "--staged" in a:
    sys.exit(0)
if "--stdin" in a:
    data = sys.stdin.read()
    path = a[a.index("--path") + 1] if "--path" in a else "<stdin>"
    hits = ["%s:%d: fake-secret" % (path, n) for n, l in enumerate(data.splitlines(), 1) if "FAKESECRET" in l]
    print("\n".join(hits))
    sys.exit(1 if hits else 0)
sys.exit(2)
'''

DOC_LOCATIONS = {"allow_new_md": ["docs/current/**", "README.md", "src/**/README.md"],
                 "frozen_ask": ["docs/v1/**"]}
PROFILE = {"minVersion": "0.0.0", "paths": {"work": "docs/work"}, "mainBranches": ["main"]}
TEMPLATE = {}


def setUpModule():
    root = os.path.realpath(tempfile.mkdtemp(prefix="harness-rt-template-"))
    subprocess.run(["git", "init", "-q", root], check=True)
    subprocess.run(["git", "-C", root, "symbolic-ref", "HEAD", "refs/heads/feat/x"], check=True)
    subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit", "-q",
                    "--allow-empty", "-m", "init"], check=True)
    TEMPLATE["root"] = root
    TEMPLATE["head"] = subprocess.run(["git", "-C", root, "rev-parse", "--short", "HEAD"], capture_output=True,
                                      text=True).stdout.strip()


def tearDownModule():
    shutil.rmtree(TEMPLATE["root"], ignore_errors=True)


class Fixture(object):
    def __init__(self, files=None, prof=PROFILE):
        base = os.path.realpath(tempfile.mkdtemp(prefix="harness-rt-"))
        self.root = os.path.join(base, "repo")
        self.base = base
        shutil.copytree(TEMPLATE["root"], self.root, symlinks=True)
        self.data = os.path.join(self.root, ".plugin-data")
        os.makedirs(self.data)
        self.write(".claude/doc-locations.json", json.dumps(DOC_LOCATIONS))
        if prof is not None:
            self.write(".claude/harness-profile.json", json.dumps(prof))
        self.stubs = os.path.join(self.root, "stubs")
        self.write("stubs/ticket-state", TICKET_STUB)
        self.write("stubs/secret-scan", SCAN_STUB)
        for rel, content in (files or {}).items():
            self.write(rel, content)

    def write(self, rel, content):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def tickets(self, **cfg):
        self.write("stubs/tickets.json", json.dumps(cfg))

    def switches(self, **values):
        self.write(".claude/switches.json", json.dumps(values))

    def errors_log(self):
        p = os.path.join(self.data, "errors.jsonl")
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def cleanup(self):
        shutil.rmtree(self.base, ignore_errors=True)

    def env(self, extra=None):
        e = {k: v for k, v in os.environ.items()
             if not k.startswith("HARNESS_") and k not in ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT")}
        e["CLAUDE_PROJECT_DIR"] = self.root
        e["HARNESS_SWITCHES"] = "defaults"
        e["CLAUDE_PLUGIN_DATA"] = self.data
        e["HARNESS_SECRET_SCAN"] = os.path.join(self.stubs, "secret-scan")
        e["HARNESS_TICKET_STATE"] = os.path.join(self.stubs, "ticket-state")
        e.update(extra or {})
        return e

    def run(self, hook, payload, env=None, raw=None):
        stdin = raw if raw is not None else json.dumps(payload)
        proc = subprocess.run([sys.executable, os.path.join(HOOKS, hook)], input=stdin, capture_output=True,
                              text=True, timeout=60, cwd=self.root, env=self.env(env))
        return proc.returncode, proc.stdout, proc.stderr


class HookTestCase(unittest.TestCase):
    files = None
    prof = PROFILE

    def setUp(self):
        self.fx = Fixture(self.files, self.prof)

    def tearDown(self):
        self.fx.cleanup()

    def pretool(self, hook, tool, tool_input, env=None, extra=None):
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "cwd": self.fx.root}
        payload.update(extra or {})
        code, out, err = self.fx.run(hook, payload, env)
        self.assertEqual(code, 0, err)
        return json.loads(out) if out.strip() else None

    def stop(self, hook, payload, env=None):
        code, out, err = self.fx.run(hook, payload, env)
        self.assertEqual(code, 0, err)
        if not out.strip():
            return None, ""
        data = json.loads(out)
        return data["decision"], data["reason"]


# ------------------------------------------------------------------------------------------
# hooks.json wiring
# ------------------------------------------------------------------------------------------

class WiringTests(unittest.TestCase):
    def test_hooks_json(self):
        with open(os.path.join(HOOKS, "hooks.json")) as fh:
            cfg = json.load(fh)["hooks"]
        self.assertEqual(cfg["SessionStart"][0]["matcher"], "startup|resume|compact")
        pre = {h["matcher"]: [x["command"] for x in h["hooks"]] for h in cfg["PreToolUse"]}
        self.assertIn("guard-bash.py", pre["Bash"][0])
        self.assertIn("detect-secrets.py", pre["Bash"][1])
        self.assertIn("guard-files.py", pre["Edit|MultiEdit|Write|NotebookEdit"][0])
        self.assertIn("detect-secrets.py", pre["Edit|MultiEdit|Write|NotebookEdit"][1])
        self.assertIn("egress-guard.py", pre["WebFetch|WebSearch"][0])
        self.assertEqual(len(pre["Read|Grep|Glob"]), 1)          # read-protected paths only
        self.assertIn("guard-files.py", pre["Read|Grep|Glob"][0])
        self.assertIn("prompt-secrets.py", cfg["UserPromptSubmit"][0]["hooks"][0]["command"])
        self.assertIn("completion-gate.py", cfg["Stop"][0]["hooks"][0]["command"])
        self.assertIn("subagent-stop.py", cfg["SubagentStop"][0]["hooks"][0]["command"])
        for event in cfg.values():
            for group in event:
                for h in group["hooks"]:
                    self.assertEqual(h["type"], "command")
                    self.assertTrue(h["command"].startswith('python3 "${CLAUDE_PLUGIN_ROOT}/hooks/'), h)
                    script = h["command"].split("/hooks/")[1].rstrip('"')
                    self.assertTrue(os.path.isfile(os.path.join(HOOKS, script)), script)
                    self.assertGreater(h["timeout"], 0)

    def test_no_supervisor_and_no_post_tool_wiring(self):
        with open(os.path.join(HOOKS, "hooks.json")) as fh:
            raw = fh.read()
        cfg = json.loads(raw)["hooks"]
        self.assertNotIn("post-tool", raw)
        self.assertNotIn("supervisor", raw.lower())
        for name in ("PostToolUse", "PostToolUseFailure"):
            self.assertNotIn(name, cfg)
        self.assertEqual(len(cfg["SubagentStop"]), 1)
        self.assertEqual([h["type"] for g in cfg["SubagentStop"] for h in g["hooks"]], ["command"])
        self.assertFalse(os.path.exists(os.path.join(HOOKS, "post-tool.py")))

    def test_plugin_manifest_and_bin_tools(self):
        with open(os.path.join(PLUGIN, ".claude-plugin", "plugin.json")) as fh:
            self.assertRegex(json.load(fh)["version"], r"^\d+\.\d+\.\d+")
        for tool in ("ticket-state", "verify", "secret-scan", "harness-eval", "harness-env", "harness-init",
                     "harness-setup", "harness-statusline", "harness-learn", "harness-check", "harness-bootstrap"):
            self.assertTrue(os.access(os.path.join(PLUGIN, "bin", tool), os.X_OK), tool)


# ------------------------------------------------------------------------------------------
# lib glob + transcript helpers used by the hooks
# ------------------------------------------------------------------------------------------

class ClaudeCodeVersionTests(unittest.TestCase):
    def test_claude_code_version_sources(self):
        from unittest import mock
        from harness_lib import watch
        tmp = tempfile.mkdtemp()
        stub = os.path.join(tmp, "claude-stub")
        with open(stub, "w") as fh:
            fh.write("#!/bin/sh\necho '2.3.4 (Claude Code)'\n")
        os.chmod(stub, 0o755)
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_EXECPATH": stub, "AI_AGENT": ""}):
            self.assertEqual(watch.claude_code_version(timeout=20), "2.3.4")
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_EXECPATH": "", "AI_AGENT": "claude-code_2-1-337_agent"}), \
                mock.patch("shutil.which", return_value=None):
            self.assertEqual(watch.claude_code_version(), "2.1.337")
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_EXECPATH": "", "AI_AGENT": "other"}), \
                mock.patch("shutil.which", return_value=None):
            self.assertIsNone(watch.claude_code_version())


class LibHelperTests(unittest.TestCase):
    def test_double_star(self):
        m = hookio.glob_match
        self.assertTrue(m("docs/current/a.md", "docs/current/**"))
        self.assertTrue(m("docs/current/x/y/z.md", "docs/current/**"))
        self.assertFalse(m("docs/current0/a.md", "docs/current/**"))
        self.assertTrue(m("src/README.md", "src/**/README.md"))
        self.assertTrue(m("src/a/b/README.md", "src/**/README.md"))
        self.assertFalse(m("src/a/NOTES.md", "src/**/README.md"))
        self.assertTrue(m(".claude/settings.local.json", ".claude/settings*.json"))
        self.assertTrue(m(".claude/hooks/a/b.py", ".claude/hooks/**"))

    def test_last_assistant_text(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "t.jsonl")
            with open(p, "w") as fh:
                fh.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [
                    {"type": "text", "text": "first"}]}}) + "\n")
                fh.write("not json\n")
                fh.write(json.dumps({"role": "assistant", "content": "plain"}) + "\n")
            self.assertEqual(hookio.last_assistant_text(p), "plain")
        finally:
            shutil.rmtree(d)


# ------------------------------------------------------------------------------------------
# The PreToolUse / UserPromptSubmit hook processes: JSON out, bad input, agent_id
# ------------------------------------------------------------------------------------------

class PreToolProcessTests(HookTestCase):
    files = {".claude/settings.json": "{}\n"}

    def bash(self, stdin):
        code, out, err = self.fx.run("guard-bash.py", None, raw=stdin)
        self.assertEqual(code, 0, err)
        return out

    def test_guard_files_read_tools_as_a_process(self):
        """Read|Grep|Glob run guard-files on every read: no profile entry = no output, odd inputs never
        crash (a crash would ask on every read), a read-protected key = deny JSON."""
        home = os.path.join(self.fx.base, "home")
        os.makedirs(os.path.join(home, ".config", "example-app"))
        env = {"HOME": home}
        for tool, ti in (("Read", {"file_path": "x"}), ("Grep", {"pattern": "x"}), ("Glob", {"pattern": "**/*"}),
                         ("Read", {}), ("Grep", {"path": 3}), ("Glob", {"pattern": None})):
            self.assertIsNone(self.pretool("guard-files.py", tool, ti, env=env), (tool, ti))
        self.fx.write(".claude/harness-profile.json", json.dumps({"guards": {"protectedPaths": [
            {"id": "key", "glob": "~/.config/example-app/cli-grant.key", "decision": "deny", "read": True,
             "reason": "a signing key"}]}}))
        for tool, ti in (("Read", {"file_path": "x"}), ("Grep", {"pattern": "x"}), ("Glob", {"pattern": "**/*"}),
                         ("Read", {}), ("Grep", {"path": 3}), ("Glob", {"pattern": None})):
            self.assertIsNone(self.pretool("guard-files.py", tool, ti, env=env), (tool, ti))
        searches = (("Grep", {"pattern": "x", "path": home}),
                    ("Glob", {"pattern": "*.key", "path": os.path.join(home, ".config", "example-app")}))
        for tool, ti in searches:      # a search above the key while it does not exist reads nothing
            self.assertIsNone(self.pretool("guard-files.py", tool, ti, env=env), (tool, ti))
        with open(os.path.join(home, ".config", "example-app", "cli-grant.key"), "w") as fh:
            fh.write("not a real key\n")
        for tool, ti in (("Read", {"file_path": "~/.config/example-app/cli-grant.key"}),) + searches:
            hso = self.pretool("guard-files.py", tool, ti, env=env)["hookSpecificOutput"]
            self.assertEqual(hso["permissionDecision"], "deny", tool)
            self.assertIn("harness protected path `key`", hso["permissionDecisionReason"])
        self.assertEqual(self.fx.errors_log(), [])

    def test_guard_bash_deny_and_ask_json(self):
        out = self.bash(json.dumps({"tool_name": "Bash", "tool_input": {"command": "git reset --hard"},
                                    "cwd": self.fx.root}))
        hso = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hso["hookEventName"], "PreToolUse")
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertIn("`! git reset --hard`.", hso["permissionDecisionReason"])
        # R1 (0.3.1): an uncertain rule (git stash in the main session) prints nothing at all
        self.assertEqual(self.bash(json.dumps({"tool_name": "Bash", "tool_input": {"command": "git stash"},
                                               "cwd": self.fx.root})), "")
        self.fx.write(".claude/harness-profile.json", json.dumps({"mainBranches": ["main"]}))
        out = self.bash(json.dumps({"tool_name": "Bash", "cwd": self.fx.root,
                                    "tool_input": {"command": "git push origin main"}}))
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_guard_bash_routine_bad_input_and_other_tools_print_nothing(self):
        for cmd in ("git commit -m wip", "git push -u origin feat/x", "git stash list"):
            self.assertEqual(self.bash(json.dumps({"tool_name": "Bash", "cwd": self.fx.root,
                                                   "tool_input": {"command": cmd}})), "", cmd)
        for stdin in ("", "not json", "[1, 2]", '{"tool_input": "git stash"}', '{"tool_input": {"command": 5}}',
                      json.dumps({"tool_name": "Write", "tool_input": {"command": "git stash"}})):
            self.assertEqual(self.bash(stdin), "", stdin)

    def test_guard_bash_reads_agent_id(self):
        cmd = "ticket-state approve T-1 plan --user-quote 'go'"
        out = self.bash(json.dumps({"tool_name": "Bash", "cwd": self.fx.root, "tool_input": {"command": cmd},
                                    "agent_id": "a1", "agent_type": "worker"}))
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        out = self.bash(json.dumps({"tool_name": "Bash", "cwd": self.fx.root, "tool_input": {"command": cmd}}))
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_guard_files_ask_and_note_in_one_object(self):
        code, out, err = self.fx.run("guard-files.py", {"tool_name": "Write", "cwd": self.fx.root, "tool_input": {
            "file_path": os.path.join(self.fx.root, ".claude/hooks/NOTES.md"), "content": "x"}})
        self.assertEqual(code, 0, err)
        self.assertEqual(len(out.strip().splitlines()), 1)
        hso = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "ask")
        self.assertIn("new Markdown file", hso["additionalContext"])

    def test_guard_files_note_is_context_and_system_message(self):
        out = self.pretool("guard-files.py", "Write", {"file_path": os.path.join(self.fx.root, "docs/new-plan.md"),
                                                        "content": "# t\n"})
        hso = out["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", hso)
        self.assertIn("new Markdown file outside the allowed doc locations", hso["additionalContext"])
        self.assertIn("docs/new-plan.md", out["systemMessage"])

    def test_bad_input_prints_nothing(self):
        for hook in ("guard-files.py", "detect-secrets.py", "egress-guard.py", "prompt-secrets.py"):
            for raw in ("", "not json", "[]", '{"tool_name": "Write", "tool_input": "x"}'):
                code, out, _ = self.fx.run(hook, None, raw=raw)
                self.assertEqual((code, out), (0, ""), (hook, raw))

    def test_detect_secrets_and_egress_deny_json(self):
        out = self.pretool("detect-secrets.py", "Write", {"file_path": os.path.join(self.fx.root, "src/a.ts"),
                                                          "content": "x\nkey = 'FAKESECRET'\n"})
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertIn("src/a.ts:2: fake-secret", hso["permissionDecisionReason"])
        out = self.pretool("egress-guard.py", "WebFetch", {"url": "https://x.dev.example/?k=" + AWS_KEY, "prompt": "p"},
                           env={"HARNESS_SECRET_SCAN": os.path.join(self.fx.root, "no-scanner")})
        hso = out["hookSpecificOutput"]
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertNotIn(AWS_KEY, hso["permissionDecisionReason"])

    def test_prompt_secrets_block_json(self):
        decision, reason = self.stop("prompt-secrets.py", {"hook_event_name": "UserPromptSubmit", "cwd": self.fx.root,
                                                           "prompt": "use this key %s please" % AWS_KEY},
                                     env={"HARNESS_SECRET_SCAN": os.path.join(self.fx.root, "no-scanner")})
        self.assertEqual(decision, "block")
        self.assertIn("aws-access-key-id", reason)
        self.assertNotIn(AWS_KEY, reason)


# ------------------------------------------------------------------------------------------
# Self-healing: a crash is logged (never its message); security hooks ask or block, the rest
# fail open. The fail mode tested here is the one each hook's __main__ / entry() uses.
# ------------------------------------------------------------------------------------------

class CrashTests(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.mkdtemp(prefix="harness-crash-")
        self.old = os.environ.get("CLAUDE_PLUGIN_DATA")
        os.environ["CLAUDE_PLUGIN_DATA"] = self.data

    def tearDown(self):
        if self.old is None:
            os.environ.pop("CLAUDE_PLUGIN_DATA", None)
        else:
            os.environ["CLAUDE_PLUGIN_DATA"] = self.old
        shutil.rmtree(self.data, ignore_errors=True)

    def log(self):
        with open(os.path.join(self.data, "errors.jsonl")) as fh:
            return [json.loads(l) for l in fh if l.strip()]

    def crash(self, file, target, payload, call=None):
        """Run a hook's real entry with `target` raising; return stdout. The error is logged under the
        hook's name and the log never holds the exception message."""
        name = file[:-3]
        mod = _load("crash_" + name.replace("-", "_"), file)
        saved = getattr(mod, target), sys.stdin, sys.stdout
        out = stdio.StringIO()

        def boom(*a, **k):
            raise KeyError("synthetic-value")
        setattr(mod, target, boom)
        sys.stdin = stdio.StringIO(json.dumps(payload))
        sys.stdout = out
        try:
            with self.assertRaises(SystemExit) as cm:
                (call or (lambda: errors.guarded(name, mod.main, fail=self.fail_mode(file, mod))))()
        finally:
            setattr(mod, target, saved[0])
            sys.stdin, sys.stdout = saved[1], saved[2]
        self.assertEqual(cm.exception.code, 0)
        line = self.log()[-1]
        self.assertEqual(line["component"], name)
        self.assertEqual(line["error"], "KeyError")
        self.assertNotIn("synthetic-value", json.dumps(line))
        return out.getvalue(), mod

    def fail_mode(self, file, mod):
        """The fail= argument the hook's own __main__ passes to errors.guarded."""
        with open(os.path.join(HOOKS, file)) as fh:
            m = re.search(r'errors\.guarded\("%s", main, fail=([\w"]+)\)' % re.escape(file[:-3]), fh.read())
        self.assertIsNotNone(m, file)
        arg = m.group(1)
        return arg.strip('"') if arg.startswith('"') else getattr(mod, arg)

    def test_entry_functions_fail_closed(self):
        for file, target, tool in (("guard-bash.py", "evaluate", "Bash"), ("guard-files.py", "decide", "Write")):
            mod = _load("entry2_" + file[:-3].replace("-", "_"), file)
            saved = getattr(mod, target), sys.stdin, sys.stdout
            out = stdio.StringIO()

            def boom(*a, **k):
                raise RuntimeError("synthetic in /srv/app/x.py: 'value'")   # fails errors.safe_message
            setattr(mod, target, boom)
            sys.stdin = stdio.StringIO(json.dumps({"tool_name": tool, "tool_input": {"command": "ls", "file_path": "x"}}))
            sys.stdout = out
            try:
                with self.assertRaises(SystemExit) as cm:
                    mod.entry()
            finally:
                setattr(mod, target, saved[0])
                sys.stdin, sys.stdout = saved[1], saved[2]
            self.assertEqual(cm.exception.code, 0)
            self.assertEqual(json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"], "ask", file)
            self.assertEqual(self.log()[-1]["error"], "RuntimeError")
            self.assertNotIn("synthetic", json.dumps(self.log()[-1]))

    def test_detect_secrets_and_egress_guard_ask(self):
        for file in ("detect-secrets.py", "egress-guard.py"):
            out, _ = self.crash(file, "decide", {"tool_name": "Write", "tool_input": {"file_path": "x"}})
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask", file)

    def test_prompt_secrets_blocks(self):
        out, _ = self.crash("prompt-secrets.py", "decide", {"prompt": "x"})
        payload = json.loads(out)
        self.assertEqual(payload["decision"], "block")
        self.assertIn("prompt_secrets", payload["reason"])

    def test_subagent_stop_and_completion_gate_fail_open(self):
        for file in ("subagent-stop.py", "completion-gate.py"):
            out, mod = self.crash(file, "decide", {"hook_event_name": "Stop", "last_assistant_message": "T-1 is done."})
            self.assertEqual(self.fail_mode(file, mod), "open")
            self.assertEqual(out, "", file)

    def test_session_start_fails_open(self):
        out, mod = self.crash("session-start.py", "Clock", {"source": "startup"})
        self.assertEqual(self.fail_mode("session-start.py", mod), "open")
        self.assertEqual(out, "")

    def test_session_start_part_failure_keeps_the_rest_of_the_banner(self):
        mod = _load("crash_part_session_start", "session-start.py")
        saved = mod.git_line, sys.stdin, sys.stdout
        out = stdio.StringIO()

        def boom(*a, **k):
            raise ValueError("synthetic-value at /srv/app 'x'")   # fails errors.safe_message
        mod.git_line = boom
        sys.stdin = stdio.StringIO(json.dumps({"source": "startup"}))
        sys.stdout = out
        env = {"HARNESS_SWITCHES": "defaults", "CLAUDE_PROJECT_DIR": self.data,
               "HARNESS_TICKET_STATE": os.path.join(self.data, "no-ticket-state")}
        old = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        try:
            errors.guarded("session-start", mod.main, fail="open")
        finally:
            mod.git_line, sys.stdin, sys.stdout = saved
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertIn("AUTONOMY:", out.getvalue())
        self.assertEqual(self.log()[-1]["component"], "session-start")
        self.assertNotIn("synthetic-value", json.dumps(self.log()[-1]))


# ------------------------------------------------------------------------------------------
# session-start.py
# ------------------------------------------------------------------------------------------

class SessionStartTests(HookTestCase):
    def start(self, env=None, source="startup"):
        code, out, err = self.fx.run("session-start.py", {"hook_event_name": "SessionStart",
                                                          "source": source, "cwd": self.fx.root}, env)
        self.assertEqual(code, 0, err)
        self.assertNotIn("Traceback", out + err)
        return out.splitlines()

    def test_short_banner(self):
        self.fx.tickets(mine=[{"id": "T-7", "status": "active", "phase": "implement", "next_action": "fix x"}],
                        tickets=[{"id": "T-9", "status": "active", "phase": "plan"}])
        lines = self.start()
        self.assertEqual(lines[0], "[harness] feat/x@" + TEMPLATE["head"])
        self.assertIn("T-7 active/implement: next: fix x", lines)
        self.assertIn("AUTONOMY: off", lines)
        self.assertFalse(any("T-9" in l for l in lines))  # other developers' tickets
        self.assertFalse(any("switch" in l.lower() for l in lines))
        # plus at most one stats notice a day
        self.assertLessEqual(len([l for l in lines if not l.startswith("harness stats:")]), 4)
        self.assertLessEqual(len([l for l in lines if l.startswith("harness stats:")]), 1)

    def test_tickets_capped_at_three_lines(self):
        self.fx.tickets(mine=[{"id": "T-%d" % i, "status": "active", "phase": "plan"} for i in range(10)])
        lines = self.start()
        tl = [l for l in lines if l.startswith("T-") or l.startswith("...")]
        self.assertEqual(len(tl), 3)
        self.assertIn("... and 8 more (ticket-state list --mine)", lines)

    def test_summary_fallback_drops_other_developers(self):
        self.fx.tickets(mine_rc=2, summary=["T-1 active/plan risk=low verify=none next: x",
                                            "3 active tickets of other developers hidden (summary --all-owners)"])
        lines = self.start()
        self.assertIn("T-1 active/plan risk=low verify=none next: x", lines)
        self.assertFalse(any("other developers" in l for l in lines))

    def test_autonomy_on(self):
        self.fx.switches(autonomy="on", install_guard="off")
        lines = self.start()
        self.assertIn("AUTONOMY: on", lines)
        self.assertFalse(any("install_guard" in l for l in lines))

    def test_missing_profile(self):
        os.remove(os.path.join(self.fx.root, ".claude", "harness-profile.json"))
        self.assertIn("no .claude/harness-profile.json: run harness-init", self.start())

    def test_min_version_warning(self):
        self.fx.write(".claude/harness-profile.json", json.dumps({"minVersion": "999.0.0"}))
        line = [l for l in self.start() if "minVersion" in l]
        self.assertEqual(len(line), 1)
        self.assertIn("999.0.0", line[0])
        self.assertIn("claude plugin update harness@", line[0])

    def test_error_count_since_last_session(self):
        self.assertFalse(any("hook error" in l for l in self.start()))
        with open(os.path.join(self.fx.data, "errors.jsonl"), "a") as fh:
            fh.write(json.dumps({"at": "2999-01-01T00:00:00Z", "component": "guard-bash", "error": "X"}) + "\n")
            fh.write(json.dumps({"at": "1999-01-01T00:00:00Z", "component": "old", "error": "X"}) + "\n")
        lines = self.start(source="compact")
        self.assertTrue(any("1 hook error since the last session" in l and "/harness:report" in l and "improve-harness" not in l
                            for l in lines), lines)

    def _pinned_keys_dir(self):
        """A temp keys folder with a real public key and its pin, so key status is "ok"
        (without a key nobody is asked to opt in)."""
        import subprocess
        keys = os.path.join(self.fx.data, "keys")
        os.makedirs(keys, exist_ok=True)
        priv = os.path.join(keys, "admin.key")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", priv], check=True, capture_output=True)
        pub = os.path.join(keys, "stats-admin.pub")
        subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
        os.remove(priv)
        sys.path.insert(0, os.path.join(PLUGIN, "lib"))
        from harness_lib import stats as _stats
        with open(pub, "rb") as fh:
            fp = _stats.pubkey_fingerprint(fh.read())
        with open(os.path.join(keys, "stats-admin.fingerprint"), "w") as fh:
            fh.write(fp + "\n")
        return keys

    def test_stats_notice_once_a_day_and_never_with_stats_off(self):
        # a loaded machine can exceed the 300 ms budget; the test-mode override keeps this stable
        slow = {"HARNESS_TEST_MODE": "1", "HARNESS_STATUS_BUDGET": "2.5",
                "HARNESS_STATS_KEYS_DIR": self._pinned_keys_dir()}
        self.start = lambda env=None, source="startup", _start=self.start: _start(dict(slow, **(env or {})), source)
        lines = [l for l in self.start() if l.startswith("harness stats:")]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("not sharing", lines[0])
        self.assertIn('"${H}bin/harness-report" consent --yes', lines[0])
        self.assertIn("in a terminal (VS Code: Ctrl+` opens one)", lines[0])
        self.assertIn("(terminal Claude Code: `! harness-report consent --yes`)", lines[0])
        self.assertFalse(any(l.startswith("harness stats:") for l in self.start(source="resume")))
        with open(os.path.join(self.fx.data, "stats-notice.json")) as fh:
            self.assertEqual(json.load(fh)["shown_on"], datetime.date.today().isoformat())
        with open(os.path.join(self.fx.data, "stats-notice.json"), "w") as fh:
            json.dump({"shown_on": "2000-01-01"}, fh)
        self.assertTrue(any(l.startswith("harness stats:") for l in self.start()))
        os.remove(os.path.join(self.fx.data, "stats-notice.json"))
        self.fx.switches(stats="off")
        self.assertFalse(any(l.startswith("harness stats:") for l in self.start()))
        self.assertFalse(os.path.exists(os.path.join(self.fx.data, "stats-notice.json")))

    def test_refused_feedback_line_once_a_day_and_never_with_stats_off(self):
        d = os.path.join(self.fx.data, "stats", "feedback-outbox", "refused")
        self.assertFalse(any(l.startswith("harness feedback:") for l in self.start()))
        os.makedirs(d)
        with open(os.path.join(d, "0123456789ab.json"), "w") as fh:
            json.dump({"id": "0123456789ab", "kind": "idea", "title": "x"}, fh)
        lines = [l for l in self.start() if l.startswith("harness feedback:")]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("1 queued item(s) refused by the privacy check", lines[0])
        self.assertIn("harness-report feedback --list", lines[0])
        self.assertFalse(any(l.startswith("harness feedback:") for l in self.start()))  # once a day
        with open(os.path.join(self.fx.data, "feedback-notice.json"), "w") as fh:
            json.dump({"shown_on": "2000-01-01"}, fh)
        self.fx.switches(stats="off")
        self.assertFalse(any(l.startswith("harness feedback:") for l in self.start()))
        self.fx.switches(stats="on")
        self.assertTrue(any(l.startswith("harness feedback:") for l in self.start()))

    def test_stats_notice_lines(self):
        mod = _load("rt_session_start", "session-start.py")
        line = mod.stats_notice_line
        self.assertIsNone(line("harness stats: consent yes, last sent 2026-12-01, key ok"))
        self.assertIsNone(line("harness stats: consent yes, last sent never, key missing"))
        self.assertIsNone(line("harness stats: status unavailable"))
        self.assertIsNone(line(None))
        # no admin key yet: nothing can be sent, so nobody is asked to opt in
        self.assertIsNone(line("harness stats: consent no, last sent never, key missing"))
        self.assertIsNone(line("harness stats: consent no, last sent never, key unpinned"))
        self.assertIn("not sharing", line("harness stats: consent no, last sent never, key ok"))
        self.assertIn("out of date", line("harness stats: consent stale, last sent never, key ok"))
        for key in ("mismatch", "bad"):
            got = line("harness stats: consent yes, last sent never, key %s" % key)
            self.assertIn("does not match its pinned fingerprint (%s)" % key, got)
        for text in (line("harness stats: consent no, last sent never, key ok"),
                     line("harness stats: consent stale, last sent never, key ok")):
            self.assertLessEqual(len(text), 300)
        # over the budget: skipped, nothing raised
        with mock.patch.object(mod, "_status_text", side_effect=lambda: time.sleep(1) or "x"):
            self.assertIsNone(mod.stats_status(budget=0.05))
        with mock.patch.object(mod, "_status_text", side_effect=OSError("x")), \
                mock.patch.object(mod.errors, "record") as rec:
            self.assertIsNone(mod.stats_status())
            self.assertEqual(rec.call_args[0][0], "session-start:stats-status")

    def test_garbage_input(self):
        code, out, _ = self.fx.run("session-start.py", None, raw="garbage")
        self.assertEqual(code, 0)
        self.assertIn("AUTONOMY: off", out)


# ------------------------------------------------------------------------------------------
# completion-gate.py
# ------------------------------------------------------------------------------------------

class ClaimTests(unittest.TestCase):
    def test_claims(self):
        c = gate.claimed_ids
        self.assertEqual(c("T-12 is done."), ["T-12"])
        self.assertEqual(c("T-12 is complete and ready to merge."), ["T-12"])
        self.assertEqual(c("T-12 is not done yet."), [])
        self.assertEqual(c("T-9 is not done yet; next step is the fix."), [])
        self.assertEqual(c("T-12 is done, but T-13 is not done."), ["T-12"])
        self.assertEqual(c("T-1, T-2 are finished."), ["T-1", "T-2"])
        self.assertEqual(c("T-12 is done but not verified."), [])
        self.assertEqual(c("I looked at T-12. Everything else is done."), [])
        self.assertEqual(c("T-12 is blocked; T-13 is all set."), ["T-13"])
        self.assertEqual(c("T-5 status: done-pending"), [])
        self.assertEqual(c(""), [])
        self.assertEqual(c("PT-4 is done."), [])
        self.assertEqual(c("PT-4 is done.", "PT"), ["PT-4"])


class CompletionGateTests(HookTestCase):
    def gate(self, msg=None, transcript=None, active=False, env=None):
        payload = {"hook_event_name": "Stop", "stop_hook_active": active, "cwd": self.fx.root,
                   "transcript_path": transcript or os.path.join(self.fx.root, "none.jsonl")}
        if msg is not None:
            payload["last_assistant_message"] = msg
        return self.stop("completion-gate.py", payload, env)

    def ticket_file(self, tid, tiers="app"):
        self.fx.write("docs/work/active/%s.md" % tid, "---\nid: %s\nverify_tiers: %s\n---\n# x\n" % (tid, tiers))

    def test_done_pending_failing_blocks(self):
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify",
                                  "verify_tiers": ["harness", "app"]},
                                 {"id": "T-8", "status": "active", "phase": "implement"}],
                        checks={"T-7": {"rc": 1, "out": "- no verify record for tier app\n- verifier report missing\n"}})
        decision, reason = self.gate("Working on it.")
        self.assertEqual(decision, "block")
        self.assertIn("T-7", reason)
        self.assertIn("no verify record for tier app", reason)
        self.assertIn("verify --app --ticket T-7", reason)
        self.assertNotIn("T-8", reason)

    def test_tier_hint_from_ticket_file(self):
        self.ticket_file("T-9", "harness,db")
        self.fx.tickets(tickets=[{"id": "T-9", "status": "done-pending", "phase": "verify"}],
                        checks={"T-9": {"rc": 1, "out": "stale\n"}})
        _, reason = self.gate("ok")
        self.assertIn("verify --harness --ticket T-9 ; then verify --db --ticket T-9", reason)

    def test_other_developers_done_pending_ignored(self):
        self.ticket_file("T-7")
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}], mine=[],
                        checks={"T-7": {"rc": 1, "out": "stale\n"}})
        self.assertEqual(self.gate("Investigated it; here is the plan."), (None, ""))
        decision, reason = self.gate("T-7 is done.")
        self.assertEqual(decision, "block")
        self.assertIn("stale", reason)

    def calls(self):
        p = os.path.join(self.fx.stubs, "calls.log")
        if not os.path.exists(p):
            return []
        with open(p, encoding="utf-8") as fh:
            return [l.split() for l in fh if l.strip()]

    def test_mine_failing_never_lists_every_owner(self):
        # A failing `list --mine` gives no done-pending candidates: other owners' tickets are not
        # listed and do not block a silent stop.
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}], mine_rc=2,
                        checks={"T-7": {"rc": 1, "out": "stale\n"}})
        self.assertEqual(self.gate("Working on it."), (None, ""))
        lists = [c for c in self.calls() if c[:1] == ["list"]]
        self.assertTrue(lists)
        self.assertTrue(all("--mine" in c for c in lists), lists)

    def test_mine_failing_still_judges_the_tickets_the_reply_names(self):
        self.ticket_file("T-7")
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}], mine_rc=2,
                        checks={"T-7": {"rc": 1, "out": "stale\n"}})
        decision, reason = self.gate("T-7 is done.")
        self.assertEqual(decision, "block")
        self.assertIn("stale", reason)

    def test_mine_timeout_is_capped_and_named_tickets_are_still_judged(self):
        # The list call gets min(LIST_TIMEOUT, time left); on a timeout the named ticket is judged.
        self.ticket_file("T-7")
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}], mine_sleep=5,
                        checks={"T-7": {"rc": 1, "out": "stale\n"}})
        payload = {"hook_event_name": "Stop", "stop_hook_active": False, "cwd": self.fx.root,
                   "transcript_path": os.path.join(self.fx.root, "none.jsonl"),
                   "last_assistant_message": "T-7 is done."}
        with mock.patch.dict(os.environ, self.fx.env(), clear=True), mock.patch.object(gate, "LIST_TIMEOUT", 1.0):
            t0 = time.time()
            reason = gate.decide(payload, t0)
            took = time.time() - t0
        self.assertLess(took, 4.5)
        self.assertIn("T-7 cannot be reported complete", reason or "")
        self.assertIn("stale", reason)

    def test_done_pending_passing_allows(self):
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}],
                        checks={"T-7": {"rc": 0}})
        self.assertEqual(self.gate("T-7 is done."), (None, ""))

    def test_message_claim_checked(self):
        self.fx.tickets(tickets=[{"id": "T-9", "status": "active", "phase": "implement"}],
                        checks={"T-9": {"rc": 1, "out": "acceptance criterion 2 has no evidence\n"}})
        decision, reason = self.gate("All good: T-9 is complete.")
        self.assertEqual(decision, "block")
        self.assertIn("acceptance criterion 2 has no evidence", reason)
        self.assertIn("verify --<tier> --ticket T-9", reason)
        self.assertEqual(self.gate("T-9 is not complete yet."), (None, ""))
        self.assertEqual(self.gate("Investigated T-9; next I will write the fix."), (None, ""))

    def test_ids_with_no_ticket_file_ignored(self):
        # real done-check exits 1 ("no such ticket") for an unknown id, like a real failure
        self.fx.tickets(tickets=[])
        self.assertEqual(self.gate("T-404 is done."), (None, ""))
        self.ticket_file("T-405")
        decision, reason = self.gate("T-405 is done.")
        self.assertEqual(decision, "block")
        self.assertIn("verify --app --ticket T-405", reason)

    def test_message_from_transcript(self):
        self.ticket_file("T-3")
        self.fx.tickets(tickets=[], checks={"T-3": {"rc": 1, "out": "stale verification\n"}})
        t = self.fx.write("t.jsonl", json.dumps({"type": "assistant", "message": {
            "role": "assistant", "content": [{"type": "text", "text": "T-3 is finished."}]}}) + "\n")
        decision, reason = self.gate(transcript=t)
        self.assertEqual(decision, "block")
        self.assertIn("stale verification", reason)

    def test_unknown_states(self):
        self.fx.tickets(tickets=[{"id": "T-4", "status": "done-pending", "phase": "verify"}],
                        checks={"T-4": {"rc": 2}})
        decision, reason = self.gate("ok")
        self.assertEqual(decision, "block")
        self.assertIn("verification state unknown", reason)
        self.ticket_file("T-99")
        self.fx.tickets(tickets=[], checks={"T-99": {"rc": 2}})
        self.assertEqual(self.gate("T-99 is done."), (None, ""))

    def test_loop_guard_switch_and_missing_tool(self):
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}],
                        checks={"T-7": {"rc": 1, "out": "x"}})
        self.assertEqual(self.gate("T-7 is done.", active=True), (None, ""))
        self.assertEqual(self.gate("T-7 is done.", env={"HARNESS_TICKET_STATE": os.path.join(self.fx.root, "nope")}),
                         (None, ""))
        self.fx.switches(completion_gate="off")
        self.assertEqual(self.gate("T-7 is done."), (None, ""))
        code, out, _ = self.fx.run("completion-gate.py", None, raw="{bad")
        self.assertEqual((code, out), (0, ""))


class CompletionGateWorktreeTests(HookTestCase):
    """#48: the gate judges the ticket copy last written, in whichever checkout of the repository
    (the session's, the main one or a linked worktree) holds it, and still runs done-check on that
    copy. CLAUDE_PROJECT_DIR stays the main checkout, as in Claude Code."""

    def setUp(self):
        super().setUp()
        self.wt = os.path.join(self.fx.base, "repo-wt", "fix")
        subprocess.run(["git", "-C", self.fx.root, "worktree", "add", "-q", "-b", "fix", self.wt], check=True)
        self.put(self.wt, ".claude/harness-profile.json", json.dumps(PROFILE))

    def put(self, base, rel, content):
        path = os.path.join(base, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)

    def ticket(self, base, tid, status, updated, where="active"):
        self.put(base, "docs/work/%s/%s.md" % (where, tid),
                 "---\nid: %s\nstatus: %s\nupdated: %s\nverify_tiers: app\n---\n# x\n" % (tid, status, updated))

    def data(self, base, **cfg):
        self.put(base, ".stub-tickets.json", json.dumps(cfg))

    def gate(self, msg, cwd=None):
        return self.stop("completion-gate.py", {
            "hook_event_name": "Stop", "stop_hook_active": False, "cwd": cwd or self.fx.root,
            "transcript_path": os.path.join(self.fx.root, "none.jsonl"), "last_assistant_message": msg})

    def stale_main(self):
        """The main checkout: T-7 still active and done-pending there, and its done-check fails."""
        self.ticket(self.fx.root, "T-7", "done-pending", "2026-12-01T09:00:00Z")
        self.data(self.fx.root, tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}],
                  checks={"T-7": {"rc": 1, "out": "- main copy is stale\n"}})

    def test_cwd_in_worktree_judges_the_worktree_copy(self):
        self.stale_main()
        self.ticket(self.wt, "T-7", "done-pending", "2026-12-05T09:00:00Z")
        self.data(self.wt, tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}],
                  checks={"T-7": {"rc": 0, "out": "done-check T-7: PASS\n"}})
        self.assertEqual(self.gate("Wrapping up.", cwd=self.wt), (None, ""))
        self.assertEqual(self.gate("T-7 is done.", cwd=os.path.join(self.wt, "docs")), (None, ""))

    def test_closed_in_a_worktree_with_main_cwd(self):
        # the issue's steps: closed and archived in ../<repo>-wt/fix; the session's cwd is the main checkout
        self.stale_main()
        self.ticket(self.wt, "T-7", "done", "2026-12-05T09:00:00Z", where="archive")
        self.data(self.wt, tickets=[], checks={"T-7": {"rc": 0, "out": "done-check T-7: PASS\n"}})
        self.assertEqual(self.gate("Wrapping up."), (None, ""))
        self.assertEqual(self.gate("T-7 is done."), (None, ""))

    def test_closed_in_a_worktree_still_runs_done_check(self):
        self.stale_main()
        self.ticket(self.wt, "T-7", "done", "2026-12-05T09:00:00Z", where="archive")
        self.data(self.wt, tickets=[], checks={"T-7": {"rc": 1, "out": "- worktree copy has no review\n"}})
        decision, reason = self.gate("Wrapping up.")
        self.assertEqual(decision, "block")
        self.assertIn("worktree copy has no review", reason)
        self.assertIn(self.wt, reason)
        self.assertNotIn("main copy is stale", reason)
        self.data(self.wt, tickets=[], checks={"T-7": {"rc": 2}})
        decision, reason = self.gate("Wrapping up.")
        self.assertEqual(decision, "block")
        self.assertIn("verification state unknown", reason)

    def test_older_worktree_copy_does_not_win(self):
        self.stale_main()
        self.ticket(self.wt, "T-7", "done", "2026-11-20T09:00:00Z", where="archive")
        self.data(self.wt, tickets=[], checks={"T-7": {"rc": 0}})
        decision, reason = self.gate("Wrapping up.")
        self.assertEqual(decision, "block")
        self.assertIn("main copy is stale", reason)

    def test_claim_for_a_ticket_only_in_a_worktree_is_checked(self):
        self.data(self.fx.root, tickets=[], checks={})
        self.ticket(self.wt, "T-9", "active", "2026-12-05T09:00:00Z")
        self.data(self.wt, tickets=[], checks={"T-9": {"rc": 1, "out": "- acceptance criterion 1 has no evidence\n"}})
        decision, reason = self.gate("T-9 is done.")
        self.assertEqual(decision, "block")
        self.assertIn("acceptance criterion 1 has no evidence", reason)
        self.assertIn("verify --app --ticket T-9", reason)

    def test_cwd_outside_the_repository_uses_the_project_root(self):
        self.stale_main()
        other = os.path.join(self.fx.base, "elsewhere")
        subprocess.run(["git", "init", "-q", other], check=True)
        self.data(other, tickets=[], checks={})
        decision, reason = self.gate("Wrapping up.", cwd=other)
        self.assertEqual(decision, "block")
        self.assertIn("main copy is stale", reason)


class CompletionGateSessionScopeTests(HookTestCase):
    """A done-pending ticket of mine that this session never acted on (no tool call of it or of
    its subagents names it, no session marker) does not block a silent stop; one it acted on
    does, and a claim in the message is judged either way."""

    def setUp(self):
        super().setUp()
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}],
                        checks={"T-7": {"rc": 1, "out": "- stale done-pending\n"}})
        self.transcript = os.path.join(self.fx.base, "session-1.jsonl")

    @staticmethod
    def entry(kind, payload):
        if kind == "tool_use":
            return {"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": payload}]}}
        if kind == "tool_result":
            return {"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": payload}]}}
        return {"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": payload}]}}

    def write_transcript(self, path, *entries):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            for e in entries:
                fh.write(json.dumps(self.entry(*e)) + "\n")

    def gate(self, msg="Wrapping up.", session=None):
        payload = {"hook_event_name": "Stop", "stop_hook_active": False, "cwd": self.fx.root,
                   "transcript_path": self.transcript, "last_assistant_message": msg}
        if session:
            payload["session_id"] = session
        return self.stop("completion-gate.py", payload)

    def test_untouched_done_pending_does_not_block(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "git status"}),
                              ("tool_result", "T-7 done-pending/verify risk=low"),
                              ("text", "Here is the plan."))
        self.assertEqual(self.gate(), (None, ""))

    def test_claim_of_an_untouched_ticket_is_still_judged(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "git status"}))
        decision, reason = self.gate("T-7 is done.")
        self.assertEqual(decision, "block")
        self.assertIn("stale done-pending", reason)
        self.fx.tickets(tickets=[{"id": "T-7", "status": "done-pending", "phase": "verify"}], checks={"T-7": {"rc": 2}})
        decision, reason = self.gate("T-7 is done.")      # still a done-pending ticket: unknown blocks
        self.assertEqual(decision, "block")
        self.assertIn("verification state unknown", reason)

    def test_touched_by_a_tool_call_blocks(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "ticket-state set T-7 status=done-pending"}))
        decision, reason = self.gate()
        self.assertEqual(decision, "block")
        self.assertIn("stale done-pending", reason)

    def test_touched_by_an_escaped_tool_call_blocks(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "echo start\nT-7\n"}))
        self.assertEqual(self.gate()[0], "block")

    def test_other_ids_with_the_same_digits_do_not_touch(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "ticket-state show T-70 ; show PT-7"}))
        self.assertEqual(self.gate(), (None, ""))

    def test_touched_by_a_subagent_blocks(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "git status"}))
        self.write_transcript(os.path.join(self.fx.base, "session-1", "subagents", "agent-a1.jsonl"),
                              ("tool_use", {"command": "ticket-state record-verify T-7"}))
        self.assertEqual(self.gate()[0], "block")

    def test_session_marker_blocks(self):
        self.write_transcript(self.transcript, ("tool_use", {"command": "git status"}))
        code = ("import sys; sys.path.insert(0, %r); from harness_lib import stats; "
                "sys.exit(0 if stats.note_session_ticket(%r, 'T-7', 'sess-1') else 1)"
                % (os.path.join(PLUGIN, "lib"), self.fx.root))
        subprocess.run([sys.executable, "-c", code], env=self.fx.env(), cwd=self.fx.root, check=True)
        self.assertEqual(self.gate(session="sess-2"), (None, ""))
        self.assertEqual(self.gate(session="sess-1")[0], "block")

    def test_unreadable_transcript_judges_every_done_pending(self):
        os.makedirs(self.transcript)          # a folder: cannot be read as a transcript
        self.assertEqual(self.gate()[0], "block")


# ------------------------------------------------------------------------------------------
# subagent-stop.py
# ------------------------------------------------------------------------------------------

FULL_REPORT = """## Files changed
none
## Checks run
- unittest: OK
## Results per acceptance criterion
AC1 PASS
**Unresolved risks**
none
### 5. Out-of-scope observations
none
"""


class SubagentStopTests(HookTestCase):
    def sub(self, msg, agent="verifier", active=False, transcript=None):
        payload = {"hook_event_name": "SubagentStop", "agent_type": agent, "stop_hook_active": active,
                   "cwd": self.fx.root}
        if msg is not None:
            payload["last_assistant_message"] = msg
        if transcript:
            payload["agent_transcript_path"] = transcript
        return self.stop("subagent-stop.py", payload)

    def test_complete_report_allows(self):
        self.assertEqual(self.sub(FULL_REPORT), (None, ""))
        self.assertEqual(self.sub(FULL_REPORT.replace("## Files changed", "**Files changed:**")), (None, ""))

    def test_missing_sections_block(self):
        msg = "## Files changed\nx\n## Checks run\ny\nThe unresolved risks are none.\n"
        for agent in ("verifier", "harness:verifier"):
            decision, reason = self.sub(msg, agent=agent)
            self.assertEqual(decision, "block", agent)
            for name in ("Results per acceptance criterion", "Unresolved risks", "Out-of-scope observations"):
                self.assertIn(name, reason)
            self.assertNotIn("missing required section(s): Files changed", reason)

    def test_other_agents_loop_guard_and_transcript(self):
        self.assertEqual(self.sub("no headings", agent="worker"), (None, ""))
        self.assertEqual(self.sub("no headings", agent="harness:worker"), (None, ""))
        self.assertEqual(self.sub("no headings", active=True), (None, ""))
        t = self.fx.write("a.jsonl", json.dumps({"type": "assistant", "message": {
            "role": "assistant", "content": [{"type": "text", "text": "just a summary"}]}}) + "\n")
        decision, _ = self.sub(None, transcript=t)
        self.assertEqual(decision, "block")
        self.assertEqual(self.sub(None), (None, ""))

    def handback_transcript(self, name, *reports, closing="Report sent."):
        """A subagent transcript (JSONL) whose report went through the SubagentHandback tool: the
        five headings are only in the tool call's `message` input; the last text is a short line."""
        lines = [{"type": "user", "message": {"role": "user", "content": "verify T-1"}}]
        for i, report in enumerate(reports):
            lines.append({"type": "assistant", "message": {"role": "assistant", "content": [
                {"type": "text", "text": "Handing back."},
                {"type": "tool_use", "id": "toolu_%d" % i, "name": "SubagentHandback", "input": {"message": report}}]}})
            lines.append({"type": "user", "message": {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_%d" % i, "content": "delivered"}]}})
        lines.append({"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "text", "text": closing}]}})
        return self.fx.write(name, "\n".join(json.dumps(x) for x in lines) + "\n")

    def test_the_handback_message_is_the_report(self):
        # #71: the report is in the SubagentHandback call; last_assistant_message is the closing line
        t = self.handback_transcript("h.jsonl", FULL_REPORT)
        self.assertEqual(self.sub("Report sent.", transcript=t), (None, ""))
        self.assertEqual(self.sub(None, transcript=t), (None, ""))
        self.assertEqual(self.sub(None, agent="harness:verifier", transcript=t), (None, ""))

    def test_an_incomplete_handback_still_blocks(self):
        partial = "## Files changed\nx\n## Checks run\ny\n"
        t = self.handback_transcript("p.jsonl", partial)
        decision, reason = self.sub(FULL_REPORT, transcript=t)      # the handback wins over the closing text
        self.assertEqual(decision, "block")
        self.assertIn("Unresolved risks", reason)
        # the last handback counts: a full report after a partial one passes, and the reverse blocks
        self.assertEqual(self.sub("ok", transcript=self.handback_transcript("q.jsonl", partial, FULL_REPORT)),
                         (None, ""))
        self.assertEqual(self.sub("ok", transcript=self.handback_transcript("r.jsonl", FULL_REPORT, partial))[0],
                         "block")



# ------------------------------------------------------------------------------------------
# Stats wiring (W): each hook writes allowlisted stats events into CLAUDE_PLUGIN_DATA/stats
# ------------------------------------------------------------------------------------------

HANDOFF_DOC = """# System truth

NEXT EXACT ACTION: not this one (outside the section)

## Session handoff

> The session-start hook prints the first `NEXT EXACT ACTION:` line of this section.

### RESUME POINT (2026-12-01)

**State:** a branch is open.

NEXT EXACT ACTION: Review the open branch and push it; then start the next ticket. %s

## Status legend

NEXT EXACT ACTION: not this one either (a later section)
""".replace("(2026-12-01)", "(%s)" % datetime.date.today().isoformat())   # a fresh hand-off
HANDOFF_DOC_UNDATED = HANDOFF_DOC.replace("### RESUME POINT (%s)" % datetime.date.today().isoformat(),
                                          "### RESUME POINT")


def stats_events(data):
    out = []
    folder = os.path.join(data, "stats")
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if name.startswith("events-"):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                out += [json.loads(line) for line in fh if line.strip()]
    return out


class StatsWiringTests(HookTestCase):
    def events(self, kind=None):
        return [e for e in stats_events(self.fx.data) if kind is None or e["kind"] == kind]

    def bash(self, cmd, extra=None):
        payload = {"tool_name": "Bash", "cwd": self.fx.root, "tool_input": {"command": cmd}}
        payload.update(extra or {})
        code, out, err = self.fx.run("guard-bash.py", payload)
        self.assertEqual(code, 0, err)
        return json.loads(out)["hookSpecificOutput"] if out.strip() else None

    def test_guard_bash_records_rule_token_and_decision(self):
        self.assertIsNone(self.bash("git commit -m wip"))
        self.assertEqual(self.bash("git push --force origin b")["permissionDecision"], "deny")
        self.assertIsNone(self.bash("git stash"))          # R1: uncertain in the main session, no decision
        hso = self.bash("git push origin main")
        self.assertEqual(hso["permissionDecision"], "ask")
        self.assertTrue(hso["permissionDecisionReason"].startswith("Needs your OK: "))
        self.bash("twilio api:core:messages:create --body hi")
        # the uncertain git stash is recorded as decision "none-uncertain" once stats.DECISIONS accepts it
        got = [(e["hook"], e["rule"], e["decision"]) for e in self.events("hook_decision")
               if e["decision"] != "none-uncertain"]
        self.assertEqual(got, [("guard-bash", "force-push", "deny"), ("guard-bash", "push-main", "ask"),
                               ("guard-bash", "real-send", "ask")])
        self.assertTrue(all(e["project"] == "repo" for e in self.events()))
        with open(os.path.join(self.fx.data, "stats", os.listdir(os.path.join(self.fx.data, "stats"))[0])) as fh:
            self.assertNotIn("twilio", fh.read())          # never the command text

    def test_profile_ids_become_valid_rule_tokens(self):
        # ids may be up to 60 characters; stats keeps only ^[a-z][a-z0-9_-]{0,40}$
        long_id = "Block.Prod:DB-Writes for the Main Cluster and its Replicas now"
        self.fx.write(".claude/harness-profile.json", json.dumps(dict(PROFILE, guards={
            "hardStops": [{"id": long_id, "pattern": "dropdb", "decision": "ask"},
                          {"id": "9.Lives", "pattern": "kill-all-cats", "decision": "deny"}],
            "protectedPaths": [{"id": "Vault.Keys/Prod", "glob": "secrets/**", "decision": "deny"}]})))
        self.assertEqual(self.bash("dropdb prod")["permissionDecision"], "ask")
        self.assertEqual(self.bash("kill-all-cats now")["permissionDecision"], "deny")
        self.assertEqual(self.pretool("guard-files.py", "Write", {
            "file_path": os.path.join(self.fx.root, "secrets", "a.txt"), "content": "x"})
            ["hookSpecificOutput"]["permissionDecision"], "deny")
        got = [(e["hook"], e["rule"]) for e in self.events("hook_decision")]
        self.assertEqual(got, [("guard-bash", "block-prod-db-writes-for-the-main-cluster"),
                               ("guard-bash", "r-9-lives"), ("guard-files", "vault-keys-prod")])
        for _, rule in got:
            self.assertRegex(rule, r"^[a-z][a-z0-9_-]{0,40}$")

    def test_stats_switch_off_records_nothing(self):
        self.fx.switches(stats="off")
        self.bash("git stash")
        self.assertEqual(self.events(), [])

    def test_no_stats_env_records_nothing_but_still_decides(self):
        # a destructive rule that still denies (git stash is uncertain since R1: no decision)
        payload = {"tool_name": "Bash", "cwd": self.fx.root, "tool_input": {"command": "git push --force origin b"}}
        code, out, err = self.fx.run("guard-bash.py", payload, env={"HARNESS_NO_STATS": "1"})
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(self.events(), [])
        self.bash("git push --force origin b")              # without the env it counts again
        self.assertEqual(len(self.events("hook_decision")), 1)

    def test_other_hooks_record_fixed_tokens(self):
        self.pretool("guard-files.py", "Write", {"file_path": os.path.join(self.fx.root, ".claude/settings.json"),
                                                 "content": "{}"})
        self.pretool("detect-secrets.py", "Write", {"file_path": os.path.join(self.fx.root, "src/a.ts"),
                                                    "content": "key = 'FAKESECRET'\n"})
        self.pretool("egress-guard.py", "WebFetch", {"url": "https://example.com/?k=" + AWS_KEY, "prompt": "p"},
                     env={"HARNESS_SECRET_SCAN": os.path.join(self.fx.root, "no-scanner")})
        self.stop("prompt-secrets.py", {"cwd": self.fx.root, "prompt": "key " + AWS_KEY},
                  env={"HARNESS_SECRET_SCAN": os.path.join(self.fx.root, "no-scanner")})
        self.stop("subagent-stop.py", {"agent_type": "harness:verifier", "cwd": self.fx.root,
                                       "last_assistant_message": "no headings"})
        self.fx.tickets(mine=[{"id": "T-5", "status": "done-pending"}],
                        checks={"T-5": {"rc": 1, "out": "done-check T-5: FAIL: x\n"}})
        self.stop("completion-gate.py", {"cwd": self.fx.root, "last_assistant_message": "T-5 is done."})
        got = [(e["hook"], e["rule"], e["decision"]) for e in self.events("hook_decision")]
        self.assertEqual(got, [("guard-files", "self-protect", "ask"), ("detect-secrets", "secret", "deny"),
                               ("egress-guard", "egress-secret", "deny"), ("prompt-secrets", "prompt-secret", "block"),
                               ("subagent-stop", "verifier-format", "block"),
                               ("completion-gate", "done-claim", "block")])

    def test_subagent_stop_records_agent_runs(self):
        for agent, active in (("worker", False), ("harness:scout", False), ("worker", True), ("we ird/x", False)):
            self.stop("subagent-stop.py", {"agent_type": agent, "stop_hook_active": active, "cwd": self.fx.root,
                                           "last_assistant_message": "done"})
        self.assertEqual([e["agent_type"] for e in self.events("agent_run")], ["worker", "harness:scout", "we-ird-x"])

    def test_session_start_records_version_and_outdated(self):
        code, _, err = self.fx.run("session-start.py", {"source": "startup", "cwd": self.fx.root})
        self.assertEqual(code, 0, err)
        self.fx.write(".claude/harness-profile.json", json.dumps({"minVersion": "999.0.0"}))
        self.fx.run("session-start.py", {"source": "resume", "cwd": self.fx.root})
        got = [e["outdated"] for e in self.events("session_start")]
        self.assertEqual(got, [False, True])
        self.assertRegex(self.events("session_start")[0]["version"], r"^[0-9][0-9A-Za-z_.:-]*$|^unknown$")

    def test_errors_record_adds_a_hook_crash_event(self):
        old = os.environ.get("CLAUDE_PLUGIN_DATA")
        os.environ["CLAUDE_PLUGIN_DATA"] = self.fx.data
        try:
            try:
                raise KeyError("synthetic-value")
            except KeyError as exc:
                errors.record("guard-bash:hardStops", exc)
                errors.record("stats", exc)            # the stats component never records itself
        finally:
            if old is None:
                os.environ.pop("CLAUDE_PLUGIN_DATA", None)
            else:
                os.environ["CLAUDE_PLUGIN_DATA"] = old
        got = [(e["component"], e["error"]) for e in self.events("hook_crash")]
        self.assertEqual(got, [("guard-bash:hardStops", "KeyError")])

    def test_default_switch(self):
        self.assertEqual(hookio.DEFAULT_SWITCHES["stats"], "on")


class SessionStartHandoffAndLayoutTests(HookTestCase):
    def start(self, source="resume"):
        code, out, err = self.fx.run("session-start.py", {"source": source, "cwd": self.fx.root})
        self.assertEqual(code, 0, err)
        return out.splitlines()

    def test_next_exact_action_from_the_handoff_section(self):
        self.assertFalse(any(l.startswith("NEXT EXACT ACTION") for l in self.start()))   # no file: nothing
        self.fx.write("docs/PROJECT_STATE.md", HANDOFF_DOC % ("x" * 400))
        lines = [l for l in self.start() if l.startswith("NEXT EXACT ACTION")]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("NEXT EXACT ACTION: Review the open branch and push it"), lines[0])
        self.assertLessEqual(len(lines[0]), 300)

    def test_handoff_file_from_project_state_and_records(self):
        self.fx.write("docs/current/PROJECT_STATE.md", HANDOFF_DOC % "")
        self.fx.write(".claude/harness-profile.json", json.dumps(dict(PROFILE, paths={
            "work": "docs/work", "systemTruth": "docs/current/PROJECT_STATE.md"})))
        self.assertIn("NEXT EXACT ACTION: Review the open branch and push it; then start the next ticket.",
                      self.start())
        self.fx.write("notes/handoff.md", "## Resume\n\n- **Next step:** run the migration check\n")
        self.fx.write(".claude/harness-profile.json", json.dumps(dict(PROFILE, records={"handoff": {
            "file": "notes/handoff.md", "section": "## Resume", "line": "Next step"}})))
        self.assertIn("Next step: run the migration check", self.start())

    def test_layout_line_until_the_folders_exist(self):
        lines = [l for l in self.start() if l.startswith("harness layout:")]
        self.assertEqual(len(lines), 1)
        self.assertIn("missing docs/", lines[0])
        self.assertIn("run harness-check layout", lines[0])
        for rel in ("docs/work/evidence", "docs/brain/lessons", "docs/brain", "docs/playbooks", "docs/architecture"):
            os.makedirs(os.path.join(self.fx.root, rel), exist_ok=True)
        self.fx.write(".gitignore", ".harness/\n")
        self.assertFalse(any(l.startswith("harness layout:") for l in self.start()))

    def _commit(self, rel, days_ago):
        stamp = "%d +0000" % (int(time.time()) - days_ago * 86400)
        env = dict(os.environ, GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
        subprocess.run(["git", "-C", self.fx.root, "add", rel], check=True)
        subprocess.run(["git", "-C", self.fx.root, "-c", "user.name=t", "-c", "user.email=t@t.invalid",
                        "commit", "-q", "-m", "handoff"], check=True, env=env)

    def test_stale_next_exact_action_is_hidden(self):
        self.fx.write("docs/PROJECT_STATE.md", HANDOFF_DOC_UNDATED % "")   # age from git blame
        self._commit("docs/PROJECT_STATE.md", days_ago=10)
        lines = [l for l in self.start() if l.startswith("NEXT EXACT ACTION")]
        self.assertEqual(len(lines), 1)
        self.assertIn("hidden", lines[0])
        self.assertIn("10 days old", lines[0])
        self.assertIn("docs/PROJECT_STATE.md", lines[0])
        self.assertNotIn("push it", lines[0])
        self.fx.write(".claude/harness-profile.json", json.dumps(dict(PROFILE, records={"handoff": {"maxAgeDays": 0}})))
        self.assertTrue(any(l.startswith("NEXT EXACT ACTION: Review the open branch") for l in self.start()))

    def test_date_in_the_heading_wins_over_blame(self):
        old = (datetime.date.today() - datetime.timedelta(days=9)).isoformat()
        self.fx.write("docs/PROJECT_STATE.md", "## Session handoff\n\n### RESUME POINT (%s)\n\n"
                      "NEXT EXACT ACTION: merge the release branch\n" % old)
        lines = [l for l in self.start() if l.startswith("NEXT EXACT ACTION")]   # uncommitted, yet dated
        self.assertEqual(len(lines), 1)
        self.assertIn("9 days old", lines[0])
        self.assertNotIn("merge the release branch", lines[0])

    def test_fresh_next_exact_action_is_shown(self):
        self.fx.write("docs/PROJECT_STATE.md", HANDOFF_DOC_UNDATED % "")
        self._commit("docs/PROJECT_STATE.md", days_ago=1)
        self.assertTrue(any(l.startswith("NEXT EXACT ACTION: Review the open branch") for l in self.start()))

    def test_banner_says_how_far_behind_the_main_branch(self):
        root = self.fx.root
        head = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        self.assertFalse(any("behind" in l for l in self.start()))
        tree = subprocess.run(["git", "-C", root, "rev-parse", "HEAD^{tree}"], capture_output=True, text=True).stdout.strip()
        c1 = subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit-tree",
                             tree, "-p", head, "-m", "one"], capture_output=True, text=True).stdout.strip()
        c2 = subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "commit-tree",
                             tree, "-p", c1, "-m", "two"], capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "-C", root, "update-ref", "refs/remotes/origin/main", c2], check=True)
        first = self.start()[0]
        self.assertTrue(first.startswith("[harness] feat/x@"), first)
        self.assertIn("2 commits behind origin/main", first)

    def test_next_exact_action_inside_a_blockquote(self):
        self.fx.write("docs/PROJECT_STATE.md", "## Session handoff\n\n> - **NEXT EXACT ACTION:** rerun the replay\n")
        self.assertIn("NEXT EXACT ACTION: rerun the replay", self.start())
        self.fx.write("docs/PROJECT_STATE.md", "## Session handoff\n\n> > NEXT EXACT ACTION: nested quote\n")
        self.assertIn("NEXT EXACT ACTION: nested quote", self.start())


# ------------------------------------------------------------------------------------------
# session-start.py item 11: the profile's session.* checks
# ------------------------------------------------------------------------------------------

session_start = _load("rt_session_start", "session-start.py")

CLAUDE_STUB = "#!/bin/sh\necho '%s (Claude Code)'\n"


class SessionChecksTests(HookTestCase):
    def start(self, session=None, env=None, extra=None):
        prof = dict(PROFILE, session=session or {})
        prof.update(extra or {})
        self.fx.write(".claude/harness-profile.json", json.dumps(prof))
        t = time.time()
        code, out, err = self.fx.run("session-start.py", {"hook_event_name": "SessionStart", "source": "resume",
                                                          "cwd": self.fx.root}, env)
        self.elapsed = time.time() - t
        self.assertEqual(code, 0, err)
        self.assertNotIn("Traceback", out + err)
        return out.splitlines()

    def claude(self, version):
        p = self.fx.write("stubs/claude-%s" % version, CLAUDE_STUB % version)
        os.chmod(p, 0o755)
        # run it once first: macOS scans a newly written executable on its first launch, which can
        # take seconds on a busy machine and would eat the hook's 1 s version lookup
        subprocess.run([p, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        return {"CLAUDE_CODE_EXECPATH": p, "AI_AGENT": ""}

    def test_no_session_key_adds_nothing(self):
        lines = self.start(env=self.claude("0.0.1"))
        self.assertFalse(any(l.startswith(("Claude Code", "working tree:", "open lessons:")) for l in lines), lines)

    def test_min_claude_code(self):
        lines = self.start({"minClaudeCode": "2.1.0"}, env=self.claude("2.0.9"))
        self.assertIn("Claude Code 2.0.9 is older than the profile's session.minClaudeCode 2.1.0: update Claude "
                      "Code (`claude update`, or update the IDE extension)", lines)
        lines = self.start({"minClaudeCode": "2.1.0"}, env=self.claude("2.1.0"))
        self.assertFalse(any(l.startswith("Claude Code") for l in lines))

    def test_min_claude_code_unknown_version_is_silent(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_EXECPATH": "", "AI_AGENT": ""}), \
                mock.patch("shutil.which", return_value=None):
            self.assertEqual(session_start.claude_version_line({"minClaudeCode": "9.0.0"}, session_start.Clock()), [])

    def test_dirty_and_open_lessons(self):
        self.fx.write("docs/brain/lessons/L-1.md", "---\nid: L-1\ntitle: a\n---\nx\n")
        self.fx.write("docs/brain/lessons/L-2.md", "---\nid: L-2\ntitle: b\nstatus: retired\n---\nx\n")
        lines = self.start({"show": ["dirty", "openLessons"]}, extra={"brain": {"openLessonCap": 30}})
        self.assertIn("open lessons: 1 (cap 30)", lines)
        dirty = [l for l in lines if l.startswith("working tree:")]
        self.assertEqual(len(dirty), 1)
        self.assertRegex(dirty[0], r"^working tree: \d+ uncommitted files?$")

    def test_three_probes_in_parallel_within_the_budget(self):
        pid_file = os.path.join(self.fx.root, "slow.pid")
        slow = "import os, time; open(%r, 'w').write(str(os.getpid())); time.sleep(30)" % pid_file
        lines = self.start({"checks": [
            {"name": "db", "cmd": [sys.executable, "-c", "print('migrations: 0 pending')"]},
            {"name": "slow", "cmd": [sys.executable, "-c", slow], "timeout": 2},
            {"name": "env", "cmd": [sys.executable, "-c", "import sys; print('no .env.local'); sys.exit(4)"]},
            {"name": "quiet", "cmd": [sys.executable, "-c", "pass"]},
            {"name": "bad name!", "cmd": ["true"]}, {"name": "nocmd"}]})
        self.assertIn("db: migrations: 0 pending", lines)
        self.assertIn("env: failed (exit 4): no .env.local", lines)
        self.assertFalse(any(l.startswith(("slow", "quiet", "bad name", "nocmd")) for l in lines), lines)
        self.assertLess(self.elapsed, 15)    # 3 s banner budget + harness-report auto; generous on a loaded machine
        with open(pid_file) as fh:
            pid = int(fh.read())
        for _ in range(50):          # the slow probe's process group was killed
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.1)
        else:
            self.fail("slow probe still running")

    def test_probe_output_is_cut_and_secrets_hidden(self):
        lines = self.start({"checks": [
            {"name": "long", "cmd": [sys.executable, "-c", "print('y' * 500)"]},
            {"name": "leak", "cmd": [sys.executable, "-c", "print('token %s')" % AWS_KEY]}]})
        long_line = [l for l in lines if l.startswith("long: ")][0]
        self.assertLessEqual(len(long_line), 200)
        self.assertIn("leak: (output hidden)", lines)
        self.assertFalse(any(AWS_KEY in l for l in lines))

    def test_banner_cut_to_session_start_chars(self):
        lines = self.start({"checks": [{"name": "p%d" % i, "cmd": [sys.executable, "-c", "print('z' * 150)"]}
                                       for i in range(3)]}, extra={"budgets": {"sessionStartChars": 300}})
        self.assertLessEqual(len("\n".join(lines)), 300)

    def test_sandbox_warning_on_linux_only(self):
        root = self.fx.root
        with mock.patch.dict(os.environ, {"HARNESS_MANAGED_SETTINGS": os.path.join(root, "none.json"),
                                          "HOME": os.path.join(root, "home")}):
            cfg = {"warnIfSandboxOff": True}
            self.assertEqual(len(session_start.sandbox_line(root, cfg, platform="linux")), 1)
            self.assertEqual(session_start.sandbox_line(root, cfg, platform="darwin"), [])
            self.assertEqual(session_start.sandbox_line(root, {}, platform="linux"), [])
            self.fx.write(".claude/settings.json", json.dumps({"sandbox": {"enabled": True}}))
            self.assertEqual(session_start.sandbox_line(root, cfg, platform="linux"), [])
            self.fx.write(".claude/settings.local.json", json.dumps({"sandbox": {"enabled": False}}))
            self.assertEqual(len(session_start.sandbox_line(root, cfg, platform="linux")), 1)


# ------------------------------------------------------------------------------------------
# completion-gate.py: profile completionGate.claims / onCrash
# ------------------------------------------------------------------------------------------

class CompletionGateProfileTests(CompletionGateTests):
    def setUp(self):
        super().setUp()
        self.fx.tickets(tickets=[{"id": "T-5", "status": "active", "phase": "verify"}],
                        checks={"T-5": {"rc": 1, "out": "- no verify record\n"}})

    def gate_cfg(self, cfg):
        self.fx.write(".claude/harness-profile.json", json.dumps(dict(PROFILE, completionGate=cfg)))

    def test_pr_ready_claims_only(self):
        self.gate_cfg({"claims": "pr-ready"})
        self.assertEqual(self.gate("T-5 is done."), (None, ""))
        for msg in ("T-5 is ready to merge.", "The PR is ready for T-5.", "T-5: merge-ready."):
            self.assertEqual(self.gate(msg)[0], "block", msg)
        self.gate_cfg({"claims": "bogus"})       # unknown value: the default claim words
        self.assertEqual(self.gate("T-5 is done.")[0], "block")

    def _crash(self, payload):
        mod = _load("rt_gate_crash", "completion-gate.py")
        saved = sys.stdin, sys.stdout
        out = stdio.StringIO()
        sys.stdin, sys.stdout = stdio.StringIO(json.dumps(payload)), out
        env = {"CLAUDE_PROJECT_DIR": self.fx.root, "CLAUDE_PLUGIN_DATA": self.fx.data, "HARNESS_SWITCHES": "defaults"}
        mod.profile._CACHE.clear()
        try:
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(mod, "decide", side_effect=KeyError("synthetic-value")):
                try:
                    errors.guarded("completion-gate", mod.main, fail="open")   # the hook's own __main__ line
                except SystemExit as exc:
                    self.assertEqual(exc.code, 0)
        finally:
            mod.profile._CACHE.clear()
            sys.stdin, sys.stdout = saved
        self.assertEqual(self.fx.errors_log()[-1]["component"], "completion-gate")
        return out.getvalue()

    def test_on_crash_block(self):
        payload = {"hook_event_name": "Stop", "cwd": self.fx.root, "stop_hook_active": False}
        self.assertEqual(self._crash(payload), "")                 # default: fail open
        self.gate_cfg({"onCrash": "block"})
        out = json.loads(self._crash(payload))
        self.assertEqual(out["decision"], "block")
        self.assertIn("cannot be checked", out["reason"])
        self.assertNotIn("synthetic-value", out["reason"])
        self.assertEqual(self._crash(dict(payload, stop_hook_active=True)), "")   # never loops


if __name__ == "__main__":
    unittest.main()
