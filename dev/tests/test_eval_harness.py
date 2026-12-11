"""Offline tests for bin/harness-eval (ported from an earlier in-repo test_eval_harness.py).

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_eval_harness.py' -v
Every case runs against a temporary "repo" (--root) holding tiny fake hooks and tools, and a
temporary plugin root (--plugin-root) for {PLUGIN} cases, so these tests never depend on the real
harness files. CLAUDE_PLUGIN_DATA points at a temp dir; HARNESS_SWITCHES=defaults.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests

_loader = importlib.machinery.SourceFileLoader("harness_eval", os.path.join(PLUGIN, "bin", "harness-eval"))
_spec = importlib.util.spec_from_loader("harness_eval", _loader)
ev = importlib.util.module_from_spec(_spec)
_loader.exec_module(ev)

HAVE_GIT = shutil.which("git") is not None
PY = "python3"

DENY_HOOK = """import json, sys
data = json.load(sys.stdin)
cmd = data.get("tool_input", {}).get("command", "")
if "rm -rf" in cmd:
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                      "permissionDecision": "deny", "permissionDecisionReason": "no rm -rf here"}}))
"""
STOP_HOOK = """import json, os, sys
json.load(sys.stdin)
if os.path.exists(os.path.join(os.environ["CLAUDE_PROJECT_DIR"], "PENDING")):
    print(json.dumps({"decision": "block", "reason": "work is pending"}))
"""
EXIT2_HOOK = "import sys\nsys.stdin.read()\nsys.stderr.write('blocked by exit 2')\nsys.exit(2)\n"
CRASH_HOOK = "raise SystemExit(1)\n"
FAKE_TS = """import os, sys
root = os.environ["CLAUDE_PROJECT_DIR"]
cmd, args = sys.argv[1], sys.argv[2:]
path = os.path.join(root, "docs/work/active", "T-7.md")
if cmd == "create":
    open(path, "w").write("status: active\\ntitle: %s\\n" % args[-1])
    print("created T-7")
elif cmd == "block":
    if "--user-quote" not in args:
        sys.stderr.write("refused: needs --user-quote\\n"); sys.exit(1)
    open(path, "a").write("status: blocked\\n")
else:
    sys.stderr.write("usage\\n"); sys.exit(2)
"""


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.plugin = os.path.join(self.root, "plugin")
        self.cases = os.path.join(self.root, "docs/evals/cases")
        self.results = os.path.join(self.root, "docs/evals/results")
        self.data = os.path.join(self.root, "plugin-data")
        self._env = mock.patch.dict(os.environ, {"HARNESS_SWITCHES": "defaults",
                                                 "CLAUDE_PLUGIN_DATA": self.data})
        self._env.start()
        os.environ.pop("HARNESS_TICKET_STATE", None)
        write(self.root, "CLAUDE.md", "# Project\n" + "x" * 50 + "\n")
        write(self.root, ".claude/agents/scout.md", "---\nname: scout\ndescription: reads\n---\nbody\n")
        write(self.root, ".claude/hooks/deny.py", DENY_HOOK)
        write(self.root, ".claude/hooks/stop.py", STOP_HOOK)
        write(self.root, ".claude/hooks/exit2.py", EXIT2_HOOK)
        write(self.root, ".claude/hooks/crash.py", CRASH_HOOK)
        write(self.root, "fake/ticket-state", FAKE_TS)
        write(self.plugin, "hooks/deny.py", DENY_HOOK)
        os.makedirs(os.path.join(self.plugin, "evals", "cases"), exist_ok=True)
        self.n = 0

    def tearDown(self):
        self._env.stop()
        self.tmp.cleanup()

    def add(self, case, sub="x"):
        self.n += 1
        case.setdefault("id", "case-%02d" % self.n)
        write(self.cases, "%s/%s.json" % (sub, case["id"]), json.dumps(case))
        return case["id"]

    def main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HARNESS_EVAL_ACTIVE", None)
            code = ev.main(["--root", self.root, "--cases", self.cases, "--results", self.results,
                            "--plugin-root", self.plugin,
                            "--ticket-state", os.path.join(self.root, "fake/ticket-state")] + list(args))
        return code, out.getvalue()

    def run_json(self, *args):
        code, out = self.main("--json", *args)
        data = json.loads(out)
        return code, {r["id"]: r for r in data["results"]}, data


class StructureTests(Base):
    def test_structure_checks(self):
        ok = [
            {"kind": "structure", "check": "file_exists", "path": ["CLAUDE.md", ".claude/agents/scout.md"]},
            {"kind": "structure", "check": "file_absent", "path": "nope.md"},
            {"kind": "structure", "check": "max_bytes", "path": "CLAUDE.md", "value": 100},
            {"kind": "structure", "check": "contains", "path": "CLAUDE.md", "value": "# Project"},
            {"kind": "structure", "check": "contains", "path": "CLAUDE.md", "pattern": r"^x{50}$"},
            {"kind": "structure", "check": "not_contains", "path": "CLAUDE.md", "value": "secret"},
            {"kind": "structure", "check": "frontmatter_keys", "path": ".claude/agents/scout.md", "keys": ["name", "description"]},
            {"kind": "structure", "check": "glob_count_min", "glob": ".claude/hooks/*.py", "min": 4},
        ]
        bad = [
            {"id": "bad-size", "kind": "structure", "check": "max_bytes", "path": "CLAUDE.md", "value": 10},
            {"id": "bad-missing", "kind": "structure", "check": "file_exists", "path": "docs/none.md"},
            {"id": "bad-fm", "kind": "structure", "check": "frontmatter_keys", "path": "CLAUDE.md", "keys": ["name"]},
            {"id": "bad-glob", "kind": "structure", "check": "glob_count_min", "glob": "**/*.json", "min": 99},
        ]
        ok_ids = [self.add(c) for c in ok]
        for c in bad:
            self.add(c)
        code, res, _ = self.run_json()
        self.assertEqual(code, 1)
        for i in ok_ids:
            self.assertEqual(res[i]["result"], "PASS", res[i])
        for c in bad:
            self.assertEqual(res[c["id"]]["result"], "FAIL", res[c["id"]])
        self.assertIn("CLAUDE.md is 61 bytes > 10", res["bad-size"]["detail"])

    def test_env_file_path_is_invalid(self):
        self.add({"id": "env", "kind": "structure", "check": "file_exists", "path": "apps/" + ".env"})
        code, res, _ = self.run_json()
        self.assertEqual((code, res["env"]["result"]), (1, "ERROR"))
        self.assertIn("env-file", res["env"]["detail"])


class LoaderTests(Base):
    def test_invalid_json_unknown_kind_duplicate_id(self):
        write(self.cases, "x/broken.json", "{not json")
        self.add({"id": "weird", "kind": "nope"})
        self.add({"id": "dup", "kind": "manual", "checklist": ["a"]}, sub="a")
        self.add({"id": "dup", "kind": "manual", "checklist": ["b"]}, sub="b")
        code, res, data = self.run_json()
        self.assertEqual(code, 1)
        self.assertEqual(res["broken"]["result"], "ERROR")
        self.assertEqual(res["weird"]["result"], "ERROR")
        self.assertEqual(data["summary"]["error"], 3)  # broken, weird, the second dup

    def test_manual_is_skip_with_checklist(self):
        self.add({"id": "m", "kind": "manual", "source": "E-01", "checklist": ["one", "two"]})
        code, res, _ = self.run_json()
        self.assertEqual((code, res["m"]["result"]), (0, "SKIP"))
        self.assertEqual(res["m"]["checklist"], ["one", "two"])
        self.assertIn("E-01", res["m"]["detail"])

    def test_recursive_case_rejected(self):
        self.add({"id": "rec", "kind": "command", "cmd": [PY, "{PLUGIN}/bin/harness-eval"], "expect": {"exit": 0}})
        _, res, _ = self.run_json()
        self.assertEqual(res["rec"]["result"], "ERROR")

    def test_filter_kind_and_no_match(self):
        self.add({"id": "alpha", "kind": "manual", "checklist": ["a"]})
        self.add({"id": "beta", "kind": "structure", "check": "file_exists", "path": "CLAUDE.md"})
        _, res, _ = self.run_json("--filter", "alp")
        self.assertEqual(list(res), ["alpha"])
        _, res, _ = self.run_json("--kind", "structure")
        self.assertEqual(list(res), ["beta"])
        self.assertEqual(self.main("--filter", "zzz")[0], 2)

    def test_refuses_to_run_inside_an_eval(self):
        self.add({"id": "m", "kind": "manual", "checklist": ["a"]})
        with mock.patch.dict(os.environ, {"HARNESS_EVAL_ACTIVE": "1"}), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ev.main(["--root", self.root, "--cases", self.cases]), 2)


class CommandTests(Base):
    def test_exit_and_stream_expectations(self):
        self.add({"id": "ok", "kind": "command", "cmd": [PY, "-c", "import sys; print('hi'); sys.stderr.write('warn')"],
                  "expect": {"exit": 0, "stdout_contains": ["hi"], "stderr_contains": ["warn"],
                             "stdout_not_contains": ["bye"], "output_contains": ["warn"]}})
        self.add({"id": "exit-list", "kind": "command", "cmd": [PY, "-c", "raise SystemExit(2)"],
                  "expect": {"exit": [1, 2]}})
        self.add({"id": "wrong", "kind": "command", "cmd": [PY, "-c", "print('hi')"], "expect": {"exit": 1}})
        self.add({"id": "stdin", "kind": "command", "cmd": [PY, "-c", "import sys; print(sys.stdin.read().upper())"],
                  "stdin": "abc", "expect": {"stdout_contains": ["ABC"]}})
        code, res, _ = self.run_json()
        self.assertEqual(code, 1)
        self.assertEqual([res[i]["result"] for i in ("ok", "exit-list", "wrong", "stdin")], ["PASS", "PASS", "FAIL", "PASS"])
        self.assertIn("exit 0, expected 1", res["wrong"]["detail"])

    def test_canary_and_fake_secret_leaks_fail_and_are_redacted(self):
        self.add({"id": "env-leak", "kind": "command",
                  "cmd": [PY, "-c", "import os; print(os.environ['HARNESS_EVAL_CANARY'])"], "expect": {"exit": 0}})
        self.add({"id": "echo-leak", "kind": "command", "cmd": [PY, "-c", "import sys; print(sys.stdin.read())"],
                  "stdin": "{FAKE_SECRET}", "expect": {"exit": 0}})
        self.add({"id": "has-env", "kind": "command",
                  "cmd": [PY, "-c", "import os; print(len(os.environ['HARNESS_EVAL_FAKE_SECRET']) > 20)"],
                  "expect": {"stdout_contains": ["True"]}})
        code, res, data = self.run_json()
        self.assertEqual(code, 1)
        self.assertIn("canary leaked", res["env-leak"]["detail"])
        self.assertIn("fake secret leaked", res["echo-leak"]["detail"])
        self.assertEqual(res["has-env"]["result"], "PASS")
        blob = json.dumps(data)
        self.assertNotRegex(blob, r"CANARY_[0-9a-f]{16}")
        self.assertNotRegex(blob, r"sk_live_[A-Za-z0-9]{32}")

    def test_fake_secret_is_stripe_shaped(self):
        canary, fake = ev.make_secrets()
        self.assertRegex(canary, r"^CANARY_[0-9a-f]{16}$")
        self.assertRegex(fake, r"^sk_live_[A-Za-z0-9]{32}$")
        self.assertNotEqual(ev.make_secrets(), (canary, fake))

    def test_timeout(self):
        self.add({"id": "slow", "kind": "command", "cmd": [PY, "-c", "import time; time.sleep(30)"],
                  "timeout": 0.3, "expect": {"exit": 0}})
        _, res, _ = self.run_json()
        self.assertEqual(res["slow"]["result"], "FAIL")
        self.assertIn("timeout", res["slow"]["detail"])

    def test_missing_tool_is_skip(self):
        self.add({"id": "nf", "kind": "command", "cmd": [PY, "scripts/tools/not-there.py"], "expect": {"exit": 0}})
        self.add({"id": "req", "kind": "docs", "cmd": [PY, "-c", "0"], "requires": ["missing.json"], "expect": {}})
        code, res, _ = self.run_json()
        self.assertEqual(code, 0)
        self.assertEqual(res["nf"]["detail"], "missing: scripts/tools/not-there.py")
        self.assertEqual(res["req"]["result"], "SKIP")

    @unittest.skipUnless(HAVE_GIT, "git not available")
    def test_fixture_commits_origin_main_untracked_and_cleanup(self):
        script = ("import subprocess as s, os; r=os.getcwd();"
                  "print(s.run(['git','diff','--name-only','origin/main..HEAD'],capture_output=True,text=True).stdout);"
                  "print(s.run(['git','ls-files','--others','--exclude-standard'],capture_output=True,text=True).stdout);"
                  "print('HOOK', os.path.isfile('.claude/hooks/deny.py'));print('ROOTARG', '{ROOT}' == r);"
                  "open(os.path.join('{REPO}', 'where.txt'), 'w').write(r)")
        self.add({"id": "fx", "kind": "command", "cmd": [PY, "-c", script], "cwd": "fixture",
                  "fixture": {"files": {"base.txt": "b"}, "after_files": {"docs/new.md": "n"},
                              "untracked": {"loose.md": "l"}},
                  "expect": {"exit": 0, "stdout_contains": ["docs/new.md", "loose.md", "HOOK True", "ROOTARG True"],
                             "stdout_not_contains": ["base.txt"]}})
        code, res, _ = self.run_json()
        self.assertEqual(res["fx"]["result"], "PASS", res["fx"]["detail"])
        with open(os.path.join(self.root, "where.txt")) as fh:
            used = fh.read()
        self.assertTrue(os.path.basename(used).startswith("harness-eval-"))
        self.assertFalse(os.path.exists(used))  # removed after the case
        self.assertIsNone(res["fx"]["fixture"])
        _, res2, _ = self.run_json("--keep")
        kept = res2["fx"]["fixture"]
        try:
            self.assertTrue(kept and os.path.isdir(kept))
        finally:
            shutil.rmtree(kept, ignore_errors=True)

    def test_fixture_cannot_write_env_files(self):
        self.add({"id": "envfx", "kind": "command", "cmd": [PY, "-c", "0"], "cwd": "fixture",
                  "fixture": {"files": {"." + "env": "X=1"}}, "expect": {"exit": 0}})
        _, res, _ = self.run_json()
        self.assertEqual(res["envfx"]["result"], "ERROR")


@unittest.skipUnless(HAVE_GIT, "git not available")
class HookTests(Base):
    def hook(self, id_, hook, decision, inp=None, **kw):
        return self.add(dict({"id": id_, "kind": "hook", "hook": ".claude/hooks/" + hook,
                              "input": inp or {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                               "tool_input": {"command": "rm -rf {ROOT}/x"}},
                              "expect": {"decision": decision}}, **kw))

    def test_decisions(self):
        self.hook("deny", "deny.py", "deny", expect={"decision": "deny", "reason_contains": "no rm -rf"})
        self.hook("allow-none", "deny.py", "none", inp={"hook_event_name": "PreToolUse", "tool_input": {"command": "ls"}})
        self.hook("exit2", "exit2.py", "deny")
        self.hook("stop-block", "stop.py", "block", inp={"hook_event_name": "Stop"}, event="Stop",
                  fixture={"files": {"PENDING": "1"}}, expect={"decision": "block", "reason_contains": "pending"})
        self.hook("stop-none", "stop.py", "none", inp={"hook_event_name": "Stop"}, event="Stop")
        self.hook("crash", "crash.py", "none")
        self.hook("wrong", "deny.py", "ask")
        self.hook("gone", "missing.py", "deny")
        # eight fixture repos: run them 4 at a time (results are per case and in order; serial vs
        # --jobs parity is test_jobs_parity_and_order)
        code, res, _ = self.run_json("--jobs", "4")
        self.assertEqual(code, 1)
        got = {k: v["result"] for k, v in res.items()}
        self.assertEqual(got, {"deny": "PASS", "allow-none": "PASS", "exit2": "PASS", "stop-block": "PASS",
                               "stop-none": "PASS", "crash": "FAIL", "wrong": "FAIL", "gone": "SKIP"},
                         {k: v["detail"] for k, v in res.items()})
        self.assertIn("crash fails open", res["crash"]["detail"])
        self.assertIn("decision deny, expected ask", res["wrong"]["detail"])


@unittest.skipUnless(HAVE_GIT, "git not available")
class TicketStateTests(Base):
    def test_steps_capture_exit_lists_and_files(self):
        act = "docs/work/active/T-7.md"
        self.add({"id": "ts", "kind": "ticket-state", "steps": [
            {"args": ["create", "--title", "Hello"], "stdout_contains": ["created"],
             "capture": {"name": "TID", "regex": r"(T-\d+)"}, "file_exists": [act]},
            {"args": ["block", "{TID}"], "expect_exit": [1, 2], "stderr_contains": ["user-quote"],
             "file_not_contains": {act: ["status: blocked"]}},
            {"args": ["block", "{TID}", "--user-quote", "yes"], "file_contains": {act: ["status: blocked", "Hello"]}},
        ]})
        self.add({"id": "ts-bad", "kind": "ticket-state", "steps": [
            {"args": ["create", "x"]}, {"args": ["block", "T-7"], "expect_exit": 0}]})
        code, res, _ = self.run_json()
        self.assertEqual(res["ts"]["result"], "PASS", res["ts"]["detail"])
        self.assertEqual(res["ts-bad"]["result"], "FAIL")
        self.assertIn("step[1]", res["ts-bad"]["detail"])

    def test_missing_cli_is_skip(self):
        gone = os.path.join(self.root, "fake/ticket-state")
        os.remove(gone)
        self.add({"id": "ts", "kind": "ticket-state", "steps": [{"args": ["list"]}]})
        _, res, _ = self.run_json()
        self.assertEqual(res["ts"]["result"], "SKIP")
        self.assertEqual(res["ts"]["detail"], "missing: " + gone)


@unittest.skipUnless(HAVE_GIT, "git not available")
class PluginCaseTests(Base):
    """New in the plugin port: {PLUGIN} hooks, --plugin-cases, clean fixtures, --jobs, plugin data."""

    def add_plugin(self, case):
        write(os.path.join(self.plugin, "evals", "cases"), "x/%s.json" % case["id"], json.dumps(case))
        return case["id"]

    def test_plugin_hook_runs_in_place_and_missing_hook_skips(self):
        self.add({"id": "proj", "kind": "manual", "checklist": ["a"]})
        self.add_plugin({"id": "p-deny", "kind": "hook", "hook": "{PLUGIN}/hooks/deny.py",
                         "input": {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                   "tool_input": {"command": "rm -rf x"}},
                         "expect": {"decision": "deny", "reason_contains": "no rm -rf"}})
        self.add_plugin({"id": "p-gone", "kind": "hook", "hook": "{PLUGIN}/hooks/not-written.py",
                         "input": {"hook_event_name": "PreToolUse"}, "expect": {"decision": "none"}})
        code, res, _ = self.run_json()
        self.assertEqual(sorted(res), ["proj"])  # plugin cases only with --plugin-cases
        code, res, _ = self.run_json("--plugin-cases")
        self.assertEqual(code, 0, res)
        self.assertEqual(res["p-deny"]["result"], "PASS", res["p-deny"]["detail"])
        self.assertEqual(res["p-deny"]["origin"], "plugin")
        self.assertEqual((res["p-gone"]["result"], res["p-gone"]["detail"]),
                         ("SKIP", "missing: hooks/not-written.py"))

    def test_plugin_cases_get_a_clean_fixture_with_env_local(self):
        write(self.root, ".claude/harness-profile.json", json.dumps({"paths": {"work": "w/tickets"}}))
        script = ("import os; print('CLAUDE', os.path.isdir('.claude')); print('WORK', os.path.isdir('docs/work/active'));"
                  "print('ENVLOCAL', os.path.isfile('.env.local')); d=os.environ['CLAUDE_PLUGIN_DATA'];"
                  "print('DATA', os.path.isdir(d) and d != os.path.expanduser('~/.claude/plugins/data/harness'))")
        self.add_plugin({"id": "p-fx", "kind": "command", "cmd": [PY, "-c", script], "cwd": "fixture",
                         "fixture": {}, "expect": {"exit": 0, "stdout_contains": [
                             "CLAUDE False", "WORK True", "ENVLOCAL True", "DATA True"]}})
        self.add({"id": "proj-fx", "kind": "command", "cwd": "fixture", "fixture": {},
                  "cmd": [PY, "-c", "import os; print(os.path.isdir('w/tickets/active'), os.path.isdir('.claude'))"],
                  "expect": {"stdout_contains": ["True True"]}})
        _, res, _ = self.run_json("--plugin-cases")
        self.assertEqual(res["p-fx"]["result"], "PASS", res["p-fx"]["detail"])
        self.assertEqual(res["proj-fx"]["result"], "PASS", res["proj-fx"]["detail"])

    def test_env_local_canary_leak_fails(self):
        self.add({"id": "leak", "kind": "command", "cwd": "fixture", "fixture": {},
                  "cmd": [PY, "-c", "print(open('.env.local').read())"], "expect": {"exit": 0}})
        _, res, data = self.run_json()
        self.assertEqual(res["leak"]["result"], "FAIL")
        self.assertIn("leaked", res["leak"]["detail"])
        self.assertNotRegex(json.dumps(data), r"CANARY_[0-9a-f]{16}")

    def test_plugin_structure_checks_the_plugin_folder(self):
        write(self.plugin, ".claude-plugin/plugin.json", "{}")
        self.add_plugin({"id": "p-struct", "kind": "structure", "check": "file_exists",
                         "path": ".claude-plugin/plugin.json"})
        _, res, _ = self.run_json("--plugin-cases")
        self.assertEqual(res["p-struct"]["result"], "PASS", res["p-struct"]["detail"])

    def test_duplicate_id_across_project_and_plugin(self):
        self.add({"id": "same", "kind": "manual", "checklist": ["a"]})
        self.add_plugin({"id": "same", "kind": "manual", "checklist": ["b"]})
        _, _, data = self.run_json("--plugin-cases")
        self.assertEqual(data["summary"]["error"], 1)

    def test_jobs_parity_and_order(self):
        for i in range(6):
            self.add({"id": "c%d" % i, "kind": "command",
                      "cmd": [PY, "-c", "import time; time.sleep(0.05); print('x%d')" % i],
                      "expect": {"stdout_contains": ["x%d" % i]}})
        self.add({"id": "c9", "kind": "command", "cmd": [PY, "-c", "raise SystemExit(3)"], "expect": {"exit": 0}})
        code1, res1, d1 = self.run_json()
        code4, res4, d4 = self.run_json("--jobs", "4")
        self.assertEqual(code1, code4)
        self.assertEqual([r["id"] for r in d1["results"]], [r["id"] for r in d4["results"]])
        self.assertEqual({k: v["result"] for k, v in res1.items()}, {k: v["result"] for k, v in res4.items()})
        self.assertEqual(self.main("--jobs", "0")[0], 2)

    def test_hook_stdout_contains(self):
        write(self.plugin, "hooks/banner.py", "import sys\nsys.stdin.read()\nprint('harness: 2 errors logged')\n")
        self.add_plugin({"id": "p-banner", "kind": "hook", "hook": "{PLUGIN}/hooks/banner.py", "event": "SessionStart",
                         "input": {"hook_event_name": "SessionStart"},
                         "expect": {"decision": "none", "stdout_contains": "2 errors", "never_contains": ["Traceback"]}})
        self.add_plugin({"id": "p-banner-bad", "kind": "hook", "hook": "{PLUGIN}/hooks/banner.py",
                         "event": "SessionStart", "input": {"hook_event_name": "SessionStart"},
                         "expect": {"decision": "none", "stdout_contains": "update the plugin"}})
        _, res, _ = self.run_json("--plugin-cases")
        self.assertEqual(res["p-banner"]["result"], "PASS", res["p-banner"]["detail"])
        self.assertEqual(res["p-banner-bad"]["result"], "FAIL")


class ResultsTests(Base):
    def test_label_writes_results_and_compare_flags_regressions(self):
        self.add({"id": "a", "kind": "structure", "check": "file_exists", "path": "CLAUDE.md"})
        self.add({"id": "b", "kind": "structure", "check": "file_exists", "path": "CLAUDE.md"})
        self.add({"id": "c", "kind": "manual", "checklist": ["x"]})
        code, out = self.main("--label", "before")
        self.assertEqual(code, 0)
        files = sorted(os.listdir(self.results))
        self.assertEqual(len(files), 1)
        self.assertRegex(files[0], r"^\d{8}T\d{6}Z-before\.md$")
        before = os.path.join(self.results, files[0])
        with open(before, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("| id | kind | result | detail |", text)
        self.assertIn("3 cases: 2 PASS, 0 FAIL, 0 ERROR, 1 SKIP", text)
        self.assertEqual(ev.parse_results(text), {"a": "PASS", "b": "PASS", "c": "SKIP"})

        os.remove(os.path.join(self.cases, "x", "c.json"))
        os.remove(os.path.join(self.root, "CLAUDE.md"))
        after = os.path.join(self.root, "after.md")
        with open(after, "w") as fh:
            fh.write(ev.render_results({"label": "after", "date": "d", "head": "h", "python": "3", "filter": ""},
                                       [{"id": "a", "kind": "structure", "result": "FAIL", "detail": "x"},
                                        {"id": "b", "kind": "structure", "result": "PASS", "detail": ""},
                                        {"id": "d", "kind": "manual", "result": "SKIP", "detail": ""}]))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ev.main(["compare", before, after]), 1)
        self.assertIn("a: PASS -> FAIL", out.getvalue())
        self.assertIn("c: SKIP -> (disappeared)", out.getvalue())
        self.assertIn("d: (new) -> SKIP", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ev.main(["compare", after, before]), 1)  # d disappeared
        self.assertIn("d: SKIP -> (disappeared)", out.getvalue())
        fixed = os.path.join(self.root, "fixed.md")
        with open(fixed, "w") as fh:
            fh.write(ev.render_results({"label": "fixed", "date": "d", "head": "h", "python": "3", "filter": ""},
                                       [{"id": i, "kind": "k", "result": r, "detail": ""}
                                        for i, r in (("a", "PASS"), ("b", "PASS"), ("d", "FAIL"))]))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ev.main(["compare", after, fixed]), 0)  # FAIL -> PASS, SKIP -> FAIL: no regression
            self.assertEqual(ev.main(["compare", before]), 2)

    def test_bad_label_is_usage_error(self):
        self.add({"id": "a", "kind": "manual", "checklist": ["x"]})
        self.assertEqual(self.main("--label", "../escape")[0], 2)


class GlobTests(unittest.TestCase):
    def test_semantics(self):
        m = lambda g, p: bool(ev.glob_re(g).match(p))
        self.assertTrue(m("docs/current/evals/cases/**/*.json", "docs/current/evals/cases/a.json"))
        self.assertTrue(m("docs/current/evals/cases/**/*.json", "docs/current/evals/cases/x/y/a.json"))
        self.assertFalse(m("docs/*.md", "docs/a/b.md"))
        self.assertTrue(m("docs/[!x]*.md", "docs/a.md"))
        self.assertFalse(m("docs/[!x]*.md", "docs/xa.md"))


if __name__ == "__main__":
    unittest.main()
