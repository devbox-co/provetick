"""Tests for bin/harness-check (json, pycompile, frontmatter, sizes, layout) against temp dirs.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_harness_check.py' -v
Most cases call main() in-process (`call`); `run_tool` keeps real subprocess runs for the CLI
contract (exit codes, report on stdout, usage errors on stderr).
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
TOOL = os.path.join(PLUGIN, "bin", "harness-check")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
from harness_lib import layout, profile  # noqa: E402
HAVE_GIT = shutil.which("git") is not None
with open(TOOL, encoding="utf-8") as _fh:
    _CODE = compile(_fh.read(), TOOL, "exec")


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


class ToolBase(unittest.TestCase):
    """A temp root plus run_tool (subprocess) and call (in-process main)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_tool(self, *args):
        p = subprocess.run([sys.executable, TOOL] + list(args), cwd=self.root,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return p.returncode, p.stdout, p.stderr

    def call(self, *args):
        """main(args) in this process, run from self.root like `run_tool`."""
        mod = types.ModuleType("harness_check_under_test")
        mod.__file__ = TOOL
        exec(_CODE, mod.__dict__)
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            os.chdir(self.root)
            try:
                rc = mod.main(list(args))
            except SystemExit as exc:
                rc = exc.code
            finally:
                os.chdir(old)
        return rc, out.getvalue(), err.getvalue()


class HarnessCheckTests(ToolBase):
    # json
    def test_json_ok_and_bad(self):
        write(self.root, "a/good.json", '{"x": 1}')
        write(self.root, "a/notes.txt", "{not json")
        rc, out, _ = self.run_tool("json", "a")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 file(s) OK", out)
        write(self.root, "a/sub/bad.json", '{"x": ')
        rc, out, _ = self.run_tool("json", "a")
        self.assertEqual(rc, 1, out)
        self.assertIn("a/sub/bad.json: invalid JSON", out)
        self.assertIn("1 of 2 file(s) failed", out)

    def test_json_skips_node_modules_and_claude_worktrees(self):
        write(self.root, "node_modules/x/bad.json", "{")
        write(self.root, ".claude/worktrees/w/bad.json", "{")
        write(self.root, ".claude/settings.json", "{}")
        rc, out, _ = self.call("json")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 file(s) OK", out)

    def test_glob_targets_expand_without_a_shell(self):
        write(self.root, "tools/a.py", "x = 1\n")
        write(self.root, "tools/deep/b.py", "def f(:\n")
        rc, out, _ = self.call("pycompile", "tools/*.py")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 file(s) OK", out)
        rc, out, _ = self.call("pycompile", "tools/**/*.py")
        self.assertEqual(rc, 1, out)
        self.assertIn("tools/deep/b.py: does not compile", out)

    def test_nothing_to_check_passes(self):
        os.makedirs(os.path.join(self.root, "empty"))
        rc, out, _ = self.call("json", "empty")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 file(s) OK", out)

    def test_missing_target_is_usage_error(self):
        rc, _, err = self.run_tool("json", "nope")
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_unknown_kind_is_usage_error(self):
        rc, _, _ = self.call("yaml")
        self.assertEqual(rc, 2)

    # pycompile
    def test_pycompile_writes_no_pyc_into_the_tree(self):
        write(self.root, "h/ok.py", "import os\n")
        rc, out, _ = self.call("pycompile", "h")
        self.assertEqual(rc, 0, out)
        for dp, dns, fns in os.walk(self.root):
            self.assertFalse([f for f in fns if f.endswith(".pyc")], dp)
            self.assertNotIn("__pycache__", dns)

    # frontmatter
    def test_frontmatter_rules(self):
        write(self.root, "s/ok.md", "---\nname: x\ndescription: >\n  long text\ntools:\n- Read\n# note\n---\n# body\n")
        write(self.root, "s/plain.md", "# no frontmatter\n---\n")
        rc, out, _ = self.call("frontmatter", "s")
        self.assertEqual(rc, 0, out)
        self.assertIn("2 file(s) OK", out)
        cases = {
            "unclosed.md": ("---\nname: x\n# body\n", "no closing ---"),
            "notkey.md": ("---\nname: x\njust words\n---\n", "line 3: not a `key: value` line"),
            "dup.md": ("---\nname: x\nname: y\n---\n", "duplicate key name"),
            "cont.md": ("---\n  indented first\n---\n", "continuation before any key"),
        }
        for name, (text, msg) in cases.items():
            with self.subTest(name=name):
                write(self.root, "f/" + name, text)
                rc, out, _ = self.call("frontmatter", "f/" + name)
                self.assertEqual(rc, 1, out)
                self.assertIn(msg, out)

    def test_frontmatter_crlf_closing_line(self):
        write(self.root, "w.md", "---\r\nname: x\r\n---\r\nbody\r\n")
        rc, out, _ = self.call("frontmatter", "w.md")
        self.assertEqual(rc, 0, out)

    # --changed
    @unittest.skipUnless(HAVE_GIT, "git not installed")
    def test_changed_checks_only_changed_and_untracked_files(self):
        def git(*a):
            subprocess.run(["git", "-C", self.root] + list(a), check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        git("init", "-q")
        git("config", "user.email", "t@example.invalid")
        git("config", "user.name", "t")
        write(self.root, "old_bad.json", "{")  # committed: not changed, not checked
        write(self.root, "kept.json", "{}")
        git("add", "-A")
        git("commit", "-qm", "init")
        rc, out, _ = self.call("json", "--changed")
        self.assertEqual(rc, 0, out)
        self.assertIn("0 file(s) OK", out)
        write(self.root, "kept.json", "{")       # modified
        write(self.root, "new.json", '{"a": 1}')  # untracked
        rc, out, _ = self.call("json", "--changed")
        self.assertEqual(rc, 1, out)
        self.assertIn("kept.json: invalid JSON", out)
        self.assertNotIn("old_bad.json", out)
        self.assertIn("1 of 2 file(s) failed", out)
        rc, _, err = self.call("json", "--changed", "x.json")
        self.assertEqual(rc, 2, err)
        rc, _, err = self.call("json", "--base", "HEAD")
        self.assertEqual(rc, 2, err)


def lines(n, head=""):
    return head + "".join("line %d\n" % i for i in range(n))


class SizesLayoutTests(ToolBase):
    """`harness-check sizes` and `layout` (lib/harness_lib/layout.py)."""

    def setUp(self):
        super().setUp()
        self.data = tempfile.TemporaryDirectory()
        self.addCleanup(self.data.cleanup)
        patch = mock.patch.dict(os.environ, {"CLAUDE_PLUGIN_DATA": self.data.name, "HARNESS_SWITCHES": "defaults"})
        patch.start()
        self.addCleanup(patch.stop)
        profile._CACHE.clear()
        self.addCleanup(profile._CACHE.clear)

    def profile(self, data):
        write(self.root, ".claude/harness-profile.json", json.dumps(data))

    def sizes(self, *extra):
        return self.call("sizes", self.root, "--no-session", *extra)

    def test_a_small_project_passes(self):
        write(self.root, "CLAUDE.md", lines(20))
        write(self.root, "skills/a/SKILL.md", "---\nname: a\ndescription: short\n---\n" + lines(50))
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 0, out)
        self.assertIn("0 over budget, 0 warning(s)", out)

    def test_claude_md_lines_and_bytes(self):
        write(self.root, "CLAUDE.md", lines(201))
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL CLAUDE.md: 201 lines (budget 200)", out)
        write(self.root, "CLAUDE.md", "x" * 5000 + "\n")
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL CLAUDE.md: 5001 bytes (budget 4096)", out)
        self.profile({"budgets": {"claudeMdBytes": 6000}})   # a profile budget overrides
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 0, out)

    def test_rules_without_paths_count_and_rules_with_paths_do_not(self):
        write(self.root, ".claude/rules/always.md", lines(201))
        write(self.root, ".claude/rules/scoped.md", '---\npaths:\n  - "src/**"\n---\n' + lines(400))
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL .claude/rules/always.md: 201 lines", out)
        self.assertNotIn("scoped.md", out)

    def test_skill_lines_everywhere_but_worktrees_and_node_modules(self):
        for rel in ("skills/big/SKILL.md", ".claude/skills/big2/SKILL.md",
                    ".claude/worktrees/w/.claude/skills/x/SKILL.md", "node_modules/p/skills/y/SKILL.md"):
            write(self.root, rel, lines(501))
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL skills/big/SKILL.md: 501 lines (budget 500)", out)
        self.assertIn("FAIL .claude/skills/big2/SKILL.md: 501 lines", out)
        self.assertNotIn("worktrees", out)
        self.assertNotIn("node_modules", out)

    def test_long_descriptions_of_skills_and_agents(self):
        long = "word " * 320                                    # 1600 characters
        write(self.root, "skills/a/SKILL.md", "---\nname: a\ndescription: %s\n---\nbody\n" % long)
        write(self.root, ".claude/skills/b/SKILL.md",
              "---\nname: b\ndescription: >\n  %s\n  %s\nother: 1\n---\n" % (long[:800], long[:800]))
        write(self.root, "agents/scout.md", '---\nname: scout\ndescription: "%s"\n---\n' % long)
        write(self.root, ".claude/agents/ok.md", "---\nname: ok\ndescription: fine\n---\n")
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL skills/a/SKILL.md: description is 1599 characters (budget 1536)", out)
        self.assertIn("FAIL .claude/skills/b/SKILL.md: description is", out)
        self.assertIn("FAIL agents/scout.md: description is", out)
        self.assertNotIn("ok.md", out)

    def test_warnings_do_not_fail(self):
        self.profile({"paths": {"docsRoot": "kb", "lessons": "kb/lessons", "playbooks": "kb/playbooks"}})
        write(self.root, "kb/lessons/L-1.md", lines(61))
        write(self.root, "kb/playbooks/deploy.md", lines(301))
        write(self.root, "kb/big.md", "y" * 40001)
        write(self.root, "docs/ignored.md", "y" * 50000)              # outside docsRoot
        rc, out, _ = self.sizes()
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN kb/lessons/L-1.md: lesson is 61 lines (budget 60)", out)
        self.assertIn("WARN kb/playbooks/deploy.md: playbook is 301 lines (budget 300)", out)
        self.assertIn("WARN kb/big.md: 40001 characters (budget 40000): read by section", out)
        self.assertNotIn("ignored.md", out)
        self.assertIn("0 over budget, 3 warning(s)", out)

    def test_session_start_output_is_measured_in_a_temp_data_dir(self):
        self.profile({"budgets": {"sessionStartChars": 5}})
        before = sorted(os.listdir(self.data.name))
        rc, out, _ = self.call("sizes", self.root)
        self.assertEqual(rc, 1, out)
        self.assertRegex(out, r"FAIL session-start: output is \d+ characters \(budget 5\)")
        self.assertEqual(sorted(os.listdir(self.data.name)), before)   # the real data dir is untouched
        self.profile({})
        rc, out, _ = self.call("sizes", self.root)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("not measured", out)

    def test_the_plugin_itself_fits_its_budgets(self):
        rc, out, _ = self.call("sizes", PLUGIN)
        self.assertEqual(rc, 0, out)

    def test_usage(self):
        self.assertEqual(self.call("sizes", self.root, "extra")[0], 2)
        self.assertEqual(self.call("layout", os.path.join(self.root, "nope"))[0], 2)
        self.assertEqual(self.call("layout", "--changed")[0], 2)
        self.assertEqual(self.call("json", "--strict")[0], 2)

    def test_layout_reports_and_strict_fails(self):
        rc, out, _ = self.call("layout", self.root)
        self.assertEqual(rc, 0, out)
        for rel in ("docs/", "docs/work/", "docs/brain/lessons/", "docs/brain/", "docs/playbooks/",
                    "docs/architecture/", "docs/work/evidence/"):
            self.assertIn("layout: missing %s (paths." % rel, out)
        self.assertIn("layout: .harness/ is not gitignored", out)
        self.assertEqual(self.call("layout", self.root, "--strict")[0], 1)
        for rel in ("docs/work/evidence", "docs/brain/lessons", "docs/brain", "docs/playbooks", "docs/architecture"):
            os.makedirs(os.path.join(self.root, rel), exist_ok=True)
        write(self.root, ".gitignore", "node_modules\n/.harness/\n")
        rc, out, _ = self.call("layout", self.root, "--strict")
        self.assertEqual(rc, 0, out)
        self.assertIn("harness-check layout: OK", out)

    def test_layout_follows_profile_paths(self):
        self.profile({"paths": {"docsRoot": "kb", "work": "kb/work", "lessons": "kb/lessons",
                                "brain": "kb/brain", "playbooks": "kb/play", "architecture": "kb/arch",
                                "evidence": "kb/work/evidence"}})
        got = layout.layout_problems(self.root, profile.load(self.root))
        self.assertIn("missing kb/play/ (paths.playbooks)", got)
        self.assertFalse(any("docs/" in p for p in got), got)

    def test_cheap_layout_runs_no_subprocess(self):
        write(self.root, ".gitignore", ".harness\n")
        prof = profile.load(self.root)
        with mock.patch("subprocess.run", side_effect=AssertionError("subprocess")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("subprocess")):
            got = layout.layout_problems(self.root, prof, cheap=True)
        self.assertNotIn(".harness/ is not gitignored", got)

    @unittest.skipUnless(HAVE_GIT, "git not installed")
    def test_full_layout_asks_git_and_cheap_reads_text_only(self):
        subprocess.run(["git", "init", "-q", self.root], check=True)
        write(self.root, ".gitignore", ".harn*\n")                    # a pattern only git understands
        prof = profile.load(self.root)
        self.assertIn(".harness/ is not gitignored", layout.layout_problems(self.root, prof, cheap=True))
        self.assertNotIn(".harness/ is not gitignored", layout.layout_problems(self.root, prof, cheap=False))


class ContextTests(ToolBase):
    """0.4.0: `context` sums the description words that load on every turn (model-invoked skills,
    every agent) and fails above the budget (350)."""

    def plugin(self, skill_words, user_words, agent_words):
        write(self.root, "skills/a/SKILL.md", "---\nname: a\ndescription: %s\n---\nbody\n" % ("w " * skill_words))
        write(self.root, "skills/u/SKILL.md", "---\nname: u\ndescription: %s\ndisable-model-invocation: true\n"
              "---\nbody\n" % ("w " * user_words))
        write(self.root, "agents/x.md", "---\nname: x\ndescription: %s\n---\nbody\n" % ("w " * agent_words))

    def test_counts_model_invoked_skills_and_agents_only(self):
        self.plugin(200, 500, 150)
        code, out, _ = self.call("context", self.root)
        self.assertEqual(code, 0, out)
        self.assertIn("skill a: 200", out)
        self.assertIn("agent x: 150", out)
        self.assertNotIn("skill u", out)
        self.assertIn("harness-check context: 350 words per turn (budget 350)", out)

    def test_over_the_budget_fails(self):
        self.plugin(200, 0, 151)
        code, out, _ = self.call("context", self.root)
        self.assertEqual(code, 1)
        self.assertIn("harness-check context: 351 words per turn (budget 350): over budget", out)

    def test_the_shipped_plugin_is_within_the_budget(self):
        code, out, _ = self.call("context", PLUGIN)
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
