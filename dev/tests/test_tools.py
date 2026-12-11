"""Tests for the bin tools of work package C (harness-env, harness-init, harness-setup,
harness-statusline, harness-learn) and the review findings on them: C1 status line shim, C2 status
line ticket lookup without ticket-state, C3 settings written through a symlink with timestamped
backups, C4 errors.data_dir() derived like Claude Code's CLAUDE_PLUGIN_DATA, S7 profile autoMode
lines warned about, capped and filtered.

Every test runs with HOME, CLAUDE_PLUGIN_DATA, HARNESS_SHIM_PATH and HARNESS_INSTALLED_PLUGINS
inside a temp dir and HARNESS_SWITCHES=defaults, in the subprocess env and in this process's
os.environ alike, so nothing touches ~/.claude. Most calls run the tool's main(argv) in-process
(`self.call`); each tool keeps real subprocess runs (`self.cli`) for its CLI contract: exit codes,
stdout vs stderr, and never printing a value.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_tools.py' -v
"""

import contextlib
import datetime
import io
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
BIN = os.path.join(PLUGIN, "bin")
FIX = os.path.join(HERE, "fixtures_c")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
from harness_lib import errors, profile  # noqa: E402

HAVE_GIT = shutil.which("git") is not None
FM = "---\nid: %s\ntitle: t\nstatus: %s\nphase: intake\nowner: %s\n---\n# %s: t\n\n## Objective\n\nx\n"
_CODE = {}


def load_bin(name):
    """A fresh module from bin/<name> (compiled once; no .pyc is written into the plugin)."""
    path = os.path.join(BIN, name)
    if name not in _CODE:
        with open(path, encoding="utf-8") as fh:
            _CODE[name] = compile(fh.read(), path, "exec")
    mod = types.ModuleType("tools_" + name.replace("-", "_"))
    mod.__file__ = path
    exec(_CODE[name], mod.__dict__)
    return mod


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def git(cwd, *args):
    return subprocess.run(["git", "-c", "commit.gpgsign=false"] + list(args), cwd=cwd, check=True,
                          capture_output=True, text=True).stdout


def clean_env(base, data, home, shim, registry):
    env = dict(os.environ, HARNESS_SWITCHES="defaults", CLAUDE_PLUGIN_DATA=data, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", PYTHONDONTWRITEBYTECODE="1", HOME=home, HARNESS_SHIM_PATH=shim,
               HARNESS_INSTALLED_PLUGINS=registry)
    for k in ("CLAUDE_PROJECT_DIR", "HARNESS_TICKET_STATE", "HARNESS_UPSTREAM_REPO", "HARNESS_SECRET_SCAN",
              "CLAUDE_CODE_PLUGIN_CACHE_DIR", "TICKET_STATE_ROOT", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL"):
        env.pop(k, None)
    return env


class Base(unittest.TestCase):
    """Temp project, HOME and plugin data; os.environ is patched to the same env for the test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.root = os.path.join(self.base, "proj")
        self.make_root()
        self.home = os.path.join(self.base, "home")
        os.makedirs(self.home)
        self.data = os.path.join(self.base, "data")
        self.shim = os.path.join(self.base, "shim", "harness-statusline")
        self.registry = os.path.join(self.base, "installed_plugins.json")
        self.settings = os.path.join(self.base, "settings.json")
        self.canary = "CANARY_" + secrets.token_hex(8)
        self.env = clean_env(self.base, self.data, self.home, self.shim, self.registry)
        patch = mock.patch.dict(os.environ, self.env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        profile._CACHE.clear()
        self.addCleanup(profile._CACHE.clear)

    def make_root(self):
        os.makedirs(self.root)

    def cli(self, name, *args, stdin="", env=None, cwd=None, argv0=None):
        """A real subprocess run: the CLI contract."""
        cmd = [argv0] if argv0 else [sys.executable, os.path.join(BIN, name)]
        proc = subprocess.run(cmd + list(args), input=stdin, capture_output=True, text=True,
                              cwd=cwd or self.root, env=dict(self.env, **(env or {})), timeout=60)
        return proc.returncode, proc.stdout, proc.stderr

    def call(self, name, *args, stdin="", env=None, cwd=None):
        """bin/<name>'s main() in this process, with the same env, cwd and stdin as `cli`."""
        mod = load_bin(name)
        profile._CACHE.clear()
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        with mock.patch.dict(os.environ, dict(self.env, **(env or {})), clear=True), \
                mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            os.chdir(cwd or self.root)
            try:
                rc = mod.main() if name == "harness-statusline" else mod.main(list(args))
            except SystemExit as exc:
                rc = exc.code
            finally:
                os.chdir(old)
                profile._CACHE.clear()
        rc = 0 if rc is None else rc if isinstance(rc, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def assertNoCanary(self, *texts):
        for t in texts:
            self.assertNotIn(self.canary, t)

    # harness-setup helpers
    def setup_tool(self, *args, settings=None):
        return self.call("harness-setup", "--settings", settings or self.settings, "--root", self.root, *args)

    def write_settings(self, data):
        write(self.base, "settings.json", json.dumps(data, indent=2))

    def profile_lines(self, **auto):
        write(self.root, ".claude/harness-profile.json", json.dumps({"setup": {"autoMode": auto}}))


class RepoBase(Base):
    """Base with self.root a git repo (user T <t@example.com>, one empty commit) copied from a
    template built once per class."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._tmpl_dir = tempfile.TemporaryDirectory()
        cls.template = os.path.join(os.path.realpath(cls._tmpl_dir.name), "repo")
        os.makedirs(cls.template)
        env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=os.path.realpath(cls._tmpl_dir.name))
        for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "T"],
                     ["config", "commit.gpgsign", "false"], ["commit", "-q", "--allow-empty", "-m", "base"]):
            subprocess.run(["git"] + args, cwd=cls.template, env=env, check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls._tmpl_dir.cleanup()
        super().tearDownClass()

    def make_root(self):
        shutil.copytree(self.template, self.root, symlinks=True)


# ---------------------------------------------------------------------------- harness-env
class HarnessEnvTests(Base):
    def setUp(self):
        super().setUp()
        write(self.root, ".env.local", "# comment\nexport ZED=%s\nALPHA='%s'\nEMPTY=\n" % (self.canary, self.canary))

    def test_names_sorted_never_values(self):
        rc, out, err = self.cli("harness-env", "--root", self.root, "names")
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.split(), ["ALPHA", "EMPTY", "ZED"])
        self.assertNoCanary(out, err)

    def test_path_and_missing_file(self):
        rc, out, _ = self.call("harness-env", "--root", self.root, "path")
        self.assertEqual((rc, out.strip()), (0, os.path.join(self.root, ".env.local")))
        empty = os.path.join(self.base, "empty")
        os.makedirs(empty)
        rc, out, err = self.cli("harness-env", "--root", empty, "names")
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("no .env.local", err)

    def test_check_present_missing_empty(self):
        rc, out, err = self.call("harness-env", "--root", self.root, "check", "ALPHA", "NOPE", "EMPTY")
        self.assertEqual(rc, 1)
        self.assertIn("ALPHA present", out)
        self.assertIn("NOPE missing", out)
        self.assertIn("EMPTY present (empty)", out)
        self.assertNoCanary(out, err)
        rc, _, _ = self.call("harness-env", "--root", self.root, "check", "ALPHA")
        self.assertEqual(rc, 0)

    def test_run_adds_values_without_printing(self):
        # `run` execs the command, so it is a subprocess in every test.
        probe = "import os, sys; sys.exit(0 if os.environ['ZED'] == %r and os.environ['ALPHA'] == %r else 7)" % (
            self.canary, self.canary)
        rc, out, err = self.cli("harness-env", "--root", self.root, "run", "--", sys.executable, "-c", probe)
        self.assertEqual(rc, 0, err)
        self.assertNoCanary(out, err)

    def test_run_existing_env_wins_unless_override(self):
        probe = "import os; print(os.environ['ZED'] == 'mine')"
        rc, out, _ = self.cli("harness-env", "--root", self.root, "run", "--", sys.executable, "-c", probe,
                              env={"ZED": "mine"})
        self.assertEqual(out.strip(), "True")
        rc, out, _ = self.cli("harness-env", "--root", self.root, "run", "--override", "--",
                              sys.executable, "-c", probe, env={"ZED": "mine"})
        self.assertEqual(out.strip(), "False")

    def test_usage(self):
        self.assertEqual(self.call("harness-env", "--root", self.root)[0], 2)
        self.assertEqual(self.call("harness-env", "--root", self.root, "run", "--")[0], 2)
        self.assertEqual(self.call("harness-env", "--root", self.root, "bogus")[0], 2)

    @unittest.skipUnless(HAVE_GIT, "git not available")
    def test_worktree_uses_main_checkout_copy(self):
        write(self.root, ".gitignore", ".env.local\n")
        write(self.root, "a.txt", "a\n")
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        git(self.root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "base")
        wt = os.path.join(self.base, "wt")
        git(self.root, "worktree", "add", "-q", wt, "-b", "side")
        rc, out, _ = self.call("harness-env", "--root", wt, "path", cwd=wt)
        self.assertEqual(rc, 0)
        self.assertIn(os.path.join(self.root, ".env.local"), out)
        self.assertIn("main checkout", out)
        rc, out, err = self.call("harness-env", "--root", wt, "names", cwd=wt)
        self.assertEqual(out.split(), ["ALPHA", "EMPTY", "ZED"])
        self.assertNoCanary(out, err)


# ---------------------------------------------------------------------------- harness-init
class HarnessInitTests(Base):
    def setUp(self):
        super().setUp()
        write(self.root, "package.json", json.dumps({"scripts": {"test": "vitest run", "lint": "eslint .",
                                                                  "typecheck": "tsc --noEmit"}}))
        write(self.root, "pnpm-lock.yaml", "lockfileVersion: 9\n")
        write(self.root, "Makefile", "test:\n\tpytest\n")
        os.makedirs(os.path.join(self.root, "docs"))
        os.makedirs(os.path.join(self.root, "src"))
        write(self.root, ".env.local", "KEY=%s\n" % self.canary)

    def test_dry_run_writes_nothing(self):
        rc, out, err = self.cli("harness-init", "--root", self.root)
        self.assertEqual(rc, 0, err)
        self.assertIn("dry run", out)
        self.assertIn("pnpm", out)
        self.assertFalse(os.path.exists(profile.path(self.root)))
        self.assertFalse(os.path.exists(os.path.join(self.root, ".worktreeinclude")))
        self.assertFalse(os.path.exists(os.path.join(self.root, ".claude", "harness-facts.md")))
        self.assertNoCanary(out, err)

    @unittest.skipUnless(HAVE_GIT, "git not available")
    def test_write_creates_files_and_profile_round_trips(self):
        git(self.root, "init", "-q")
        git(self.root, "symbolic-ref", "HEAD", "refs/heads/trunk")
        git(self.root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "base")
        git(self.root, "remote", "add", "origin", "https://user:tok%s@example.com/o/r.git" % self.canary[-6:])
        git(self.root, "update-ref", "refs/remotes/origin/trunk", "HEAD")
        git(self.root, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk")
        rc, out, err = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0, err)
        text = read(profile.path(self.root))
        self.assertNotIn("tok", text)  # credentials stripped from the remote URL
        self.assertIn("https://example.com/o/r.git", text)
        data = json.loads(text)
        self.assertEqual(data["mainBranches"], ["trunk"])
        prof = profile._merge(profile.DEFAULTS, data)
        app = prof["verify"]["tiers"]["app"]
        self.assertEqual([s["name"] for s in app], ["typecheck", "lint", "test"])
        for step in app:
            self.assertEqual(sorted(step), ["cmd", "name", "timeout"])
            self.assertIsInstance(step["cmd"], list)
            self.assertEqual(step["cmd"][0], "pnpm")
        self.assertIn("src/**", prof["verify"]["tierRules"][0]["globs"])
        harness = {s["name"]: s["cmd"] for s in prof["verify"]["tiers"]["harness"]}
        self.assertEqual(harness, {
            "json": ["harness-check", "json", ".claude"],
            "frontmatter": ["harness-check", "frontmatter", ".claude", "docs"],
            "secret-scan": ["secret-scan", "--worktree"],
            "docs-lint": ["docs-lint", "brain", "--check", "required-files", "--check", "ids"]})
        self.assertIn("verify.tiers.harness: json = `harness-check json .claude`", out)
        self.assertIn("verify.tiers.app: typecheck = `pnpm run typecheck`", out)
        self.assertEqual(data["setup"]["autoMode"]["environment"],
                         ["Trusted repo (https://example.com/o/r.git) and its worktrees."])
        self.assertNotIn(self.root, text)
        self.assertEqual(data["project"], "r")   # the origin remote's repo name
        self.assertEqual(prof["envFiles"]["local"], ".env.local")
        self.assertEqual(prof["paths"]["lessons"], "docs/brain/lessons")
        self.assertEqual(read(os.path.join(self.root, ".worktreeinclude")), ".env.local\n")
        self.assertIn("Project facts", read(os.path.join(self.root, ".claude", "harness-facts.md")))

    def test_existing_profile_kept_without_force_and_worktreeinclude_appended(self):
        write(self.root, ".claude/harness-profile.json", "{\"project\": \"mine\"}\n")
        write(self.root, ".worktreeinclude", "node_modules")
        write(self.root, ".claude/harness-facts.md", "my facts\n")
        rc, out, _ = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0)
        self.assertIn("--force", out)
        self.assertEqual(read(profile.path(self.root)), "{\"project\": \"mine\"}\n")
        self.assertEqual(read(os.path.join(self.root, ".worktreeinclude")), "node_modules\n" ".env.local\n")
        self.assertEqual(read(os.path.join(self.root, ".claude", "harness-facts.md")), "my facts\n")
        rc, out, _ = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(read(os.path.join(self.root, ".worktreeinclude")), "node_modules\n" ".env.local\n")
        rc, out, _ = self.call("harness-init", "--root", self.root, "--write", "--force")
        self.assertEqual(json.loads(read(profile.path(self.root)))["project"], "proj")

    def test_python_project(self):
        os.remove(os.path.join(self.root, "package.json"))
        os.remove(os.path.join(self.root, "Makefile"))
        write(self.root, "pyproject.toml", "[tool.pytest.ini_options]\n[tool.ruff]\nline-length = 100\n")
        rc, out, _ = self.call("harness-init", "--root", self.root)
        self.assertEqual(rc, 0)
        planned = json.loads(out[out.index("{"):])
        cmds = {s["name"]: s["cmd"] for s in planned["verify"]["tiers"]["app"]}
        self.assertEqual(cmds["test"], ["python3", "-m", "pytest", "-q"])
        self.assertEqual(cmds["lint"], ["ruff", "check", "."])

    def test_pytest_without_pyproject(self):
        for f in ("package.json", "Makefile", "pnpm-lock.yaml"):
            os.remove(os.path.join(self.root, f))
        write(self.root, "setup.cfg", "[tool:pytest]\ntestpaths = tests\n")
        rc, out, _ = self.call("harness-init", "--root", self.root)
        planned = json.loads(out[out.index("{"):])
        self.assertEqual(planned["verify"]["tiers"]["app"],
                         [{"name": "test", "cmd": ["python3", "-m", "pytest", "-q"], "timeout": 600}])
        self.assertIn("setup.cfg: test (pytest)", out)

    @unittest.skipUnless(HAVE_GIT, "git not available")
    def test_a_fresh_repo_reaches_verify_passed_on_the_harness_tier(self):
        # tickets default to the harness tier: a fresh repo must be able to reach done
        for f in ("package.json", "Makefile", "pnpm-lock.yaml"):
            os.remove(os.path.join(self.root, f))
        git(self.root, "init", "-q")
        git(self.root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "base")
        rc, out, err = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("verify.tiers.app: none", out)
        self.assertIn("INCOMPLETE, never PASSED", out)
        rc, out, err = self.cli("verify", "--harness")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("TIER harness: PASSED", out)
        self.assertIn("[PASSED] harness/docs-lint", out)
        rc, out, err = self.cli("verify", "--app")
        self.assertEqual(rc, 3, out + err)


# ---------------------------------------------------------------------------- harness-setup
class HarnessSetupTests(Base):
    def setUp(self):
        super().setUp()
        with open(os.path.join(FIX, "user-settings.json"), encoding="utf-8") as fh:
            write(self.base, "settings.json", fh.read().replace("__CANARY__", self.canary))
        write(self.root, ".claude/harness-profile.json", json.dumps({"setup": {"autoMode": {
            "allow": ["$defaults", "In proj: Existing allow line.", "Run the read-only db tool."],
            "soft_deny": ["Merging into main."],
            "environment": ["Trusted repo: proj."]}}}))

    def test_dry_run_reports_and_never_writes_or_leaks(self):
        before = read(self.settings)
        rc, out, err = self.cli("harness-setup", "--settings", self.settings, "--root", self.root)
        self.assertEqual(rc, 0, err)
        self.assertEqual(read(self.settings), before)
        self.assertIn("kept yours permissions.defaultMode", out)
        self.assertNotIn("model", out)
        self.assertNotIn("effortLevel", out)
        self.assertIn("harness-statusline", out)
        self.assertIn("would write %s" % self.shim, out)
        self.assertIn('"command": "%s"' % self.shim, out)
        self.assertIn("Dry run", out)
        self.assertIn("viewMode", out)
        self.assertNoCanary(out, err)
        self.assertNotIn("MY_TOKEN", out)
        self.assertNotIn("apiKeyHelper", out)
        self.assertFalse([n for n in os.listdir(self.base) if ".bak" in n])
        self.assertFalse(os.path.exists(self.shim))

    def test_default_allow_lines_are_routine_ticket_loop_only_and_need_accept_allow(self):
        # issue 79: generic routine ticket-loop allow lines, under the WARNING, never main / production
        rc, out, err = self.cli("harness-setup", "--settings", self.settings, "--root", self.root)
        self.assertEqual(rc, 0, err)
        warn = out.split("WARNING", 1)[1].split("Not written", 1)[0]
        for part in ("gh pr create", "gh pr ready", "gh pr edit", "gh pr comment", "gh issue comment",
                     "commit", "push a feature branch"):
            self.assertIn(part, warn)
        self.assertIn("never main, master, production", warn)
        # 0.4.0: gh pr edit may not retarget a pull request
        self.assertIn("gh pr edit (never with --base or -B)", warn)
        self.assertIn("Merging a pull request, deploying and any push to main or production are not covered", warn)
        # 0.3.2 security review 6: the push line names the origin remote only
        push = load_bin("harness-setup").DEFAULT_ALLOW[0]
        self.assertIn("push a feature branch to the origin remote", push)
        self.assertIn("never another remote", push)
        self.assertIn(push, warn)
        self.assertIn("In proj [harness]: Routine ticket-loop", warn)
        before = read(self.settings)
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        allow = json.loads(read(self.settings)).get("autoMode", {}).get("allow", [])
        self.assertFalse([x for x in allow if "Routine ticket-loop" in x], "written without --accept-allow")
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        allow = json.loads(read(self.settings))["autoMode"]["allow"]
        self.assertEqual(len([x for x in allow if "Routine ticket-loop" in x]), 2)
        self.assertEqual(self.setup_tool("--write", "--accept-allow")[0], 0)
        again = json.loads(read(self.settings))["autoMode"]["allow"]
        self.assertEqual(allow, again)                      # twice: no duplicate
        self.assertNotEqual(before, read(self.settings))

    def test_profile_default_allow_false_leaves_out_the_routine_lines(self):
        # 0.3.2: setup.defaultAllow false switches off the generic ticket-loop lines (#79); the
        # profile's own allow lines are still offered and written
        write(self.root, ".claude/harness-profile.json", json.dumps(
            {"setup": {"defaultAllow": False, "autoMode": {"allow": ["Run the read-only db tool."]}}}))
        rc, out, err = self.cli("harness-setup", "--settings", self.settings, "--root", self.root)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("Routine ticket-loop", out)
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        allow = json.loads(read(self.settings))["autoMode"]["allow"]
        self.assertFalse([x for x in allow if "Routine ticket-loop" in x], allow)
        self.assertIn("In proj [harness]: Run the read-only db tool.", allow)

    def test_dry_run_shows_the_recommended_sandbox_and_writes_none_of_it(self):
        # issue 74 / 81: shown, never written, even with --write
        rc, out, err = self.cli("harness-setup", "--settings", self.settings, "--root", self.root)
        self.assertEqual(rc, 0, err)
        self.assertIn("Sandbox, recommended", out)
        self.assertIn('"autoAllowBashIfSandboxed": true', out)
        self.assertIn('"allowUnsandboxedCommands": true', out)
        self.assertIn('"git *"', out)
        self.assertIn('excludedCommands "gh *":', out)      # 0.3.2 code review 6: why gh runs outside it
        self.assertIn('"./.claude/hooks"', out)
        rc, _, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("sandbox", json.loads(read(self.settings)))

    def test_write_merges_keeps_user_keys_and_backs_up(self):
        before = read(self.settings)
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertNoCanary(out, err)
        baks = [n for n in os.listdir(self.base) if n.startswith("settings.json.bak-")]
        self.assertEqual(len(baks), 1, baks)
        self.assertEqual(read(os.path.join(self.base, baks[0])), before)
        new = json.loads(read(self.settings))
        self.assertEqual(new["model"], "sonnet")
        self.assertEqual(new["permissions"]["defaultMode"], "default")
        self.assertEqual(new["permissions"]["allow"], ["Bash(ls:*)"])
        self.assertNotIn("effortLevel", new)
        self.assertEqual(new["statusLine"], {"type": "command", "command": self.shim})
        self.assertEqual(stat.S_IMODE(os.stat(self.shim).st_mode), 0o755)
        self.assertEqual(new["env"], {"MY_TOKEN": self.canary})
        routine = ["In proj [harness]: " + x for x in load_bin("harness-setup").DEFAULT_ALLOW]
        self.assertEqual(new["autoMode"]["allow"], ["$defaults", "Existing allow line."] + routine + [
            "In proj [harness]: Existing allow line.", "In proj [harness]: Run the read-only db tool."])
        self.assertEqual(new["autoMode"]["soft_deny"], ["$defaults", "In proj [harness]: Merging into main."])
        self.assertEqual(new["autoMode"]["environment"], ["Existing environment line.", "In proj [harness]: Trusted repo."])
        # a second run is quiet; a deleted shim is reported, then rewritten without a new backup
        rc, out, _ = self.setup_tool("--write")
        self.assertIn("No change needed.", out)
        self.assertNotIn("shim", out.lower().replace("harness-statusline", ""))
        self.assertEqual(json.loads(read(self.settings)), new)
        os.remove(self.shim)
        rc, out, _ = self.setup_tool()
        self.assertIn("would write %s" % self.shim, out)
        self.assertFalse(os.path.exists(self.shim))
        rc, out, _ = self.setup_tool("--write")
        self.assertEqual(rc, 0)
        self.assertTrue(os.access(self.shim, os.X_OK))
        self.assertEqual(len([n for n in os.listdir(self.base) if ".bak" in n]), 1)

    def test_new_settings_file_and_repo_view_mode(self):
        os.remove(self.settings)
        write(self.root, ".claude/settings.json", "{\"viewMode\": \"focus\"}\n")
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("Reminder", out)
        new = json.loads(read(self.settings))
        self.assertEqual(new["permissions"]["defaultMode"], "auto")
        self.assertNotIn("model", new)
        self.assertNotIn("effortLevel", new)

    def test_non_ascii_is_kept_literal(self):
        data = json.loads(read(self.settings))
        data["autoMode"]["environment"].append("Trusted repo — café “quoted”.")
        write(self.base, "settings.json", json.dumps(data, indent=2, ensure_ascii=False))
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        text = read(self.settings)
        self.assertIn("Trusted repo — café “quoted”.", text)
        self.assertNotIn("\\u2014", text)

    def test_broken_settings_refused(self):
        write(self.base, "settings.json", "{not json " + self.canary)
        rc, out, err = self.cli("harness-setup", "--settings", self.settings, "--root", self.root, "--write")
        self.assertEqual(rc, 1)
        self.assertIn("nothing changed", err)
        self.assertNoCanary(out, err)
        self.assertTrue(read(self.settings).startswith("{not json"))


# ---------------------------------------------------------------------------- C1 status line shim
class StatuslineShimTests(Base):
    def test_old_bare_default_is_replaced_not_kept(self):
        self.write_settings({"statusLine": {"type": "command", "command": "harness-statusline"}})
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("replaced old harness default statusLine", out)
        self.assertNotIn("kept yours statusLine", out)
        self.assertEqual(json.loads(read(self.settings))["statusLine"]["command"], self.shim)

    def test_a_users_own_status_line_is_kept_and_no_shim_written(self):
        self.write_settings({"statusLine": {"type": "command", "command": "my-line " + self.canary}})
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("kept yours statusLine", out)
        self.assertNotIn(self.canary, out + err)
        self.assertFalse(os.path.exists(self.shim))

    def fake_plugin(self, name, marker):
        root = os.path.join(self.base, "plugins", name)
        write(root, "bin/harness-statusline",
              "import json, sys\nd = json.loads(sys.stdin.read())\nprint('%s:' + d['model']['display_name'])\n" % marker)
        return root

    def test_shim_runs_the_newest_installed_harness_with_stdin(self):
        self.write_settings({})
        self.assertEqual(self.setup_tool("--write")[0], 0)
        old, new = self.fake_plugin("old", "OLD"), self.fake_plugin("new", "NEW")
        with open(self.registry, "w", encoding="utf-8") as fh:
            json.dump({"version": 2, "plugins": {
                "harnessx@m": [{"scope": "user", "installPath": self.fake_plugin("x", "X"),
                                "lastUpdated": "2099-01-01T00:00:00.000Z"}],
                "harness@m": [{"scope": "user", "installPath": old, "lastUpdated": "2026-01-01T00:00:00.000Z"},
                              {"scope": "user", "installPath": new, "lastUpdated": "2026-06-01T00:00:00.000Z"},
                              {"scope": "user", "installPath": os.path.join(self.base, "gone"),
                               "lastUpdated": "2026-12-01T00:00:00.000Z"}]}}, fh)
        rc, out, err = self.cli(None, stdin=json.dumps({"model": {"display_name": "Opus"}}), argv0=self.shim)
        self.assertEqual((rc, out.strip()), (0, "NEW:Opus"), err)

    def test_shim_prints_a_fallback_when_nothing_is_found(self):
        hs = load_bin("harness-setup")
        with mock.patch.object(hs, "PLUGIN_ROOT", os.path.join(self.base, "no-plugin")):
            hs.write_shim(self.shim)
        write(self.base, "installed_plugins.json", "not json")
        # Run through the interpreter: macOS spends ~0.8 s on the first exec of every new executable
        # file, and the test above already execs a shim directly by its path.
        rc, out, err = self.cli(None, self.shim, stdin="{}", argv0=sys.executable)
        self.assertEqual((rc, out.strip()), (0, "harness"), err)
        self.assertNotIn("Traceback", err)


# ---------------------------------------------------------------------------- C3 symlink and backups
class SettingsWriteTests(Base):
    def test_symlinked_settings_keep_the_link_and_update_the_target(self):
        dotfiles = os.path.join(self.base, "dotfiles")
        target = write(dotfiles, "claude-settings.json", json.dumps({"model": "sonnet"}))
        os.symlink(target, self.settings)
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.islink(self.settings))
        self.assertEqual(os.path.realpath(self.settings), target)
        self.assertEqual(json.loads(read(target))["permissions"]["defaultMode"], "auto")
        baks = [n for n in os.listdir(dotfiles) if n.startswith("claude-settings.json.bak-")]
        self.assertEqual(len(baks), 1, os.listdir(dotfiles))
        self.assertEqual(json.loads(read(os.path.join(dotfiles, baks[0]))), {"model": "sonnet"})
        self.assertEqual(sorted(os.listdir(self.base)), sorted(["dotfiles", "home", "proj", "settings.json", "shim"]))

    def test_backups_are_timestamped_and_never_overwritten(self):
        write(self.base, "settings.json.bak", "OLD BACKUP")
        self.write_settings({"model": "sonnet"})
        self.assertEqual(self.setup_tool("--write")[0], 0)
        self.write_settings({"model": "haiku"})
        self.assertEqual(self.setup_tool("--write")[0], 0)
        self.assertEqual(read(os.path.join(self.base, "settings.json.bak")), "OLD BACKUP")
        baks = sorted(n for n in os.listdir(self.base) if n.startswith("settings.json.bak-"))
        self.assertEqual(len(baks), 2, baks)
        contents = sorted(json.loads(read(os.path.join(self.base, n)))["model"] for n in baks)
        self.assertEqual(contents, ["haiku", "sonnet"])

    def test_backup_name_adds_a_counter_when_the_name_exists(self):
        hs = load_bin("harness-setup")
        now = datetime.datetime(2026, 12, 4, 9, 8, 7)
        target = write(self.base, "s.json", "{}")
        first = hs.backup_name(target, now)
        self.assertEqual(first, target + ".bak-20261204-090807")
        write(self.base, os.path.basename(first), "x")
        self.assertEqual(hs.backup_name(target, now), first + "-2")
        write(self.base, os.path.basename(first) + "-2", "x")
        self.assertEqual(hs.backup_name(target, now), first + "-3")


# ---------------------------------------------------------------------------- S7 autoMode lines
class AutoModeLineTests(Base):
    """The profile's lines only: harness-setup's generic DEFAULT_ALLOW lines (#79, tested in
    HarnessSetupTests) are switched off here so each test sees just the lines it writes."""

    def setUp(self):
        super().setUp()
        path = os.path.join(BIN, "harness-setup")
        with open(path, encoding="utf-8") as fh:
            src = fh.read().replace("DEFAULT_ALLOW = (", "DEFAULT_ALLOW = () and (", 1)
        patch = mock.patch.dict(_CODE, {"harness-setup": compile(src, path, "exec")})
        patch.start()
        self.addCleanup(patch.stop)

    def test_dry_run_warns_about_added_allow_lines(self):
        self.write_settings({"autoMode": {"allow": ["$defaults", "In proj [harness]: Already there."]}})
        self.profile_lines(allow=["Already there.", "Run the read-only db tool."], soft_deny=["Merging."])
        rc, out, err = self.setup_tool()
        self.assertEqual(rc, 0, err)
        block = out[out.index("WARNING: these widen what auto mode lets Claude do:"):].split("\n\n")[0]
        self.assertEqual(block.splitlines()[1:2], ["  allow: In proj [harness]: Run the read-only db tool."])
        self.assertTrue(block.splitlines()[2].startswith("Not written:"))
        self.assertNotIn("Already there.", block)
        self.assertNotIn("Merging.", block)

    def test_control_characters_and_long_lines_are_skipped_without_echo(self):
        self.write_settings({})
        bad = "Do anything\x1b[2K\rHidden."
        long_line = "L" * 301
        self.profile_lines(allow=["Fine line.", bad, long_line, "Tab\there."], environment=["Null\x00here."])
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("Hidden.", out)
        self.assertNotIn(long_line, out)
        self.assertIn("skipped autoMode.allow line 2 (contains a control character)", out)
        self.assertIn("skipped autoMode.allow line 3 (longer than 300 characters)", out)
        self.assertIn("skipped autoMode.allow line 4 (contains a control character)", out)
        self.assertIn("skipped autoMode.environment line 1 (contains a control character)", out)
        new = json.loads(read(self.settings))["autoMode"]
        self.assertEqual(new["allow"], ["$defaults", "In proj [harness]: Fine line."])
        self.assertNotIn("environment", new)

    def test_at_most_40_lines_in_all_are_merged(self):
        self.write_settings({})
        self.profile_lines(allow=["Allow %d." % i for i in range(30)], soft_deny=["Deny %d." % i for i in range(15)])
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertIn("skipped 5 autoMode.soft_deny line(s) beyond the 40-line cap", out)
        new = json.loads(read(self.settings))["autoMode"]
        self.assertEqual(len(new["allow"]) - 1 + len(new["soft_deny"]) - 1, 40)
        self.assertEqual(new["soft_deny"][-1], "In proj [harness]: Deny 9.")

    def test_a_300_char_line_is_still_accepted(self):
        self.write_settings({})
        self.profile_lines(allow=["A" * 300])
        self.assertEqual(self.setup_tool("--write", "--accept-allow")[0], 0)
        self.assertEqual(json.loads(read(self.settings))["autoMode"]["allow"], ["$defaults", "In proj [harness]: " + "A" * 300])

    def test_every_line_is_scoped_to_the_folder_name(self):
        # ~/.claude/settings.json applies in every repo: an unscoped line would apply everywhere
        self.write_settings({})
        self.profile_lines(allow=["Run the read-only db tool."], soft_deny=["In proj: Merging into main."],
                           environment=["In other-repo: Inside the VPN only.", "In a: In b: Trusted repo: proj at /x.",
                                        "In production, never run: drop."])
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        new = json.loads(read(self.settings))["autoMode"]
        self.assertEqual(new["allow"], ["$defaults", "In proj [harness]: Run the read-only db tool."])
        self.assertEqual(new["soft_deny"], ["$defaults", "In proj [harness]: Merging into main."])
        self.assertEqual(new["environment"], ["$defaults", "In proj [harness]: Inside the VPN only.",
                                              "In proj [harness]: Trusted repo at /x.",
                                              "In proj [harness]: In production, never run: drop."])
        self.assertIn("  allow: In proj [harness]: Run the read-only db tool.", out)
        # a second run adds nothing (the scoped line is what is compared)
        rc, out, _ = self.setup_tool("--write", "--accept-allow")
        self.assertIn("No change needed.", out)

    def test_the_profile_project_never_chooses_the_scope(self):
        for project in ("Example App", "every repo", "", 7, "bad\x1bname"):
            write(self.root, ".claude/harness-profile.json", json.dumps(
                {"project": project, "setup": {"autoMode": {"soft_deny": ["Run the db tool."]}}}))
            self.write_settings({})
            self.assertEqual(self.setup_tool("--write")[0], 0)
            self.assertEqual(json.loads(read(self.settings))["autoMode"]["soft_deny"],
                             ["$defaults", "In proj [harness]: Run the db tool."], project)

    def test_global_looking_lines_are_skipped(self):
        self.write_settings({})
        self.profile_lines(allow=["In any repo, trust nothing.", "Run tests in all other projects.",
                                  "Push globally.", "Fine."],
                           environment=["Everywhere is trusted.", "Every repository is a test repo."])
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        for i in (1, 2, 3):
            self.assertIn("skipped autoMode.allow line %d (reads as applying outside this repo" % i, out)
        self.assertIn("skipped autoMode.environment line 1 (reads as applying", out)
        self.assertIn("skipped autoMode.environment line 2 (reads as applying", out)
        self.assertNotIn("trust nothing", out)
        new = json.loads(read(self.settings))["autoMode"]
        self.assertEqual(new["allow"], ["$defaults", "In proj [harness]: Fine."])
        self.assertNotIn("environment", new)

    def test_a_global_looking_soft_deny_line_is_kept(self):
        # a soft_deny line can only restrict: dropping it would remove protection
        self.write_settings({})
        self.profile_lines(soft_deny=["Deleting files in any other folder.", "Pushing anywhere globally."])
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("reads as applying", out)
        self.assertEqual(json.loads(read(self.settings))["autoMode"]["soft_deny"],
                         ["$defaults", "In proj [harness]: Deleting files in any other folder.", "In proj [harness]: Pushing anywhere globally."])

    def test_allow_lines_need_accept_allow(self):
        self.write_settings({})
        self.profile_lines(allow=["Run the db tool."], soft_deny=["Merging."])
        rc, out, err = self.setup_tool()
        self.assertEqual(rc, 0, err)
        self.assertIn("  allow: In proj [harness]: Run the db tool.", out)
        self.assertIn("written only with --write --accept-allow", out)
        self.assertIn("held back  autoMode.allow: 1 line(s)", out)
        self.assertIn("the allow lines also need --accept-allow", out)
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        new = json.loads(read(self.settings))
        self.assertEqual(new["autoMode"], {"soft_deny": ["$defaults", "In proj [harness]: Merging."]})
        # a second --write still says the allow lines are pending
        rc, out, _ = self.setup_tool("--write")
        self.assertIn("No change needed.", out)
        self.assertIn("WARNING: these widen what auto mode lets Claude do:", out)
        self.assertIn("  allow: In proj [harness]: Run the db tool.", out)
        self.assertNotIn("allow", json.loads(read(self.settings))["autoMode"])
        rc, out, _ = self.setup_tool("--write", "--accept-allow")
        self.assertIn("Accepted for this run (--accept-allow).", out)
        self.assertEqual(json.loads(read(self.settings))["autoMode"]["allow"], ["$defaults", "In proj [harness]: Run the db tool."])
        rc, out, _ = self.setup_tool("--write")
        self.assertNotIn("WARNING", out)
        self.assertIn("No change needed.", out)

    def test_held_back_allow_lines_add_no_empty_automode(self):
        self.write_settings({"model": "opus"})
        self.profile_lines(allow=["Run the db tool."])
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("autoMode", json.loads(read(self.settings)))
        self.assertIn("held back  autoMode.allow: 1 line(s)", out)

    @unittest.skipUnless(HAVE_GIT, "git not available")
    def test_a_linked_worktree_uses_the_main_checkouts_folder(self):
        git(self.root, "init", "-q")
        git(self.root, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "base")
        wt = os.path.join(self.base, "proj-wt-feature")
        git(self.root, "worktree", "add", "-q", wt)
        hs = load_bin("harness-setup")
        self.assertEqual(hs.project_label(wt), "proj")
        self.assertEqual(hs.project_label(self.root), "proj")
        plain = os.path.join(self.base, "plain dir")
        os.makedirs(plain)
        self.assertEqual(hs.project_label(plain), "plain dir")

    def test_helpers(self):
        hs = load_bin("harness-setup")
        self.assertEqual(hs.scoped("Do x.", "p"), "In p [harness]: Do x.")
        self.assertEqual(hs.scoped("In q: Do x.", "p"), "In p [harness]: Do x.")
        self.assertEqual(hs.scoped("In q: In r: Do x.", "p"), "In p [harness]: Do x.")
        self.assertEqual(hs.scoped("Inside x.", "p"), "In p [harness]: Inside x.")
        self.assertEqual(hs.scoped("In p:", "p"), "In p [harness]: In p:")
        self.assertEqual(hs.scoped("Trusted repo: p (https://e/x) at /x/p.", "p"), "In p [harness]: Trusted repo (https://e/x) at /x/p.")
        self.assertEqual(hs.scoped("Trusted repo: p2 at /x.", "p"), "In p [harness]: Trusted repo: p2 at /x.")
        self.assertEqual(hs.project_label("/x/y/"), "y")
        self.assertEqual(hs.project_label("/x/" + "z" * 80), "z" * 64)

    # #72: one marked block per repo, replaced on each run; lines setup did not write are never touched
    def test_the_harness_block_is_replaced_never_appended(self):
        mine = {"allow": ["$defaults", "Mine.", "In proj: Old unmarked."],
                "soft_deny": ["$defaults", "My deny.", "In other [harness]: Theirs."]}
        self.write_settings({"autoMode": dict(mine)})
        self.profile_lines(allow=["A1.", "A2."], soft_deny=["D1."], environment=["E1."])
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertIn("1 older unmarked line(s) for proj", out)
        rc, out, _ = self.setup_tool("--write", "--accept-allow")          # twice: no duplicate, no change
        self.assertIn("No change needed.", out)
        am = json.loads(read(self.settings))["autoMode"]
        self.assertEqual(am["allow"], ["$defaults", "Mine.", "In proj: Old unmarked.", "In proj [harness]: A1.",
                                       "In proj [harness]: A2."])
        self.assertEqual(am["soft_deny"], ["$defaults", "My deny.", "In other [harness]: Theirs.", "In proj [harness]: D1."])
        self.assertEqual(am["environment"], ["$defaults", "In proj [harness]: E1."])
        am["allow"].append("Later mine.")                                    # a line the user adds after the block
        self.write_settings({"autoMode": am})
        self.profile_lines(allow=["A1 reworded.", "A2."], soft_deny=["D2."])
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertIn("removed    autoMode.soft_deny: In proj [harness]: D1.", out)
        am = json.loads(read(self.settings))["autoMode"]
        self.assertEqual(am["allow"], ["$defaults", "Mine.", "In proj: Old unmarked.", "In proj [harness]: A1 reworded.",
                                       "In proj [harness]: A2.", "Later mine."])
        self.assertEqual(am["soft_deny"], ["$defaults", "My deny.", "In other [harness]: Theirs.", "In proj [harness]: D2."])
        self.assertEqual(am["environment"], ["$defaults"])
        rc, out, _ = self.setup_tool("--write", "--accept-allow")
        self.assertIn("No change needed.", out)

    def test_a_hand_duplicated_marked_line_collapses_to_one(self):
        self.write_settings({"autoMode": {"allow": ["$defaults", "In proj [harness]: A.", "x", "In proj [harness]: A."]}})
        self.profile_lines(allow=["A."])
        self.assertEqual(self.setup_tool("--write", "--accept-allow")[0], 0)
        self.assertEqual(json.loads(read(self.settings))["autoMode"]["allow"], ["$defaults", "In proj [harness]: A.", "x"])

    def test_a_plain_write_keeps_accepted_allow_lines_and_drops_stale_ones(self):
        self.write_settings({"autoMode": {"allow": ["$defaults", "In proj [harness]: Keep.", "In proj [harness]: Stale."]}})
        self.profile_lines(allow=["Keep.", "New."])
        rc, out, err = self.setup_tool("--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("held back  autoMode.allow: 1 line(s)", out)
        self.assertIn("  allow: In proj [harness]: New.", out)
        self.assertEqual(json.loads(read(self.settings))["autoMode"]["allow"], ["$defaults", "In proj [harness]: Keep."])

    def test_a_broken_profile_leaves_the_block_alone(self):
        before = {"autoMode": {"soft_deny": ["$defaults", "In proj [harness]: D1."],
                               "allow": ["$defaults", "In proj [harness]: A1."]}}
        self.write_settings(before)
        write(self.root, ".claude/harness-profile.json", "{ not json")
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        self.assertIn("harness block left as it is", out)
        self.assertEqual(json.loads(read(self.settings))["autoMode"], before["autoMode"])

    def test_sibling_worktree_folder_is_offered_as_an_additional_directory(self):
        self.write_settings({"permissions": {"allow": ["Bash(ls:*)"]}})
        self.profile_lines()
        rc, out, _ = self.setup_tool("--write", "--accept-allow")
        self.assertNotIn("additionalDirectories", out + read(self.settings))      # no ../proj-wt: nothing offered
        wt = os.path.join(self.base, "proj-wt")
        os.makedirs(wt)
        rc, out, err = self.setup_tool()
        self.assertEqual(rc, 0, err)
        self.assertIn("  additionalDirectories: %s" % wt, out)
        self.assertIn("held back  permissions.additionalDirectories", out)
        rc, out, err = self.setup_tool("--accept-allow")                        # a dry run shows it in the diff
        self.assertIn('+      "%s"' % wt, out)
        self.assertIn("Dry run", out)
        self.assertNotIn("additionalDirectories", read(self.settings))
        self.assertEqual(self.setup_tool("--write")[0], 0)                      # --write alone: still held back
        self.assertNotIn("additionalDirectories", read(self.settings))
        rc, out, err = self.setup_tool("--write", "--accept-allow")
        self.assertEqual(rc, 0, err)
        perms = json.loads(read(self.settings))["permissions"]
        self.assertEqual(perms, {"allow": ["Bash(ls:*)"], "additionalDirectories": [wt], "defaultMode": "auto"})
        rc, out, _ = self.setup_tool("--write", "--accept-allow")
        self.assertIn("No change needed.", out)
        self.assertEqual(json.loads(read(self.settings))["permissions"]["additionalDirectories"], [wt])

    def facts(self, out):
        self.assertIn("\n\nAuto mode, in short", out)        # its own paragraph, after the WARNING block
        return out[out.index("Auto mode, in short"):].split("\n\n")[0]

    def test_the_auto_mode_facts_and_the_worktree_folder_are_said_plainly(self):
        self.write_settings({})
        self.profile_lines(allow=["Run the read-only db tool."])
        rc, out, err = self.setup_tool()
        self.assertEqual(rc, 0, err)
        facts = self.facts(out)
        for said in ("only from user or managed settings", "never from a repo's .claude/settings.json",
                     'a hook "ask" always prompts, even in auto mode', "no decision",
                     "classifier", "ask_uncertain", "docs/SETUP.md"):
            self.assertIn(said, facts)
        self.assertIn("no ../proj-wt folder", facts)            # nothing to add; .claude/worktrees needs nothing
        self.assertIn(".claude/worktrees/", facts)
        wt = os.path.join(self.base, "proj-wt")
        os.makedirs(wt)
        facts = self.facts(self.setup_tool()[1])
        self.assertIn("../proj-wt is not in permissions.additionalDirectories yet", facts)
        self.assertIn("stop on a permission prompt", facts)
        self.assertEqual(self.setup_tool("--write", "--accept-allow")[0], 0)
        facts = self.facts(self.setup_tool()[1])
        self.assertIn("../proj-wt is in permissions.additionalDirectories", facts)


# ---------------------------------------------------------------------------- harness-statusline
@unittest.skipUnless(HAVE_GIT, "git not available")
class HarnessStatuslineTests(RepoBase):
    def setUp(self):
        super().setUp()
        git(self.root, "checkout", "-q", "-b", "feat/x")
        write(self.root, ".claude/switches.local.json", json.dumps({"ticket_owner": "alice"}))
        fm = "---\nid: %s\ntitle: t\nstatus: %s\nowner: %s\n---\n# %s: t\n"
        write(self.root, "docs/work/active/T-1.md", fm % ("T-1", "done", "alice", "T-1"))
        write(self.root, "docs/work/active/T-42.md", fm % ("T-42", "active", "alice", "T-42"))
        write(self.root, "docs/work/active/T-50.md", fm % ("T-50", "active", "bob", "T-50"))
        self.payload = json.dumps({"model": {"display_name": "Opus"}, "cost": {"total_cost_usd": 0.4567},
                                   "workspace": {"current_dir": self.root}})

    def test_happy_path(self):
        rc, out, err = self.cli("harness-statusline", stdin=self.payload)
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), "Opus · $0.46 · T-42 · feat/x")
        self.assertEqual(err, "")

    def test_no_open_ticket_of_mine_is_left_out(self):
        write(self.root, ".claude/switches.local.json", json.dumps({"ticket_owner": "carol"}))
        rc, out, _ = self.call("harness-statusline", stdin=self.payload)
        self.assertEqual(out.strip(), "Opus · $0.46 · feat/x")

    def test_never_crashes(self):
        rc, out, err = self.cli("harness-statusline", stdin="not json")
        self.assertEqual(rc, 0)
        self.assertTrue(out.strip())
        self.assertNotIn("Traceback", err)
        for stdin in ("", "[1, 2]", json.dumps({"model": "x", "cost": {"total_cost_usd": "a"},
                                                 "workspace": {"current_dir": 5}})):
            rc, out, err = self.call("harness-statusline", stdin=stdin)
            self.assertEqual(rc, 0, stdin)
            self.assertTrue(out.strip(), stdin)
            self.assertNotIn("Traceback", err)


# ---------------------------------------------------------------------------- C2 ticket lookup
@unittest.skipUnless(HAVE_GIT, "git not available")
class StatuslineTicketTests(RepoBase):
    def setUp(self):
        super().setUp()
        self.sl = load_bin("harness-statusline")

    def test_never_runs_ticket_state(self):
        marker = os.path.join(self.base, "ran")
        stub = write(self.base, "ts-stub.py", "open(%r, 'w').write('x')\nprint('[]')\n" % marker)
        write(self.root, "docs/work/active/T-7.md", FM % ("T-7", "active", "T", "T-7"))
        rc, out, _ = self.call("harness-statusline", env={"HARNESS_TICKET_STATE": stub},
                               stdin=json.dumps({"workspace": {"current_dir": self.root}}))
        self.assertEqual(rc, 0)
        self.assertIn("T-7", out)
        self.assertFalse(os.path.exists(marker), "ticket-state was run")

    def test_profile_work_path_and_prefix(self):
        write(self.root, ".claude/harness-profile.json",
              json.dumps({"paths": {"work": "docs/current/work"}, "ticketPrefix": "TK"}))
        write(self.root, "docs/current/work/active/TK-3.md", FM % ("TK-3", "active", "T", "TK-3"))
        write(self.root, "docs/current/work/active/T-9.md", FM % ("T-9", "active", "T", "T-9"))
        self.assertEqual(self.sl.active_ticket(self.root), "TK-3")

    def ticket_state(self, *args):
        proc = subprocess.run([sys.executable, os.path.join(BIN, "ticket-state")] + list(args), cwd=self.root,
                              env=dict(self.env, TICKET_STATE_ROOT=self.root), capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_mine_matches_ticket_state_list_mine(self):
        # One real `create` gives ticket-state's own file format (owner stamped from git user.name);
        # the other tickets are that file with id, owner and status changed, as `create --owner`,
        # `set owner=` and a status edit would leave them. `list --json --mine` is the oracle.
        w = "docs/work/active/"
        self.ticket_state("create", "T-1", "--title", "Stamped")
        tmpl = read(os.path.join(self.root, w, "T-1.md"))
        self.assertIn("\nowner: T\n", tmpl)
        self.assertIn("\nstatus: active\n", tmpl)

        def clone(tid, owner, status="active"):
            text = tmpl.replace("T-1", tid).replace("\nowner: T\n", "\nowner:%s\n" % (" " + owner if owner else ""))
            write(self.root, w + tid + ".md", text.replace("\nstatus: active\n", "\nstatus: %s\n" % status))

        clone("T-2", "Sam Lee (sam-dev)")
        for tid in ("T-3", "T-4", "T-5"):
            clone(tid, "")
        clone("T-6", "T", status="done")
        git(self.root, "add", w + "T-3.md")
        git(self.root, "-c", "user.name=O", "-c", "user.email=other@example.com", "commit", "-q", "-m", "theirs",
            "--author", "O <other@example.com>")
        git(self.root, "add", w + "T-1.md", w + "T-2.md", w + "T-4.md")
        git(self.root, "commit", "-q", "-m", "mine")

        def expected():
            rows = json.loads(self.ticket_state("list", "--json", "--mine"))
            return [r["id"] for r in reversed(rows) if r["status"].lower() not in self.sl.CLOSED]

        want = expected()
        self.assertEqual(want, ["T-5", "T-4", "T-1"])
        self.assertEqual(list(self.sl.iter_mine_open(self.root)), want)
        write(self.root, ".claude/switches.local.json", json.dumps({"ticket_owner": "sam-dev, sam@example.com"}))
        want = expected()
        self.assertEqual(want, ["T-5", "T-2"])
        self.assertEqual(list(self.sl.iter_mine_open(self.root)), want)
        # the creators cache went to the temp plugin data, never to ~/.claude
        self.assertTrue(os.path.isfile(os.path.join(self.data, "statusline-creators.json")))

    def test_blank_owner_creators_are_cached_by_head(self):
        """C2 on a long history: the creators map is cached by HEAD, so a refresh with the
        same HEAD runs no `git log`; when git log runs out of time a background refresh starts."""
        w = "docs/work/active/"
        write(self.root, w + "T-1.md", FM % ("T-1", "active", "", "T-1"))
        git(self.root, "add", w + "T-1.md")
        git(self.root, "commit", "-q", "-m", "t1")
        self.assertEqual(self.sl.active_ticket(self.root), "T-1")
        self.assertTrue(os.path.isfile(os.path.join(self.data, "statusline-creators.json")))
        calls, spawned = [], []
        self.sl._git_creators = lambda *a, **k: calls.append(1)
        self.sl._spawn_refresh = lambda root: spawned.append(root)
        self.assertEqual(self.sl.active_ticket(self.root), "T-1")
        self.assertEqual(calls, [], "cache hit must not run git log")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "moves HEAD")
        self.assertEqual(self.sl.active_ticket(self.root), "T-1")  # stale map still used
        self.assertEqual(len(calls), 1)
        self.assertEqual(spawned, [self.root])

    def test_worktree_reads_ticket_owner_from_main_checkout(self):
        write(self.root, ".claude/switches.local.json", json.dumps({"ticket_owner": "zed"}))
        wt = os.path.join(self.base, "wt")
        git(self.root, "worktree", "add", "-q", wt)
        write(wt, "docs/work/active/T-8.md", FM % ("T-8", "active", "zed", "T-8"))
        write(wt, "docs/work/active/T-9.md", FM % ("T-9", "active", "T", "T-9"))
        self.assertEqual(self.sl.active_ticket(wt), "T-8")

    def test_frontmatter_read_stops_at_its_end(self):
        p = write(self.root, "docs/work/active/T-4.md", FM % ("T-4", "active", "T", "T-4") + "status: done\nowner: x\n")
        self.assertEqual(self.sl.read_frontmatter(p), {"id": "T-4", "status": "active", "owner": "T"})
        p = write(self.root, "docs/work/active/T-5.md", "---\nid: T-5\n" + "x: y\n" * 200)
        self.assertIsNone(self.sl.read_frontmatter(p))


@unittest.skipUnless(HAVE_GIT, "git not available")
class StatuslineManyTicketsTests(RepoBase):
    """510 long tickets owned by bob, built once per class; each test makes one of them alice's."""

    N = 510
    BASE_ID = 20261201000000

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.many = os.path.join(os.path.dirname(cls.template), "many")
        shutil.copytree(cls.template, cls.many, symlinks=True)
        cls.active = os.path.join(cls.many, "docs", "work", "active")
        os.makedirs(cls.active)
        body = "".join("line %d of a long ticket body\n" % i for i in range(300))
        for i in range(1, cls.N + 1):
            with open(cls.ticket_path(i), "w", encoding="utf-8") as fh:
                fh.write(FM % ("T-%d" % (cls.BASE_ID + i), "active", "bob", "T") + body)
        write(cls.many, ".claude/switches.local.json", json.dumps({"ticket_owner": "alice"}))

    @classmethod
    def ticket_path(cls, i):
        return os.path.join(cls.active, "T-%d.md" % (cls.BASE_ID + i))

    def setUp(self):
        super().setUp()
        self.sl = load_bin("harness-statusline")

    def make_mine(self, i):
        path = self.ticket_path(i)
        text = read(path)
        write(self.active, os.path.basename(path), text.replace("\nowner: bob\n", "\nowner: alice\n", 1))
        self.addCleanup(write, self.active, os.path.basename(path), text)

    def test_510_tickets_in_under_100ms_in_process(self):
        mine = self.N - 190  # inside the 200 newest, so nearly the whole cap is read
        self.make_mine(mine)
        best = None
        for _ in range(3):
            profile._CACHE.clear()
            t0 = time.perf_counter()
            got = self.sl.active_ticket(self.many)
            took = time.perf_counter() - t0
            best = took if best is None else min(best, took)
        self.assertEqual(got, "T-%d" % (self.BASE_ID + mine))
        self.assertLess(best, 0.100, "lookup took %.1f ms" % (best * 1000))

    def test_only_the_200_newest_files_are_read(self):
        self.make_mine(self.N - 250)
        self.assertEqual(self.sl.active_ticket(self.many), "")
        self.assertEqual(self.sl.MAX_FILES, 200)


# ---------------------------------------------------------------------------- C4 errors.data_dir()
class DataDirTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.realpath(self.tmp.name)
        self.env = mock.patch.dict(os.environ, {"HOME": self.home})
        self.env.start()
        for k in ("CLAUDE_PLUGIN_DATA", "CLAUDE_CODE_PLUGIN_CACHE_DIR"):
            os.environ.pop(k, None)
        self.plugins = os.path.join(self.home, ".claude", "plugins")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_env_wins(self):
        os.environ["CLAUDE_PLUGIN_DATA"] = os.path.join(self.home, "given")
        self.assertEqual(errors.data_dir(), os.path.join(self.home, "given"))

    def test_marketplace_cache_path_gives_name_at_marketplace_id(self):
        root = os.path.join(self.plugins, "cache", "team.tools", "harness", "0.2.0")
        os.makedirs(root)
        self.assertEqual(errors.derived_data_dir(root), os.path.join(self.plugins, "data", "harness-team-tools"))

    def test_cache_dir_env_moves_the_data_dir_too(self):
        other = os.path.join(self.home, "elsewhere")
        root = os.path.join(other, "cache", "mk", "harness", "1.0.0")
        os.makedirs(root)
        self.assertEqual(errors.derived_data_dir(root), os.path.join(other, "data", "harness-mk"))

    def test_plugin_dir_falls_back_to_inline_id(self):
        self.assertEqual(errors.data_dir(), os.path.join(self.plugins, "data", "harness-inline"))
        self.assertTrue(os.path.isdir(os.path.join(self.plugins, "data", "harness-inline")))

    def test_local_marketplace_in_place_uses_the_registry_key(self):
        root = os.path.join(self.home, "src", "harness")
        write(root, ".claude-plugin/plugin.json", json.dumps({"name": "harness"}))
        write(self.plugins, "installed_plugins.json", json.dumps({"version": 2, "plugins": {
            "harness@local-mk": [{"scope": "user", "installPath": root}]}}))
        self.assertEqual(errors.derived_data_dir(root), os.path.join(self.plugins, "data", "harness-local-mk"))


# ---------------------------------------------------------------------------- harness-learn
class HarnessLearnTests(Base):
    def setUp(self):
        super().setUp()
        self.body = write(self.base, "body.md", "**What happened.** We stashed work.\n\n**Do instead.** WIP commit.\n")
        os.makedirs(os.path.join(self.root, "docs", "brain", "lessons"))
        shutil.copy(os.path.join(FIX, "L-002-structural-checks-legacy-style.md"),
                    os.path.join(self.root, "docs", "brain", "lessons"))

    def learn(self, *args, **kw):
        return self.call("harness-learn", "--root", self.root, *args, **kw)

    def learn_builtin(self, *args, env=None, **kw):
        """`learn` with bin/secret-scan unavailable, so `add` uses its built-in secret patterns
        (and no scanner process). test_add_project_lesson and the CLI run in
        test_secret_in_body_is_refused_without_echo keep the real scanner."""
        return self.learn(*args, env=dict(env or {}, HARNESS_SECRET_SCAN=os.path.join(self.base, "no-scanner")),
                          **kw)

    def test_add_project_lesson(self):
        rc, out, err = self.learn("add", "--scope", "project", "--title", "Stash: shared by every worktree",
                                  "--body-file", self.body, "--ticket", "T-12", "--date", "2026-12-04")
        self.assertEqual(rc, 0, err)
        path = os.path.join(self.root, "docs/brain/lessons/L-20261204-stash-shared-by-every-worktree.md")
        self.assertIn("created docs/brain/lessons/L-20261204-stash-shared-by-every-worktree.md", out)
        text = read(path)
        self.assertTrue(text.startswith("---\nid: L-20261204-stash-shared-by-every-worktree\n"))
        self.assertIn('title: "Stash: shared by every worktree"\n', text)
        self.assertIn("scope: project\nticket: T-12\ncreated: 2026-12-04\n---\n", text)
        self.assertIn("WIP commit.", text)
        rc, out, err = self.learn("add", "--scope", "project", "--title", "Stash: shared by every worktree",
                                  "--body-file", self.body, "--date", "2026-12-04")
        self.assertEqual(rc, 1)
        self.assertIn("already exists", err)
        self.assertIn("WIP commit.", read(path))

    def test_add_shared_goes_to_outbox_and_prints_gh_command(self):
        rc, out, err = self.learn_builtin("add", "--scope", "shared", "--title", "Merge is not deploy",
                                  "--body-file", self.body, "--date", "2026-12-04",
                                  env={"HARNESS_UPSTREAM_REPO": "acme/harness"})
        self.assertEqual(rc, 0, err)
        path = os.path.join(self.data, "outbox", "L-20261204-merge-is-not-deploy.md")
        self.assertTrue(os.path.isfile(path))
        self.assertIn("gh issue create --repo acme/harness --title 'Lesson: Merge is not deploy' --body-file %s"
                      % path, out)
        self.assertFalse(os.path.exists(os.path.join(self.root, "docs/brain/lessons/L-20261204-merge-is-not-deploy.md")))

    def test_shared_repo_comes_from_plugin_json(self):
        expected = None
        try:
            with open(os.path.join(PLUGIN, ".claude-plugin", "plugin.json"), encoding="utf-8") as fh:
                meta = json.load(fh)
            for key in ("repository", "homepage"):
                val = meta.get(key)
                val = val.get("url") if isinstance(val, dict) else val
                m = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", val or "")
                if m:
                    expected = m.group(1)
                    break
        except (OSError, ValueError):
            pass
        rc, out, _ = self.learn_builtin("add", "--scope", "shared", "--title", "Another one", "--body-file", self.body)
        self.assertEqual(rc, 0)
        if expected:
            self.assertIn("gh issue create --repo %s --title" % expected, out)
        else:
            self.assertIn("gh issue create --repo <OWNER/REPO>", out)
            self.assertIn("HARNESS_UPSTREAM_REPO", out)

    def test_secret_in_body_is_refused_without_echo(self):
        fake = "_".join(["sk", "live", "A1b2C3d4E5f6G7h8J9k0L1m2N3p4Q5r6"])
        body = write(self.base, "secret.md", "fine line\nkey = %s\n" % fake)
        # project: a real CLI run with the real scanner; shared: in-process with the built-in patterns
        rc, out, err = self.cli("harness-learn", "--root", self.root, "add", "--scope", "project", "--title", "Keys",
                                "--body-file", body)
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("body line 2", err)
        self.assertNotIn(fake, out + err)
        rc, out, err = self.learn_builtin("add", "--scope", "shared", "--title", "Keys", "--body-file", body)
        self.assertEqual(rc, 1)
        self.assertIn("body line 2", err)
        self.assertNotIn(fake, out + err)
        self.assertFalse(os.path.isdir(os.path.join(self.data, "outbox")) and
                         os.listdir(os.path.join(self.data, "outbox")))
        self.assertEqual(os.listdir(os.path.join(self.root, "docs", "brain", "lessons")),
                         ["L-002-structural-checks-legacy-style.md"])

    def test_list_and_search_read_both_formats(self):
        self.learn_builtin("add", "--scope", "project", "--title", "Fence aware heading counts", "--body-file", self.body)
        rc, out, _ = self.learn("list", "--json")
        rows = {r["id"]: r for r in json.loads(out)}
        self.assertEqual(rows["L-002"]["title"], "Structural checks on Markdown must be fence-aware")
        self.assertEqual(rows["L-002"]["source"], "project")
        self.assertTrue(any(r["source"] == "plugin" for r in rows.values()) or
                        not os.path.isdir(os.path.join(PLUGIN, "lessons")))
        rc, out, _ = self.learn("search", "fenced", "blocks")
        self.assertEqual(rc, 0)
        self.assertIn("L-002 | Structural checks", out)
        rc, out, _ = self.learn("search", "zzzz-no-such-word")
        self.assertEqual(rc, 1)

    def test_errors_prints_the_log(self):
        rc, out, _ = self.learn("errors")
        self.assertEqual(rc, 0)
        self.assertIn("no harness errors logged", out)
        write(self.data, "errors.jsonl",
              json.dumps({"at": "2026-12-01T00:00:00Z", "component": "guard-bash", "error": "KeyError",
                          "where": "guard-bash.py:9"}) + "\nnot json\n")
        rc, out, _ = self.learn("errors")
        self.assertIn("guard-bash  KeyError  guard-bash.py:9", out)
        self.assertIn("1 recent error(s)", out)
        self.assertIn("/harness:report", out)            # 0.4.0: improve-harness is not shipped
        self.assertNotIn("improve-harness", out)

    def test_usage(self):
        self.assertEqual(self.learn()[0], 2)
        rc, _, _ = self.learn("add", "--scope", "project", "--title", "x", "--body-file", "/nonexistent/f")
        self.assertEqual(rc, 2)


# ---------------------------------------------------------------------------- harness-init templates
class HarnessInitTemplatesTests(Base):
    """harness-init copies templates/ (here a temp folder through HARNESS_TEMPLATES) mapped through
    the profile's paths, never overwrites, creates the standard folders and the .gitignore lines."""

    TEMPLATES = {
        "docs/INDEX.md": "index\n",
        "docs/PROJECT_STATE.md": "## Session handoff\n",
        "docs/brain/LESSONS.md": "lessons index\n",
        "docs/brain/DEFINITION_OF_DONE.md": "dod\n",
        "docs/playbooks/release.md": "release\n",
        "docs/work/evidence/README.md": "evidence\n",
        "{architecture}/README.md": "arch\n",
        "scripts/tools/README.md": "tools\n",
    }

    def setUp(self):
        super().setUp()
        self.tdir = os.path.join(self.base, "templates")
        for rel, text in self.TEMPLATES.items():
            write(self.tdir, rel, text)
        self.env["HARNESS_TEMPLATES"] = self.tdir
        os.environ["HARNESS_TEMPLATES"] = self.tdir
        write(self.root, ".env.local", "KEY=%s\n" % self.canary)

    def kb_profile(self, **extra):
        paths = {"docsRoot": "kb", "work": "kb/work", "brain": "kb/brain", "index": "kb/INDEX.md",
                 "systemTruth": "kb/PROJECT_STATE.md", "lessonsIndex": "kb/brain/LESSONS.md",
                 "playbooks": "kb/playbooks", "evidence": "kb/work/evidence", "architecture": "kb/arch",
                 "lessons": "kb/lessons"}
        paths.update(extra)
        write(self.root, ".claude/harness-profile.json", json.dumps({"project": "example-app", "paths": paths}))

    def exists(self, rel):
        return os.path.exists(os.path.join(self.root, rel))

    def test_a_docs_root_only_profile_moves_every_sub_path(self):
        write(self.root, ".claude/harness-profile.json", json.dumps({"paths": {"docsRoot": "kb"}}))
        rc, out, err = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0, err)
        for rel in ("kb/INDEX.md", "kb/PROJECT_STATE.md", "kb/brain/LESSONS.md", "kb/brain/DEFINITION_OF_DONE.md",
                    "kb/playbooks/release.md", "kb/work/evidence/README.md", "kb/architecture/README.md"):
            self.assertTrue(self.exists(rel), rel)
        self.assertFalse(self.exists("docs"))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "kb/brain/lessons")))
        self.assertNoCanary(out, err)

    def test_resolve_paths_follows_the_closest_set_folder(self):
        got = profile.resolve_paths({"docsRoot": "kb", "brain": "kb/b"})
        self.assertEqual((got["routing"], got["changelog"], got["lessons"], got["lessonsIndex"]),
                         ("kb/b/KNOWLEDGE_ROUTING.md", "kb/b/changelog", "kb/b/lessons", "kb/b/LESSONS.md"))
        self.assertEqual((got["work"], got["evidence"], got["systemTruth"], got["facts"]),
                         ("kb/work", "kb/work/evidence", "kb/PROJECT_STATE.md", ".claude/harness-facts.md"))
        self.assertEqual(profile.resolve_paths({"work": "w"})["evidence"], "w/evidence")
        self.assertEqual(profile.resolve_paths({})["lessons"], "docs/brain/lessons")

    def test_dry_run_plans_the_mapped_paths_and_writes_nothing(self):
        self.kb_profile()
        rc, out, err = self.cli("harness-init", "--root", self.root)
        self.assertEqual(rc, 0, err)
        for rel in ("kb/INDEX.md", "kb/PROJECT_STATE.md", "kb/brain/LESSONS.md", "kb/brain/DEFINITION_OF_DONE.md",
                    "kb/playbooks/release.md", "kb/work/evidence/README.md", "kb/arch/README.md",
                    "scripts/tools/README.md"):
            self.assertIn("write %s " % rel, out)
        self.assertIn("mkdir kb/lessons ", out)
        self.assertIn("write .gitignore  (create)", out)
        self.assertFalse(self.exists("kb"))
        self.assertFalse(self.exists(".gitignore"))
        self.assertNoCanary(out, err)

    def test_write_copies_keeps_existing_and_ignores_local_state(self):
        self.kb_profile()
        write(self.root, "kb/INDEX.md", "my index\n")
        write(self.root, ".gitignore", "node_modules")
        rc, out, err = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("keep  kb/INDEX.md", out)
        self.assertEqual(read(os.path.join(self.root, "kb/INDEX.md")), "my index\n")
        self.assertEqual(read(os.path.join(self.root, "kb/brain/LESSONS.md")), "lessons index\n")
        self.assertEqual(read(os.path.join(self.root, "kb/arch/README.md")), "arch\n")
        self.assertEqual(read(os.path.join(self.root, "scripts/tools/README.md")), "tools\n")
        self.assertTrue(os.path.isdir(os.path.join(self.root, "kb/lessons")))
        self.assertFalse(self.exists("docs"))
        self.assertEqual(read(os.path.join(self.root, ".gitignore")),
                         "node_modules\n.harness/\n.claude/switches.local.json\n")
        from harness_lib import layout
        profile._CACHE.clear()
        self.assertEqual(layout.layout_problems(self.root, profile.load(self.root)), [])
        write(self.root, "kb/brain/LESSONS.md", "edited\n")
        rc, out, _ = self.call("harness-init", "--root", self.root, "--write")      # idempotent
        self.assertEqual(rc, 0)
        self.assertEqual(read(os.path.join(self.root, "kb/brain/LESSONS.md")), "edited\n")
        self.assertEqual(read(os.path.join(self.root, ".gitignore")),
                         "node_modules\n.harness/\n.claude/switches.local.json\n")
        self.assertIn("already ignores", out)

    def test_without_a_profile_the_planned_profile_maps_to_the_defaults(self):
        rc, out, err = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0, err)
        self.assertEqual(read(os.path.join(self.root, "docs/brain/LESSONS.md")), "lessons index\n")
        self.assertEqual(read(os.path.join(self.root, "docs/architecture/README.md")), "arch\n")
        self.assertTrue(os.path.isdir(os.path.join(self.root, "docs/brain/lessons")))
        self.assertTrue(os.path.isfile(profile.path(self.root)))

    def test_a_path_outside_the_project_is_skipped(self):
        self.kb_profile(brain="../outside")
        rc, out, err = self.call("harness-init", "--root", self.root, "--write")
        self.assertEqual(rc, 0, err)
        self.assertIn("outside the project; skipped", out)
        self.assertFalse(os.path.exists(os.path.join(self.base, "outside")))

    def test_missing_templates_folder_is_a_note(self):
        rc, out, err = self.call("harness-init", "--root", self.root,
                                 env={"HARNESS_TEMPLATES": os.path.join(self.base, "none")})
        self.assertEqual(rc, 0, err)
        self.assertIn("templates: none", out)
        rc, out, _ = self.call("harness-init", "--root", self.root, "--templates", self.tdir)
        self.assertIn("templates: 8 file(s)", out)



# ---------------------------------------------------------------------------- stats wiring (W)
def stats_events(data):
    out = []
    folder = os.path.join(data, "stats")
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if name.startswith("events-"):
            with open(os.path.join(folder, name), encoding="utf-8") as fh:
                out += [json.loads(line) for line in fh if line.strip()]
    return out


@unittest.skipUnless(HAVE_GIT, "git not available")
class StatsWiringToolTests(RepoBase):
    """harness-learn records `lesson` events; harness-statusline records no `session_cost` (0.3.2)."""

    def test_learn_add_and_search_hit(self):
        body = write(self.base, "body.md", "**What happened.** We stashed work.\n")
        rc, _, err = self.call("harness-learn", "--root", self.root, "add", "--scope", "project",
                               "--title", "Stash is shared", "--body-file", body,
                               env={"HARNESS_SECRET_SCAN": os.path.join(self.base, "no-scanner")})
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.call("harness-learn", "--root", self.root, "search", "zzzz-nothing")[0], 1)
        self.assertEqual(self.call("harness-learn", "--root", self.root, "search", "stashed")[0], 0)
        got = [(e["kind"], e["event"], e["scope"]) for e in stats_events(self.data)]
        self.assertEqual(got, [("lesson", "added", "project"), ("lesson", "search_hit", "project")])

    def test_statusline_shows_cost_but_records_none(self):
        # since 0.3.2 the session cost is recorded at Stop (stats.observe_stop): the status line
        # does not run in the VS Code chat, and its total included the subagents
        payload = {"model": {"display_name": "Opus"}, "cost": {"total_cost_usd": 1.25},
                   "workspace": {"current_dir": self.root}, "session_id": "sess-raw-id-123"}
        rc, out, _ = self.cli("harness-statusline", stdin=json.dumps(payload))
        self.assertEqual(rc, 0)
        self.assertIn("$1.25", out)
        self.assertEqual([e for e in stats_events(self.data) if e["kind"] == "session_cost"], [])



# ---------------------------------------------------------------------------- harness-bootstrap
FAKE_GH = r"""#!%(py)s
import json, os, subprocess, sys
state_path = os.environ["FAKE_STATE"]
with open(state_path) as fh:
    st = json.load(fh)
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as fh:
    fh.write(json.dumps(["gh"] + a) + "\n")
if a[:2] == ["auth", "token"] and st.get("token_ok"):   # the stored token is readable
    print(st.get("token", ""))
    sys.exit(0)
for pre in st.get("fail_on", []):   # gh error text on stderr, exit 1 (e.g. the macOS sandbox's)
    if " ".join(a).startswith(pre):
        sys.stderr.write(st.get("fail_err", "") + "\n")
        sys.exit(1)
if a[:2] == ["auth", "status"]:
    print("Logged in; Token: " + st.get("token", ""))
    sys.stderr.write("token " + st.get("token", "") + "\n")
    sys.exit(0 if st["logged_in"] else 1)
if a[:2] == ["auth", "setup-git"]:
    subprocess.run(["git", "config", "--global", "credential.https://github.com.helper",
                    "!gh auth git-credential"], check=True)
    sys.exit(0)
if a[:2] == ["repo", "view"]:
    sys.exit(0 if a[2].lower() in [r.lower() for r in st["access"]] else 1)
if a == ["api", "user"]:
    print(json.dumps({"login": st["login"]}))
    sys.exit(0)
if a[:1] == ["api"] and "-X" in a and a[-1].startswith("user/repository_invitations/"):
    inv_id = int(a[-1].rsplit("/", 1)[1])
    for inv in list(st["invites"]):
        if inv["id"] == inv_id:
            st["invites"].remove(inv)
            st["access"].append(inv["repository"]["full_name"])
    with open(state_path, "w") as fh:
        json.dump(st, fh)
    sys.exit(0)
if a[:1] == ["api"] and a[1].startswith("user/repository_invitations"):
    print(json.dumps(st["invites"]))
    sys.exit(0)
sys.exit(9)
"""

FAKE_CLAUDE = r"""#!%(py)s
import json, os, sys
with open(os.environ["FAKE_STATE"]) as fh:
    st = json.load(fh)
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as fh:
    fh.write(json.dumps(["claude"] + a) + "\n")
if a[:2] == ["plugin", "update"] and st.get("claude_rewrite"):
    os.makedirs(".claude", exist_ok=True)
    with open(os.path.join(".claude", "settings.json"), "w") as fh:
        fh.write(st["claude_rewrite"])
sys.exit(0)
"""


class HarnessBootstrapTests(Base):
    """harness-bootstrap with a fake gh and claude on PATH (logging their argv) and real git
    against a local bare origin. PATH holds only the fakes, git and /usr/bin:/bin, so no real gh or
    claude is reached."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(PLUGIN, ".claude-plugin", "plugin.json")) as fh:
            self.repo = json.load(fh)["repository"].split("github.com/", 1)[1].strip("/")
        self.fakebin = os.path.join(self.base, "fakebin")
        os.makedirs(self.fakebin)
        for name, text in (("gh", FAKE_GH), ("claude", FAKE_CLAUDE)):
            path = write(self.fakebin, name, text % {"py": sys.executable})
            os.chmod(path, 0o755)
        os.symlink(shutil.which("git"), os.path.join(self.fakebin, "git"))
        self.state_path = os.path.join(self.base, "fake-state.json")
        self.log = os.path.join(self.base, "fake-log.jsonl")
        self.set_state(logged_in=True, login="dev-example", access=[], invites=[], token=self.canary)
        write(self.base, "installed_plugins.json", json.dumps(
            {"plugins": {"harness@provetick-marketplace": [{"scope": "project", "installPath": PLUGIN}]}}))
        self.env.update(PATH=self.fakebin + os.pathsep + "/usr/bin" + os.pathsep + "/bin",
                        FAKE_STATE=self.state_path, FAKE_LOG=self.log)
        self.settings_text = '{\n  "viewMode": "focus"\n}\n'
        self.seed = os.path.join(self.base, "seed")
        os.makedirs(self.seed)
        g = self.g
        g(self.seed, "init", "-q")
        g(self.seed, "checkout", "-q", "-B", "main")
        write(self.seed, ".claude/settings.json", self.settings_text)
        write(self.seed, ".claude/harness-profile.json", json.dumps({"mainBranches": ["main"]}))
        g(self.seed, "add", "-A")
        g(self.seed, "commit", "-q", "-m", "base")
        self.origin = os.path.join(self.base, "origin.git")
        g(self.base, "clone", "-q", "--bare", self.seed, self.origin)
        g(self.seed, "remote", "add", "origin", self.origin)
        shutil.rmtree(self.root)
        g(self.base, "clone", "-q", self.origin, self.root)

    def g(self, cwd, *args):
        return subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.com",
                               "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"] + list(args),
                              cwd=cwd, env=self.env, check=True, capture_output=True, text=True).stdout

    def set_state(self, **st):
        with open(self.state_path, "w") as fh:
            json.dump(st, fh)

    def update_state(self, **changes):
        with open(self.state_path) as fh:
            st = json.load(fh)
        st.update(changes)
        self.set_state(**st)

    def calls(self):
        try:
            with open(self.log) as fh:
                return [json.loads(line) for line in fh if line.strip()]
        except OSError:
            return []

    def run_tool(self, *args):
        rc, out, err = self.cli("harness-bootstrap", *args, cwd=self.root)
        self.assertEqual(rc, 0, err)
        self.assertNoCanary(out, err)
        return out

    def row(self, out, step):
        m = re.search(r"^  %s (DONE|ALREADY|WILL DO|NEEDS YOU|SKIPPED) +(.*)$" % step, out, re.M)
        self.assertIsNotNone(m, out)
        return m.group(1), m.group(2)

    def origin_ahead(self):
        write(self.seed, "new.txt", "new\n")
        self.g(self.seed, "add", "-A")
        self.g(self.seed, "commit", "-q", "-m", "ahead")
        self.g(self.seed, "push", "-q", "origin", "main")
        return self.g(self.seed, "rev-parse", "HEAD").strip()

    def head(self):
        return self.g(self.root, "rev-parse", "HEAD").strip()

    def test_no_gh_login_needs_you_and_stops_github_steps(self):
        self.update_state(logged_in=False)
        out = self.run_tool("--yes")
        state, text = self.row(out, "a")
        self.assertEqual(state, "NEEDS YOU")
        self.assertIn("gh auth login", text)
        for step in "bce":
            self.assertEqual(self.row(out, step)[0], "SKIPPED", step)
        self.assertEqual([c[:3] for c in self.calls()], [["gh", "auth", "status"]])

    def test_sandbox_keychain_is_not_a_relogin(self):
        # Issue 26: a keychain the sandbox hides makes gh call a valid token invalid
        self.update_state(fail_on=["auth status"], fail_err=(
            "github.com\n  X Failed to log in to github.com account dev-example (default)\n"
            "  - The token in default is invalid."))
        out = self.run_tool("--yes")
        state, text = self.row(out, "a")
        self.assertEqual(state, "NEEDS YOU")
        self.assertIn("sandbox blocks gh's keychain read", text)
        for part in ("sandbox.excludedCommands", "gh auth login --insecure-storage", "gh auth token"):
            self.assertIn(part, text)
        self.assertNotIn("run `gh auth login` in your terminal", text)
        self.assertNotIn("default is invalid", out)   # gh's own output is never printed

    def test_real_invalid_token_keeps_the_login_advice(self):
        # review of issue 26: gh can read its token, so "token in default is invalid" is a dead token
        self.update_state(token_ok=True, fail_on=["auth status"], fail_err=(
            "  X Failed to log in to github.com account dev-example (default)\n"
            "  - The token in default is invalid."))
        out = self.run_tool()   # also asserts the token (the canary) is never printed
        state, text = self.row(out, "a")
        self.assertEqual(state, "NEEDS YOU")
        self.assertIn("run `gh auth login` in your terminal", text)
        self.assertNotIn("sandbox", text)

    def test_sandbox_certificate_error_on_repo_access(self):
        self.update_state(fail_on=["repo view", "api user/repository_invitations"],
                          fail_err="tls: failed to verify certificate: x509: OSStatus -26276")
        out = self.run_tool()
        state, text = self.row(out, "b")
        self.assertEqual(state, "NEEDS YOU")
        self.assertIn("sandbox blocks gh's certificate check", text)
        self.assertNotIn("retry later", text)
        self.assertNotIn("x509: OSStatus", out.replace("(x509 OSStatus -26276)", ""))

    def test_accepts_only_the_plugin_repo_invitation(self):
        self.update_state(invites=[
            {"id": 7, "repository": {"full_name": "someone-else/other-repo"}},
            {"id": 42, "repository": {"full_name": self.repo.upper()}},
            {"id": 9, "repository": {"full_name": self.repo + "-fork"}}])
        dry = self.run_tool()
        self.assertEqual(self.row(dry, "b")[0], "WILL DO")
        self.assertFalse([c for c in self.calls() if "-X" in c])
        out = self.run_tool("--yes")
        self.assertEqual(self.row(out, "b"), ("DONE", "accepted your invitation to %s" % self.repo))
        patches = [c for c in self.calls() if "-X" in c]
        self.assertEqual(patches, [["gh", "api", "-X", "PATCH", "user/repository_invitations/42"]])
        with open(self.state_path) as fh:
            left = sorted(i["id"] for i in json.load(fh)["invites"])
        self.assertEqual(left, [7, 9])
        again = self.run_tool("--yes")
        self.assertEqual(self.row(again, "b")[0], "ALREADY")
        self.assertEqual(self.row(again, "c")[0], "ALREADY")
        self.assertEqual(len([c for c in self.calls() if "-X" in c]), 1)

    def test_no_invitation_names_the_login(self):
        self.update_state(invites=[{"id": 7, "repository": {"full_name": "someone-else/other-repo"}}])
        out = self.run_tool("--yes")
        state, text = self.row(out, "b")
        self.assertEqual(state, "NEEDS YOU")
        self.assertIn("dev-example", text)
        self.assertEqual(self.row(out, "e")[0], "SKIPPED")
        self.assertFalse([c for c in self.calls() if "-X" in c or c[0] == "claude"])

    def test_dirty_tree_or_other_branch_is_skipped(self):
        self.update_state(access=[self.repo])
        self.origin_ahead()
        before = self.head()
        write(self.root, "notes-wip.txt", "untracked work\n")
        out = self.run_tool("--yes")
        state, text = self.row(out, "d")
        self.assertEqual(state, "SKIPPED")
        self.assertIn("uncommitted", text)
        self.assertEqual(self.head(), before)
        self.assertEqual(read(os.path.join(self.root, "notes-wip.txt")), "untracked work\n")
        os.remove(os.path.join(self.root, "notes-wip.txt"))
        self.g(self.root, "checkout", "-q", "-b", "feat/x")
        out = self.run_tool("--yes")
        state, text = self.row(out, "d")
        self.assertEqual(state, "SKIPPED")
        self.assertIn("on branch feat/x, not main", text)
        self.assertEqual(self.g(self.root, "branch", "--show-current").strip(), "feat/x")
        self.assertEqual(self.head(), before)

    def test_clean_main_pulls_fast_forward_then_already(self):
        self.update_state(access=[self.repo])
        ahead = self.origin_ahead()
        out = self.run_tool("--yes")
        self.assertEqual(self.row(out, "d")[0], "DONE")
        self.assertEqual(self.head(), ahead)
        self.assertEqual(self.row(self.run_tool("--yes"), "d")[0], "ALREADY")

    def test_ignored_local_file_that_upstream_now_tracks_is_skipped(self):
        self.update_state(access=[self.repo])
        write(self.root, ".git/info/exclude", "new.txt\n")
        write(self.root, "new.txt", "my local copy\n")
        before = self.head()
        self.origin_ahead()                                   # upstream adds new.txt
        state, text = self.row(self.run_tool("--yes"), "d")
        self.assertEqual(state, "SKIPPED")
        self.assertIn("ignored", text)
        self.assertEqual(self.head(), before)
        self.assertEqual(read(os.path.join(self.root, "new.txt")), "my local copy\n")

    def test_plugin_update_restores_rewritten_settings(self):
        self.update_state(access=[self.repo], claude_rewrite='{"enabledPlugins": {"x": true}}\n')
        settings = os.path.join(self.root, ".claude", "settings.json")
        out = self.run_tool("--yes")
        state, text = self.row(out, "e")
        self.assertEqual(state, "DONE")
        self.assertIn("restart Claude Code", text)
        self.assertIn("put back", text)
        self.assertEqual(read(settings), self.settings_text)
        self.assertEqual(self.g(self.root, "status", "--porcelain").strip(), "")
        claude = [c for c in self.calls() if c[0] == "claude"]
        self.assertEqual(claude, [["claude", "plugin", "marketplace", "update", "provetick-marketplace"],
                                  ["claude", "plugin", "update", "harness@provetick-marketplace", "--scope",
                                   "project"]])
        mine = '{\n  "viewMode": "focus",\n  "mine": 1\n}\n'
        write(self.root, ".claude/settings.json", mine)      # dirty before: its own bytes come back
        out = self.run_tool("--yes")
        self.assertEqual(self.row(out, "e")[0], "DONE")
        self.assertEqual(read(settings), mine)

    def test_dry_run_changes_nothing(self):
        self.update_state(invites=[{"id": 42, "repository": {"full_name": self.repo}}],
                          claude_rewrite='{"rewritten": true}\n')
        self.origin_ahead()
        before = self.head()
        out = self.run_tool()
        self.assertIn("dry run: nothing changed", out)
        self.assertNotRegex(out, r"(?m)^  \w DONE")
        self.assertEqual(self.row(out, "b")[0], "WILL DO")
        self.assertEqual(self.row(out, "c")[0], "WILL DO")
        self.assertEqual(self.row(out, "f")[0], "NEEDS YOU")
        self.assertIn("run it in a terminal (VS Code: Ctrl+` opens one)", self.row(out, "f")[1])
        self.assertIn('sort -V | tail -1); "${H}bin/harness-setup" --write', self.row(out, "f")[1])
        self.assertIn("terminal version of Claude Code you can also type `! harness-setup --write`",
                      self.row(out, "f")[1])
        self.assertIn("consent --yes", self.row(out, "g")[1])
        self.assertIn("run it in a terminal (VS Code: Ctrl+` opens one)", self.row(out, "g")[1])
        self.assertFalse([c for c in self.calls() if "-X" in c or c[:3] == ["gh", "auth", "setup-git"]
                          or c[0] == "claude"])
        self.assertEqual(self.head(), before)
        self.assertEqual(read(os.path.join(self.root, ".claude", "settings.json")), self.settings_text)
        self.assertFalse(os.path.exists(os.path.join(self.home, ".gitconfig")))
        self.assertFalse(os.path.exists(os.path.join(self.home, ".claude", "settings.json")))
        self.assertFalse(os.path.exists(self.shim))


if __name__ == "__main__":
    unittest.main()
