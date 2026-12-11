"""Offline tests for bin/verify in a minimal temporary git repo (no npx, tsc, vitest or network).

Ported from an earlier in-repo test_verify.py. Its built-in checks became profile tier
commands, so the fixture profile defines small python commands; the tests cover the runner: exit
mapping, empty tiers, the total budget (exit 3), {changed} expansion, --changed, output redaction,
and the ticket record that done-check accepts.

Speed: each test copies a per-class template repo, and the tests' own ticket-state calls run in
this process (test_ticket_state.run_tool_inprocess: a fresh exec per call). bin/verify itself always
runs as a real subprocess, so every exit code (0/1/2/3) is the process exit code, and verify's own
ticket-state calls stay real subprocesses too.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_verify.py'
"""

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from test_ticket_state import run_tool_inprocess

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
VERIFY = os.path.join(PLUGIN, "bin", "verify")
TICKET = os.path.join(PLUGIN, "bin", "ticket-state")
HAVE_GIT = shutil.which("git") is not None
PY = sys.executable


_DATA = tempfile.mkdtemp(prefix="harness-verify-data-")   # plugin data (errors, stats) never goes to the real HOME


def tearDownModule():
    shutil.rmtree(_DATA, ignore_errors=True)


def clean_env(**extra):
    e = {k: v for k, v in os.environ.items()
         if not k.startswith("HARNESS_") and k not in ("CLAUDE_PROJECT_DIR", "TICKET_STATE_ROOT")}
    e["CLAUDE_PLUGIN_DATA"] = _DATA
    e.update(extra)
    return e


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True).stdout


def check(name, code, timeout=60, **extra):
    """A profile check that runs a python snippet."""
    entry = {"name": name, "cmd": [PY, "-c", code], "timeout": timeout}
    entry.update(extra)
    return entry


OK = "print('ok')"


def _write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)


def profile_json(tiers=None, budget=530, rules=None, verify_extra=None, **extra):
    prof = {"mainBranches": ["main"], "paths": {"work": "docs/work"}, "reviewRequiredFrom": "",
            "verify": {"budgetSeconds": budget, "tierRules": rules or [],
                       "tiers": tiers if tiers is not None else {
                           "harness": [check("json", OK), check("ticket-state", OK)]}}}
    prof["verify"].update(verify_extra or {})
    prof.update(extra)
    return json.dumps(prof)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class RepoCase(unittest.TestCase):
    """The committed fixture repo, copied per test (no tests of its own)."""

    @classmethod
    def setUpClass(cls):
        """One committed base repo per class; each test works on its own copy."""
        cls._tpl = tempfile.TemporaryDirectory()
        cls._tpl_root = root = os.path.join(os.path.realpath(cls._tpl.name), "repo")
        os.makedirs(root)
        git(root, "init", "-q")
        git(root, "config", "user.email", "t@example.com")
        git(root, "config", "user.name", "T")
        git(root, "config", "commit.gpgsign", "false")
        _write(root, ".gitignore", ".env.local\nargs.txt\n")
        _write(root, "src/a.ts", "export const a = 1;\n")
        _write(root, "docs/b.md", "# b\n")
        _write(root, ".claude/harness-profile.json", profile_json())
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "update-ref", "refs/remotes/origin/main", "HEAD")

    @classmethod
    def tearDownClass(cls):
        cls._tpl.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(os.path.realpath(self.tmp.name), "repo")
        shutil.copytree(self._tpl_root, self.root, symlinks=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        _write(self.root, rel, text)

    def profile(self, tiers=None, budget=530, rules=None, **extra):
        self.write(".claude/harness-profile.json", profile_json(tiers, budget, rules, **extra))

    def verify(self, *args, **envx):
        p = subprocess.run([PY, VERIFY, *args], cwd=self.root, env=clean_env(**envx),
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=300)
        return p.returncode, p.stdout, p.stderr

    def ts(self, *args, **envx):
        rc, out, err = run_tool_inprocess(TICKET, args, clean_env(TICKET_STATE_ROOT=self.root, **envx), self.root)
        return rc, out.strip(), err.strip()



@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class VerifyTests(RepoCase):
    # ---------------------------------------------------------------- basics

    def test_list(self):
        self.profile(tiers={"harness": [check("json", OK)], "lint": [check("eslint", OK)]})
        rc, out, _ = self.verify("--list")
        self.assertEqual(rc, 0)
        self.assertIn("json", out)
        self.assertIn("eslint", out)
        self.assertIn("app      -", out)
        self.assertIn("no checks configured", out)

    def test_nested_run_refused(self):
        rc, _, err = self.verify("--harness", HARNESS_VERIFY_RUNNING="1")
        self.assertEqual(rc, 2)
        self.assertIn("nested", err)

    def test_usage_errors(self):
        self.assertEqual(self.verify("--tiers", "nope")[0], 2)
        self.assertEqual(self.verify("--bogus")[0], 2)
        self.write(".claude/harness-profile.json", "{broken")
        self.assertEqual(self.verify("--harness")[0], 2)

    def test_harness_passes_and_prints_seconds(self):
        rc, out, err = self.verify()
        self.assertEqual(rc, 0, out + err)
        self.assertRegex(out, r"\[PASSED\] harness/json \(\d+\.\ds\) — ok")
        self.assertIn("TIER harness: PASSED", out)
        self.assertTrue(out.rstrip().endswith("RESULT: PASSED"))

    def test_one_verify_run_stat_per_tier(self):
        self.profile(tiers={"harness": [check("json", OK)], "app": [check("unit", "import sys; sys.exit(1)")],
                            "db": []})
        data = tempfile.mkdtemp(prefix="harness-verify-stats-")
        self.addCleanup(shutil.rmtree, data, True)
        rc, out, _ = self.verify("--harness", "--app", "--db", CLAUDE_PLUGIN_DATA=data)
        self.assertEqual(rc, 1, out)
        stats_dir = os.path.join(data, "stats")
        lines = []
        for name in os.listdir(stats_dir):
            with open(os.path.join(stats_dir, name)) as fh:
                lines += [json.loads(x) for x in fh if x.strip()]
        self.assertEqual([(e["kind"], e["tier"], e["result"]) for e in lines],
                         [("verify_run", "harness", "PASSED"), ("verify_run", "app", "FAILED"),
                          ("verify_run", "db", "INCOMPLETE")])
        self.assertTrue(all(isinstance(e["seconds"], int) for e in lines))

    def test_empty_tier_is_incomplete(self):
        rc, out, _ = self.verify("--app")
        self.assertEqual(rc, 3, out)
        self.assertIn("[NOT AVAILABLE] app/(none)", out)
        self.assertIn("TIER app: INCOMPLETE", out)
        self.assertIn("RESULT: INCOMPLETE", out)

    def test_exit_mapping(self):
        self.profile(tiers={"harness": [
            check("pass", OK),
            check("na", "import sys; sys.exit(3)"),
            check("optional-na", "import sys; sys.exit(3)", required=False),
            check("mapped", "import sys; sys.exit(4)", exitMap={"4": "NOT APPLICABLE"}),
            {"name": "missing", "cmd": ["no-such-program-xyz"], "timeout": 10},
        ]})
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 3, out)
        self.assertIn("[NOT AVAILABLE] harness/na", out)
        self.assertIn("[NOT AVAILABLE] harness/optional-na", out)
        self.assertIn("(optional)", out)
        self.assertIn("[NOT APPLICABLE] harness/mapped", out)
        self.assertIn("[NOT AVAILABLE] harness/missing", out)
        self.profile(tiers={"harness": [check("pass", OK), check("optional-na", "import sys; sys.exit(3)", required=False)]})
        self.assertEqual(self.verify("--harness")[0], 0)

    def test_failure_tail_is_redacted(self):
        key = "AK" + "IA" + "Q3T7W2Z5R8C4V6B9"
        env_value = "localValue" + "Zx81Pq"
        self.write(".env.local", "SOME_TOKEN=" + env_value + "\n")
        code = ("import sys\nfor i in range(60): print('line ' + str(i))\n"
                "print('key ' + %r)\nprint('env ' + %r)\nsys.exit(1)\n" % (key, env_value))
        self.profile(tiers={"harness": [check("loud", code)]})
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("[FAILED] harness/loud", out)
        self.assertIn("exit 1", out)
        self.assertNotIn(key, out + err)
        self.assertNotIn(env_value, out + err)
        self.assertIn("[REDACTED aws-access-key-id]", out)
        self.assertIn("[REDACTED env value]", out)
        self.assertIn("line 59", out)
        self.assertNotIn("line 10\n", out)  # only the last 40 lines
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("    | ")]), 40)

    def test_a_value_shadowed_in_an_also_file_is_redacted_too(self):
        """envFiles.also: a key set in both files keeps local's value in the merge, but the also
        file's own value is still a secret and is redacted from the failure tail."""
        shadowed = "alsoValue" + "Qw73Lk"
        self.write(".env.local", "SOME_TOKEN=" + "localValue" + "Zx81Pq" + "\n")
        self.write(".env", "SOME_TOKEN=" + shadowed + "\n")
        code = "import sys\nprint('env ' + %r)\nsys.exit(1)\n" % shadowed
        self.profile(tiers={"harness": [check("loud", code)]}, envFiles={"also": [".env"]})
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 1, out + err)
        self.assertNotIn(shadowed, out + err)
        self.assertIn("[REDACTED env value]", out)

    def test_check_timeout_and_budget_exhausted_are_incomplete(self):
        """A check's own timeout, then the total budget: both NOT AVAILABLE, exit 3. The budget has a
        floor of 2s in bin/verify (a check gets at least 1s, and under 1s left counts as exhausted), so
        the 1s check timeout uses the budget up and this test costs about 1s of wall time."""
        self.profile(budget=2, tiers={"harness": [check("timeout", "import time; time.sleep(30)", timeout=1),
                                                  check("slow", "import time; time.sleep(30)", timeout=60),
                                                  check("after", OK)]})
        t0 = time.time()
        rc, out, _ = self.verify("--harness")
        self.assertLess(time.time() - t0, 10)
        self.assertEqual(rc, 3, out)
        self.assertRegex(out, r"\[NOT AVAILABLE\] harness/timeout \([\d.]+s\) — timed out after 1s")
        self.assertRegex(out, r"\[NOT AVAILABLE\] harness/slow \([\d.]+s\) — time budget of 2s exhausted")
        self.assertRegex(out, r"\[NOT AVAILABLE\] harness/after \([\d.]+s\) — time budget of 2s exhausted")
        self.assertIn("RESULT: INCOMPLETE", out)

    # ---------------------------------------------------------------- {changed}

    def test_changed_expansion(self):
        dump = "import sys, json; open('args.txt', 'w').write(json.dumps(sys.argv[1:]))"
        self.profile(tiers={"harness": [{"name": "args", "cmd": [PY, "-c", dump, "--", "{changed}"], "timeout": 30}]})
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "profile")
        git(self.root, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 0, out)
        self.assertIn("[NOT APPLICABLE] harness/args", out)
        self.assertIn("no changed files", out)
        # committed on the branch, modified, untracked; a deleted file is left out
        self.write("src/committed.ts", "1\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "branch work")
        self.write("src/a.ts", "export const a = 2;\n")
        self.write("src/new.ts", "x\n")
        os.remove(os.path.join(self.root, "docs", "b.md"))
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 0, out)
        with open(os.path.join(self.root, "args.txt")) as f:
            got = json.load(f)
        self.assertEqual(got[0], "--")
        self.assertEqual(sorted(got[1:]), ["src/a.ts", "src/committed.ts", "src/new.ts"])

    def test_changed_flag_adds_tier_floor(self):
        self.profile(tiers={"harness": [check("h", OK)], "app": [check("lint", OK)]},
                     rules=[{"globs": ["src/**"], "tiers": ["app"]}])
        rc, out, _ = self.verify("--changed")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("app/lint", out)  # the profile file is the only change
        self.write("src/a.ts", "export const a = 2;\n")
        rc, out, _ = self.verify("--changed")
        self.assertEqual(rc, 0, out)
        self.assertIn("[PASSED] app/lint", out)
        self.assertNotIn("TIER harness", out)  # no unconditional harness tier: floor = floorTiers + tierRules
        with open(os.path.join(self.root, ".claude/harness-profile.json")) as fh:
            prof = json.load(fh)
        prof["verify"]["floorTiers"] = ["harness"]
        self.write(".claude/harness-profile.json", json.dumps(prof))
        rc, out, _ = self.verify("--changed")
        self.assertEqual(rc, 0, out)
        self.assertIn("TIER harness: PASSED", out)
        self.assertIn("TIER app: PASSED", out)

    def test_bin_tools_on_path(self):
        self.profile(tiers={"harness": [{"name": "secret-scan", "cmd": ["secret-scan", "--worktree", "--base", "origin/main"],
                                         "timeout": 60}]})
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 0, out)
        key = "AK" + "IA" + "Q3T7W2Z5R8C4V6B9"
        self.write("src/b.ts", "const k = '" + key + "';\n")
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 1)
        self.assertIn("[FAILED] harness/secret-scan", out)
        self.assertIn("src/b.ts:1: aws-access-key-id", out)
        self.assertNotIn(key, out)

    # ---------------------------------------------------------------- per-check env (#39)

    # the expected values come in two halves, so the check's own cmd (shown by --list) never holds one
    ENV_PROBE = ("import os, sys\n"
                 "want = {k: v and v[0] + v[1] for k, v in %r.items()}\n"
                 "got = {k: os.environ.get(k) for k in want}\n"
                 "sys.exit(0 if got == want else 1)\n")

    def test_check_env_is_injected_into_that_check_only_and_never_printed(self):
        placeholder = "placeholder-" + "service-role-key"      # a dummy under a secret-looking name: allowed
        mode = "fixture-" + "mode-value"
        self.profile(tiers={"harness": [
            check("with-env", self.ENV_PROBE % {"SERVICE_ROLE_KEY": ("placeholder-", "service-role-key"),
                                                "APP_MODE": ("fixture-", "mode-value")},
                  env={"SERVICE_ROLE_KEY": placeholder, "APP_MODE": mode}),
            check("without-env", self.ENV_PROBE % {"SERVICE_ROLE_KEY": None, "APP_MODE": None}),
            check("echo", "import os, sys\nprint('mode ' + os.environ['APP_MODE'])\nsys.exit(1)\n",
                  env={"APP_MODE": mode}, required=False),
        ]})
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("[PASSED] harness/with-env", out)
        self.assertIn("[PASSED] harness/without-env", out)
        self.assertIn("[FAILED] harness/echo", out)
        self.assertIn("mode [REDACTED env value]", out)                 # a check echoing its env is redacted
        for value in (placeholder, mode):
            self.assertNotIn(value, out + err)
        rc, out, err = self.verify("--list")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("env: APP_MODE,SERVICE_ROLE_KEY", out)            # names only
        self.assertNotIn(placeholder, out + err)
        self.assertNotIn(mode, out + err)

    def test_a_secret_looking_env_value_is_refused_and_never_printed(self):
        key = "AK" + "IA" + "Q3T7W2Z5R8C4V6B9"                         # a known key prefix
        password = "q8Zr2Lm4" + "Vx7Tp9Kd"                              # a literal under a password name
        local = "localValue" + "Zx81Pq"                                 # copied from the env file
        self.write(".env.local", "SOME_TOKEN=" + local + "\n")
        marker = os.path.join(self.root, "ran.txt")
        ran = "open(%r, 'a').write('x')\n" % marker
        for env, why in (({"UPLOAD_ID": key}, "aws-access-key-id"),
                         ({"DB_PASSWORD": password}, "password-assignment"),
                         ({"FIXTURE": local}, "env file")):
            name = list(env)[0]
            with self.subTest(name=name):
                self.profile(tiers={"harness": [check("ok", OK), check("secret", ran, env=env, required=False)]})
                rc, out, err = self.verify("--harness")
                self.assertEqual(rc, 3, out + err)                      # refused even on an optional check
                self.assertRegex(out, r"\[NOT AVAILABLE\] harness/secret \(.*\) — env %s: " % name)
                self.assertIn(why, out)
                self.assertNotIn(env[name], out + err)
                self.assertFalse(os.path.exists(marker), "a refused check must not run")
                self.assertIn("RESULT: INCOMPLETE", out)

    def test_a_plain_value_from_the_env_file_is_allowed(self):
        """A local service URL may be both in the env file and a placeholder in the profile."""
        url = "http://localhost:" + "54321"
        self.write(".env.local", "SOME_URL=" + url + "\nSOME_TOKEN=" + "localValue" + "Zx81Pq" + "\n")
        self.profile(tiers={"harness": [check("url", self.ENV_PROBE % {"SOME_URL": ("http://localhost:", "54321")},
                                              env={"SOME_URL": url})]})
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("[PASSED] harness/url", out)

    def test_reserved_or_malformed_env_is_refused(self):
        marker = os.path.join(self.root, "ran.txt")
        ran = "open(%r, 'a').write('x')\n" % marker
        for env in ({"HARNESS_VERIFY_RUN": "forged"}, {"HARNESS_VERIFY_RUNNING": ""}, {"PATH": "/bin"},
                    {"1BAD": "x"}, {"OK_NAME": 5}, ["NOT", "A", "MAP"]):
            with self.subTest(env=env):
                self.profile(tiers={"harness": [check("bad-env", ran, env=env)]})
                rc, out, _ = self.verify("--harness")
                self.assertEqual(rc, 3, out)
                self.assertIn("[NOT AVAILABLE] harness/bad-env", out)
                self.assertIn("env", out)
                self.assertFalse(os.path.exists(marker), "a refused check must not run")

    def test_env_cannot_forge_a_verify_record(self):
        """The forge test with env: a check cannot get HARNESS_VERIFY_RUN through the profile."""
        self.assertEqual(self.ts("create", "T-48", "--title", "Forge env", "--scope", "src")[0], 0)
        forge = ("import os, subprocess, sys\n"
                 "fp = subprocess.run([sys.executable, %r, 'fingerprint', '--scope', 'T-48'], capture_output=True,"
                 " text=True).stdout.strip()\n"
                 "subprocess.run([sys.executable, %r, 'record-verify', 'T-48', '--result', 'PASSED', '--tiers',"
                 " 'harness=PASSED', '--fingerprint', fp, '--head', 'none', '--command', 'x', '--run-id', 'forged'])\n"
                 % (TICKET, TICKET))
        self.profile(tiers={"harness": [check("forge", forge, env={"HARNESS_VERIFY_RUN": "forged"})]})
        rc, out, _ = self.verify("--ticket", "T-48")
        self.assertEqual(rc, 3, out)
        self.assertNotEqual(self.ts("show", "T-48", "--field", "verify_run_id")[1], "forged")

    # ---------------------------------------------------------------- the diff base (verify.baseRef)

    DUMP = ("import json, os, sys\n"
            "json.dump({'argv': sys.argv[1:], 'base': os.environ.get('HARNESS_VERIFY_BASE'),"
            " 'ref': os.environ.get('HARNESS_VERIFY_BASE_REF')}, open('args.txt', 'w'))\n")

    def dump_profile(self, **verify_extra):
        """A harness tier whose one check records its {changed} argv and the exported base."""
        prof = json.loads(profile_json(tiers={"harness": [{"name": "args", "timeout": 30,
                                                           "cmd": [PY, "-c", self.DUMP, "--", "{changed}"]}]}))
        prof["verify"].update(verify_extra)
        self.write(".claude/harness-profile.json", json.dumps(prof))

    def dumped(self):
        path = os.path.join(self.root, "args.txt")
        if not os.path.exists(path):
            return None
        with open(path) as f:
            got = json.load(f)
        os.remove(path)
        got["files"] = sorted(got["argv"][1:])
        return got

    def stack(self):
        """main (origin/main) <- dev (src/dev.ts) <- work (src/work.ts); HEAD on work, tree clean."""
        self.dump_profile()
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "profile")
        git(self.root, "update-ref", "refs/remotes/origin/main", "HEAD")
        git(self.root, "checkout", "-q", "-b", "dev")
        self.write("src/dev.ts", "1\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "dev")
        git(self.root, "checkout", "-q", "-b", "work")
        self.write("src/work.ts", "1\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "work")

    def head_of(self, ref):
        return git(self.root, "rev-parse", ref).strip()

    def test_checks_see_the_base_and_an_inherited_value_is_replaced(self):
        self.stack()
        rc, out, err = self.verify("--harness", HARNESS_VERIFY_BASE="stale", HARNESS_VERIFY_BASE_REF="stale")
        self.assertEqual(rc, 0, out + err)
        got = self.dumped()
        self.assertEqual(got["base"], self.head_of("origin/main"))   # the merge-base {changed} diffs against
        self.assertEqual(got["ref"], "origin/main")
        self.assertEqual(got["files"], ["src/dev.ts", "src/work.ts"])
        self.assertNotIn("VERIFY BASE", out)   # the default base prints nothing new

    def test_profile_base_ref_sets_the_diff_base(self):
        self.stack()
        self.dump_profile(baseRef="dev")
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 0, out + err)
        got = self.dumped()
        self.assertEqual(got["files"], [".claude/harness-profile.json", "src/work.ts"])
        self.assertEqual(got["base"], self.head_of("dev"))
        self.assertEqual(got["ref"], "dev")
        self.assertIn("VERIFY BASE dev (verify.baseRef)", out)

    def test_branch_base_key_falls_back_then_follows_the_branch_config(self):
        self.stack()
        self.dump_profile(branchBaseKey="verifyParent")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "key")
        # day one: nothing set for this branch, so the run uses the default base, never INCOMPLETE
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 0, out + err)
        got = self.dumped()
        self.assertEqual(got["ref"], "origin/main")
        self.assertIn("src/dev.ts", got["files"])
        # a stacked branch declares its parent: only its own diff
        git(self.root, "config", "branch.work.verifyParent", "dev")
        rc, out, err = self.verify("--harness")
        self.assertEqual(rc, 0, out + err)
        got = self.dumped()
        self.assertEqual(got["files"], [".claude/harness-profile.json", "src/work.ts"])
        self.assertEqual(got["ref"], "dev")
        self.assertIn("VERIFY BASE dev (git config branch.work.verifyParent)", out)
        # the per-branch value wins over verify.baseRef
        self.dump_profile(branchBaseKey="verifyParent", baseRef="origin/main")
        self.assertEqual(self.verify("--harness")[0], 0)
        self.assertEqual(self.dumped()["ref"], "dev")

    def test_a_branch_base_must_name_another_branch(self):
        self.stack()
        self.dump_profile(branchBaseKey="verifyParent")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "key")
        git(self.root, "tag", "release-1")
        git(self.root, "update-ref", "refs/remotes/origin/work", "HEAD")
        for parent in ("HEAD", "work", "refs/heads/work", self.head_of("HEAD"), self.head_of("HEAD")[:8],
                       "release-1", "HEAD~1", "origin/work", "gone", "--git-dir"):
            git(self.root, "config", "branch.work.verifyParent", parent)
            self.assertEqual(git(self.root, "config", "--get", "branch.work.verifyParent").strip(), parent)
            rc, out, _ = self.verify("--harness")
            self.assertEqual(rc, 3, (parent, out))
            self.assertIn("[NOT AVAILABLE] verify/base", out, parent)
            self.assertIn("git config branch.work.verifyParent", out, parent)
            self.assertIn("RESULT: INCOMPLETE", out, parent)
            self.assertIsNone(self.dumped(), parent)   # no check ran
        git(self.root, "config", "branch.work.verifyParent", "refs/heads/dev")
        self.assertEqual(self.verify("--harness")[0], 0)
        self.assertEqual(self.dumped()["ref"], "refs/heads/dev")
        # a branch started from origin/main tracks it as upstream: that is still a valid parent
        git(self.root, "remote", "add", "origin", os.path.join(self.root, "no-such-remote"))
        git(self.root, "config", "branch.work.remote", "origin")
        git(self.root, "config", "branch.work.merge", "refs/heads/main")
        self.assertEqual(git(self.root, "rev-parse", "--symbolic-full-name", "@{upstream}").strip(),
                         "refs/remotes/origin/main")
        git(self.root, "config", "branch.work.verifyParent", "origin/main")
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.dumped()["ref"], "origin/main")

    def test_an_unresolvable_base_ref_is_incomplete_and_recorded(self):
        self.stack()
        self.dump_profile(baseRef="origin/nope")
        self.assertEqual(self.ts("create", "T-46", "--title", "Base", "--scope", "src")[0], 0)
        rc, out, _ = self.verify("--ticket", "T-46")
        self.assertEqual(rc, 3, out)
        self.assertIn("[NOT AVAILABLE] verify/base", out)
        self.assertIn("origin/nope", out)
        self.assertIn("RECORD ok", out)
        self.assertEqual(self.ts("show", "T-46", "--field", "verify_result")[1], "INCOMPLETE")
        self.assertIsNone(self.dumped())
        rc, out, _ = self.verify("--harness", "--json")
        self.assertEqual(rc, 3)
        self.assertEqual(json.loads(out)["base"]["source"], "verify.baseRef")

    # ---------------------------------------------------------------- tickets

    def test_ticket_run_records(self):
        rc, _, err = self.ts("create", "T-42", "--title", "Fixture", "--ac", "works", "--scope", "src")
        self.assertEqual(rc, 0, err)
        rc, out, err = self.verify("--ticket", "T-42")
        self.assertEqual(rc, 0, out + err)
        m = re.search(r"^VERIFY RUN ([0-9a-f-]{36})$", out, re.M)
        self.assertIsNotNone(m, out)
        self.assertIn("RECORD ok", out)
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_run_id")[1], m.group(1))
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_result")[1], "PASSED")
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_tier_results")[1], "harness=PASSED")
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_fingerprint")[1],
                         self.ts("fingerprint", "--scope", "T-42")[1])
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_command")[1], "verify --tiers harness --ticket T-42")
        self.ts("check-ac", "T-42", "AC1", "--evidence", "verify run " + m.group(1))
        self.assertEqual(self.ts("review", "T-42", "--reviewer", "code-reviewer", "--verdict", "no-blocking",
                                 "--findings", "none")[0], 0)
        self.assertEqual(self.ts("append", "T-42", "evidence", "HARVEST: none")[0], 0)   # the Harvest gate
        self.assertEqual(self.ts("done-check", "T-42")[0], 0)
        # a failing run is recorded too
        self.profile(tiers={"harness": [check("bad", "import sys; sys.exit(1)")]})
        rc, out, _ = self.verify("--ticket", "T-42")
        self.assertEqual(rc, 1)
        self.assertIn("RECORD ok", out)
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_result")[1], "FAILED")
        self.assertEqual(self.ts("done-check", "T-42")[0], 1)

    def test_ticket_tiers_default_to_declared_and_floor(self):
        self.profile(tiers={"harness": [check("h", OK)], "app": [check("lint", OK)], "db": [check("mig", OK)]},
                     rules=[{"globs": ["src/**"], "tiers": ["app"]}])
        self.assertEqual(self.ts("create", "T-44", "--title", "Floor", "--scope", "src", "--tiers", "harness")[0], 0)
        self.assertEqual(self.ts("show", "T-44", "--field", "verify_tiers")[1], "harness,app")
        rc, out, _ = self.verify("--ticket", "T-44")
        self.assertEqual(rc, 0, out)
        self.assertIn("[PASSED] app/lint", out)
        self.assertNotIn("db/mig", out)
        self.assertEqual(self.ts("show", "T-44", "--field", "verify_tier_results")[1], "harness=PASSED,app=PASSED")
        # an explicit tier flag runs just that tier and merges on the same tree
        rc, out, _ = self.verify("--db", "--ticket", "T-44")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.ts("show", "T-44", "--field", "verify_tier_results")[1],
                         "harness=PASSED,app=PASSED,db=PASSED")

    def test_ticket_runs_the_mode_tiers_done_check_requires(self):
        tiers = {"harness": [check("h", OK)], "app": [check("lint", OK)], "e2e": [check("flows", OK)]}
        self.profile(tiers=tiers, modes={"strict": ["src/**"]})
        self.assertEqual(self.ts("create", "T-47", "--title", "Strict", "--scope", "src")[0], 0)
        # the profile adds modeTiers after the ticket exists: verify still runs what done-check needs
        prof = json.loads(profile_json(tiers=tiers, modes={"strict": ["src/**"]}))
        prof["verify"]["modeTiers"] = {"strict": ["e2e"]}
        self.write(".claude/harness-profile.json", json.dumps(prof))
        rc, out, _ = self.verify("--ticket", "T-47")
        self.assertEqual(rc, 0, out)
        self.assertIn("[PASSED] e2e/flows", out)
        self.assertNotIn("app/lint", out)
        self.assertEqual(self.ts("show", "T-47", "--field", "verify_tier_results")[1], "harness=PASSED,e2e=PASSED")
        # a ticket from before modesFrom is not held to them, and verify does not run them
        prof["modesFrom"] = "2999-01-01"
        self.write(".claude/harness-profile.json", json.dumps(prof))
        rc, out, _ = self.verify("--ticket", "T-47")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("e2e/flows", out)

    def test_tree_change_during_run_records_failed(self):
        self.profile(tiers={"harness": [check("writer", "open('src/during.ts', 'w').write('x')")]})
        self.assertEqual(self.ts("create", "T-43", "--title", "Moving tree", "--scope", "src")[0], 0)
        rc, out, _ = self.verify("--ticket", "T-43")
        self.assertEqual(rc, 1, out)
        self.assertIn("TREE CHANGED", out)
        self.assertEqual(self.ts("show", "T-43", "--field", "verify_tier_results")[1], "harness=FAILED")
        self.assertIn("tree_changed=yes", self.ts("show", "T-43")[1])

    def test_checks_cannot_record_a_verify(self):
        """A check runs without HARNESS_VERIFY_RUN, so it cannot write a PASSED record itself."""
        self.assertEqual(self.ts("create", "T-45", "--title", "Forge", "--scope", "src")[0], 0)
        forge = ("import os, subprocess, sys\n"
                 "fp = subprocess.run([sys.executable, %r, 'fingerprint', '--scope', 'T-45'], capture_output=True,"
                 " text=True).stdout.strip()\n"
                 "r = subprocess.run([sys.executable, %r, 'record-verify', 'T-45', '--result', 'PASSED', '--tiers',"
                 " 'harness=PASSED', '--fingerprint', fp, '--head', 'none', '--command', 'x', '--run-id', 'forged'])\n"
                 "sys.exit(0 if r.returncode != 0 else 1)\n" % (TICKET, TICKET))
        self.profile(tiers={"harness": [check("forge", forge)]})
        rc, out, _ = self.verify("--ticket", "T-45")
        self.assertEqual(rc, 0, out)
        self.assertNotEqual(self.ts("show", "T-45", "--field", "verify_run_id")[1], "forged")

    def test_unknown_ticket_is_usage_error(self):
        rc, _, err = self.verify("--ticket", "T-999")
        self.assertEqual(rc, 2)
        self.assertEqual(self.verify("--ticket", "nope")[0], 2)


LINT = ("import sys\n"
        "L = [l for l in open('lint.txt').read().splitlines() if l.strip()]\n"
        "for l in L: print(l)\n"
        "print('%d errors in 0.42s' % len(L)) if L else print('clean')\n"
        "sys.exit(1 if L else 0)\n")
KNOWN = "docs/b.md:1:1 error MD001 heading level\n"


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def counter_check(path, fail_on):
    """A check that counts its runs in `path` and fails (naming a test) on run number `fail_on`."""
    return ("import os, sys\n"
            "p = %r\n"
            "n = int(open(p).read()) if os.path.exists(p) else 0\n"
            "open(p, 'w').write(str(n + 1))\n"
            "if n == %d:\n"
            "    print('FAIL: test_under_load (tests/test_x.py)')\n"
            "    sys.exit(1)\n"
            "print('ok')\n" % (path, fail_on))


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class BaselineTests(RepoCase):
    """A tier red on the main branch: verify --baseline, the compare, done-check, the owner waiver,
    and the lone re-run of a newly failing check (flaky under load)."""

    def main_with(self, lint=KNOWN, tiers=None, **extra):
        """Commit lint.txt and the profile, push that commit as main to a real (local bare) origin
        and fetch it, so origin/main is a remote-tracking branch that git fetch can refresh."""
        self.write("lint.txt", lint)
        self.write(".gitignore", ".env.local\nargs.txt\nnode_modules/\n")
        self.profile(tiers=tiers or {"harness": [check("lint", LINT)]}, **extra)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "main state")
        self.remote = os.path.join(self.tmp.name, "origin.git")
        if not os.path.isdir(self.remote):
            git(self.tmp.name, "init", "-q", "--bare", self.remote)
            git(self.root, "update-ref", "-d", "refs/remotes/origin/main")
            git(self.root, "remote", "add", "origin", self.remote)
        git(self.root, "push", "-q", "-f", "origin", "HEAD:refs/heads/main")
        git(self.root, "fetch", "-q", "origin")

    def advance_main(self):
        """main moves on the remote only; nothing local knows until a fetch."""
        old = git(self.root, "rev-parse", "refs/remotes/origin/main").strip()
        new = git(self.root, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "main moves").strip()
        git(self.root, "push", "-q", "origin", "%s:refs/heads/main" % new)
        git(self.root, "update-ref", "refs/remotes/origin/main", old)   # a push moves it: undo that
        return new

    def record_path(self, tier="harness"):
        found = glob.glob(os.path.join(_DATA, "baselines", "*", tier + ".json"))
        found = [f for f in found if _read(f).find(git(self.root, "rev-parse", "origin/main").strip()) >= 0]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def ticket(self, tid="T-50", scope="src"):
        self.assertEqual(self.ts("create", tid, "--title", "Small fix", "--ac", "works", "--scope", scope)[0], 0)
        self.write("src/a.ts", "export const a = 2;\n")

    def close_out(self, tid="T-50"):
        self.assertEqual(self.ts("check-ac", tid, "AC1", "--evidence", "verify run")[0], 0)
        self.assertEqual(self.ts("review", tid, "--reviewer", "code-reviewer", "--verdict", "no-blocking",
                                 "--findings", "none")[0], 0)
        self.assertEqual(self.ts("append", tid, "evidence", "HARVEST: none")[0], 0)

    def baseline(self, *args):
        rc, out, err = self.verify("--baseline", *args)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("BASELINE harness: recorded origin/main@", out)
        return out

    def test_identical_failure_on_main_is_accepted_shown_and_goes_stale(self):
        self.main_with()
        self.baseline()
        self.assertEqual(len(git(self.root, "worktree", "list").splitlines()), 1)   # temp worktree removed
        self.ticket()
        self.close_out()
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertEqual(rc, 1, out)                                   # still FAILED: the truth is kept
        self.assertIn("BASELINE harness: matches — FAILED as on origin/main@", out)
        self.assertEqual(self.ts("show", "T-50", "--field", "verify_tier_results")[1], "harness=FAILED")
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 0, out)
        self.assertIn("ACCEPTED: tier harness FAILED exactly as on origin/main@", out)
        self.assertIn("done-check T-50: PASS", out)
        # main moves on the remote only: done-check fetches, sees the baseline is older and fails
        new = self.advance_main()
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("re-record (verify --baseline --tiers harness)", out)
        self.assertIn(new[:12], out)
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("BASELINE harness: stale — recorded at origin/main@", out)
        self.assertEqual(self.ts("done-check", "T-50")[0], 1)

    def test_a_new_failure_or_a_higher_count_is_not_accepted(self):
        self.main_with()
        self.baseline()
        self.ticket()
        self.close_out()
        self.write("lint.txt", KNOWN + "docs/b.md:3:1 error MD022 blank line\n")
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("re-run alone: ", out)                           # the lone re-run happened
        self.assertIn("BASELINE harness: new — new failure: harness/lint:", out)
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("verify_result is FAILED, not PASSED", out)
        self.assertNotIn("ACCEPTED", out)
        # the same known line twice is a higher count, also new
        self.write("lint.txt", KNOWN + KNOWN)
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertIn("BASELINE harness: new", out)
        self.assertEqual(self.ts("done-check", "T-50")[0], 1)
        # back to exactly the known failure: accepted again
        self.write("lint.txt", KNOWN)
        self.assertEqual(self.verify("--ticket", "T-50")[0], 1)
        self.assertEqual(self.ts("done-check", "T-50")[0], 0)

    def test_a_known_failure_in_the_scope_or_changed_files_is_not_accepted(self):
        self.main_with()
        self.baseline()
        self.ticket(scope="docs")
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("BASELINE harness: scope — ", out)
        self.assertIn("docs/b.md", out)
        # a changed file outside the scope counts too
        self.assertEqual(self.ts("set", "T-50", "scope_paths=src", "--user-quote", "move scope")[0], 0)
        self.write("docs/b.md", "# b changed\n")
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertIn("BASELINE harness: scope — ", out)
        self.assertEqual(self.ts("done-check", "T-50")[0], 1)

    def test_changed_checks_or_a_missing_record_void_the_baseline(self):
        self.main_with()
        self.baseline()
        self.ticket()
        self.close_out()
        self.assertEqual(self.verify("--ticket", "T-50")[0], 1)
        self.assertEqual(self.ts("done-check", "T-50")[0], 0)
        # the record this machine holds is gone (or was never written): no acceptance
        shutil.rmtree(os.path.join(_DATA, "baselines"))
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("no valid baseline record for origin/main@", out)
        self.baseline()
        self.profile(tiers={"harness": [check("lint", LINT + "# changed\n")]})
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertIn("BASELINE harness: stale — the tier's checks changed", out)
        self.assertEqual(self.ts("done-check", "T-50")[0], 1)

    def test_a_hand_edited_baseline_claim_fails(self):
        self.main_with()
        self.baseline()
        self.ticket()
        self.close_out()
        self.assertEqual(self.verify("--ticket", "T-50")[0], 1)
        path = os.path.join(self.root, "docs/work/active/T-50.md")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        tip = git(self.root, "rev-parse", "origin/main").strip()
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace("@" + tip, "@" + "1" * 40))
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("ACCEPTED", out)

    def test_owner_waiver_is_shown_and_covers_one_run(self):
        self.main_with()                                               # no baseline recorded
        self.ticket()
        self.close_out()
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("BASELINE", out)
        self.assertEqual(self.ts("done-check", "T-50")[0], 1)
        # abbreviated flags are refused (they let a guard misread the item)
        self.assertEqual(self.ts("approve", "T-50", "waive-harness", "--user", "q", "--reas", "r")[0], 2)
        self.assertEqual(self.ts("approve", "T-50", "--user", "q", "plan")[0], 2)
        rc, _, err = self.ts("approve", "T-50", "waive-harness", "--user-quote", "ship it")
        self.assertEqual(rc, 1, err)
        self.assertIn("--reason", err)
        self.assertEqual(self.ts("approve", "T-50", "waive-harness", "--reason", "red on main")[0], 1)   # no quote
        self.assertEqual(self.ts("approve", "T-50", "waive-nope", "--user-quote", "x", "--reason", "y")[0], 2)
        self.assertEqual(self.ts("approve", "T-50", "plan", "--user-quote", "x", "--reason", "y")[0], 2)
        rc, out, err = self.ts("approve", "T-50", "waive-harness", "--user-quote", "ship it, the lint is old",
                               "--reason", "doc lint red on main since last week")
        self.assertEqual(rc, 0, err)
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 0, out)
        self.assertIn("ACCEPTED: tier harness FAILED, waived by the owner for verify run", out)
        self.assertIn("reason: doc lint red on main since last week (user said \"ship it, the lint is old\")", out)
        # a later verify of the tier voids it
        self.assertEqual(self.verify("--ticket", "T-50")[0], 1)
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("the owner's waiver is of an older verify run", out)
        # nothing to waive on a PASSED tier
        self.write("lint.txt", "")
        self.assertEqual(self.verify("--ticket", "T-50")[0], 0)
        rc, _, err = self.ts("approve", "T-50", "waive-harness", "--user-quote", "x", "--reason", "y")
        self.assertEqual(rc, 1)
        self.assertIn("nothing to waive", err)

    def test_a_new_failure_is_rerun_alone_and_flaky_is_recorded(self):
        counter = os.path.join(self.tmp.name, "runs")
        self.main_with(lint="", tiers={"harness": [check("unit", counter_check(counter, 1))]})
        out = self.baseline()                                          # run 0 passes on main
        self.assertIn("PASSED (0 failing checks)", out)
        self.ticket()
        rc, out, _ = self.verify("--ticket", "T-50")                   # run 1 fails, run 2 alone passes
        self.assertEqual(rc, 0, out)
        self.assertIn("[FAILED] harness/unit", out)
        self.assertIn("[PASSED] harness/unit", out)
        self.assertIn("flaky under load: FAILED in the run (it does not fail on origin/main@", out)
        self.assertEqual(_read(counter), "3")
        self.assertEqual(self.ts("show", "T-50", "--field", "verify_tier_results")[1], "harness=PASSED")
        self.assertIn("FLAKY: verify run ", self.ts("show", "T-50")[1])
        self.assertIn("harness/unit FAILED in the run and PASSED alone on a re-run", self.ts("show", "T-50")[1])

    def test_without_a_baseline_nothing_is_compared_or_rerun(self):
        counter = os.path.join(self.tmp.name, "runs")
        self.main_with(lint="", tiers={"harness": [check("unit", counter_check(counter, 0))]})
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 1, out)
        self.assertEqual(_read(counter), "1")
        self.assertNotIn("BASELINE", out)
        self.assertNotIn("re-run", out)

    def test_a_hand_written_or_edited_record_is_rejected(self):
        self.main_with()
        self.baseline()
        self.ticket()
        self.close_out()
        self.assertEqual(self.verify("--ticket", "T-50")[0], 1)
        self.assertEqual(self.ts("done-check", "T-50")[0], 0)
        path = self.record_path()
        rec = json.loads(_read(path))
        rec["checks"]["lint"]["items"] = dict(rec["checks"]["lint"]["items"], **{"line:0000000000000000": 9})
        with open(path, "w") as f:
            json.dump(rec, f)
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("no valid baseline record", out)
        rec.pop("mac", None)                                           # a record written by hand
        with open(path, "w") as f:
            json.dump(rec, f)
        self.assertEqual(self.ts("done-check", "T-50")[0], 1)
        rc, out, _ = self.verify("--ticket", "T-50")
        self.assertNotIn("BASELINE harness: matches", out)

    def test_freshness_needs_a_fetch(self):
        self.main_with()
        new = self.advance_main()                                      # origin has moved, the clone does not know
        out = self.baseline()
        self.assertIn("origin/main@" + new[:12], out)                  # --baseline fetched first
        self.ticket()
        self.close_out()
        self.assertEqual(self.verify("--ticket", "T-50")[0], 1)
        self.assertEqual(self.ts("done-check", "T-50")[0], 0)
        git(self.root, "remote", "set-url", "origin", os.path.join(self.tmp.name, "gone.git"))
        rc, out, _ = self.ts("done-check", "T-50")
        self.assertEqual(rc, 1, out)
        self.assertIn("could not fetch origin/main", out)
        self.assertIn("waive-harness", out)                            # the way out is named
        rc, out, _ = self.verify("--baseline")
        self.assertEqual(rc, 3, out)
        self.assertIn("could not fetch origin/main", out)

    def test_baseline_from_must_be_this_repo_and_clean(self):
        self.main_with()
        other = os.path.join(self.tmp.name, "clone")
        git(self.tmp.name, "clone", "-q", self.remote, other)
        rc, out, _ = self.verify("--baseline", "--baseline-from", other)
        self.assertEqual(rc, 3, out)
        self.assertIn("not a worktree of this repository", out)
        self.write("node_modules/dep/index.js", "x")                   # ignored, not declared
        rc, out, _ = self.verify("--baseline", "--baseline-from", self.root)
        self.assertEqual(rc, 3, out)
        self.assertIn("node_modules", out)
        self.main_with(verify_extra={"baselineDependencyDirs": ["node_modules"]})
        self.baseline("--baseline-from", self.root)

    def test_baseline_usage_and_incomplete(self):
        self.main_with()
        self.assertEqual(self.verify("--harn")[0], 2)                  # no abbreviated flags
        self.assertEqual(self.verify("--baseline", "--ticket", "T-1")[0], 2)
        self.assertEqual(self.verify("--baseline-from", self.root)[0], 2)
        self.write("dirty.txt", "x")
        rc, out, _ = self.verify("--baseline", "--baseline-from", self.root)
        self.assertEqual(rc, 3, out)
        self.assertIn("has untracked dirty.txt", out)
        os.remove(os.path.join(self.root, "dirty.txt"))
        out = self.baseline("--baseline-from", self.root)
        self.assertIn("(--baseline-from)", out)
        self.main_with(tiers={"harness": [check("lint", LINT), check("deps", "import sys; sys.exit(3)")]})
        rc, out, _ = self.verify("--baseline")
        self.assertEqual(rc, 3, out)
        self.assertIn("BASELINE harness: not recorded: INCOMPLETE", out)


CALC_BUG = "def add(a, b):\n    return a - b\n"
CALC_FIX = "def add(a, b):\n    return a + b\n"
CALC_TEST = ("import os, sys, unittest\n"
             "sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src'))\n"
             "import calc\n\n\n"
             "class T(unittest.TestCase):\n"
             "    def test_add(self):\n"
             "        self.assertEqual(calc.add(2, 3), 5)\n")
SIDE_TEST = ("import unittest\n\n\n"
             "class T(unittest.TestCase):\n"
             "    def test_true(self):\n"
             "        self.assertTrue(True)\n")
UNIT = {"name": "unit", "cmd": [PY, "-m", "unittest", "-v", "{changed}"], "timeout": 60}


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class FailFirstTests(RepoCase):
    """verify --fail-first (#55): the branch's new or changed tests run in a temporary clean worktree
    of the base with nothing else of the branch; they must fail there, and the result is recorded."""

    def base_with(self, tiers=None):
        """main = src/calc.py with the bug and a unit tier, pushed to a real (bare) origin and fetched;
        then the branch fixes calc.py and adds tests/test_calc.py (uncommitted), with ticket T-60."""
        self.write("src/calc.py", CALC_BUG)
        self.profile(tiers=tiers or {"harness": [UNIT]})
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "main state")
        self.remote = os.path.join(self.tmp.name, "origin.git")
        git(self.tmp.name, "init", "-q", "--bare", self.remote)
        git(self.root, "update-ref", "-d", "refs/remotes/origin/main")
        git(self.root, "remote", "add", "origin", self.remote)
        git(self.root, "push", "-q", "origin", "HEAD:refs/heads/main")
        git(self.root, "fetch", "-q", "origin")
        self.mb = git(self.root, "rev-parse", "HEAD").strip()
        git(self.root, "checkout", "-q", "-b", "fix")
        self.write("src/calc.py", CALC_FIX)
        self.write("tests/test_calc.py", CALC_TEST)
        self.write("docs/b.md", "# b changed\n")
        self.assertEqual(self.ts("create", "T-60", "--title", "Fix add", "--ac", "adds", "--scope", "src")[0], 0)

    def worktrees(self):
        return len(git(self.root, "worktree", "list").splitlines())

    def evidence(self, tid="T-60"):
        return [l for l in self.ts("show", tid)[1].splitlines() if "FAIL-FIRST" in l]

    def test_a_new_test_failing_on_the_base_is_recorded(self):
        self.base_with()
        here = subprocess.run([PY, "-m", "unittest", "tests/test_calc.py"], cwd=self.root, env=clean_env(),
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.assertEqual(here.returncode, 0, here.stdout)              # passes on the branch (the fix is here)
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("1 test file", out)                               # only the test: not src/calc.py, not docs
        self.assertIn("[FAILED] harness/unit", out)
        line = "FAIL-FIRST: tests/test_calc.py failed on origin/main@%s" % self.mb[:12]
        self.assertIn(line, out)
        got = self.evidence()
        self.assertEqual(len(got), 1, got)
        self.assertIn(line, got[0])
        self.assertEqual(self.worktrees(), 1)                           # the temporary worktree is gone
        self.assertEqual(_read(os.path.join(self.root, "src/calc.py")), CALC_FIX)   # the branch is untouched

    def test_the_base_is_the_merge_base_after_a_fetch(self):
        self.base_with()
        # main moves on the remote (it gains the fix); the merge-base of this branch still has the bug
        other = os.path.join(self.tmp.name, "other")
        git(self.tmp.name, "clone", "-q", self.remote, other)
        _write(other, "src/calc.py", CALC_FIX)
        git(other, "-c", "user.email=t@example.com", "-c", "user.name=T", "commit", "-q", "-am", "main fixed")
        git(other, "push", "-q", "origin", "HEAD:refs/heads/main")
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60", "--tests", "tests/test_calc.py")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("failed on origin/main@%s" % self.mb[:12], out)

    def test_tests_that_pass_on_the_base_prove_nothing(self):
        self.base_with()
        self.write("tests/test_side.py", SIDE_TEST)
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60", "--tests", "tests/test_side.py")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("PASSED on origin/main@%s" % self.mb[:12], out)
        self.assertIn("do not prove the fix", out)
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.worktrees(), 1)

    def test_an_unrelated_red_check_is_inconclusive(self):
        self.base_with(tiers={"harness": [check("lint", "print('3 lint errors'); import sys; sys.exit(1)")]})
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60")
        self.assertEqual(rc, 3, out + err)
        self.assertIn("names none of the copied tests", out)
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.worktrees(), 1)

    def test_a_passing_line_naming_the_test_is_no_proof(self):
        """A red check whose output names the copied test only on a pass line proves nothing."""
        self.base_with(tiers={"harness": [check("suite", "print('tests/test_side.py::test_true PASSED')\n"
                                                         "print('tests/other.py::test_y FAILED')\n"
                                                         "import sys; sys.exit(1)")]})
        self.write("tests/test_side.py", SIDE_TEST)
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60", "--tests", "tests/test_side.py")
        self.assertEqual(rc, 3, out + err)
        self.assertIn("names none of the copied tests", out)
        self.assertEqual(self.evidence(), [])
        self.assertEqual(self.worktrees(), 1)

    def test_no_tests_or_no_fetchable_base_is_incomplete(self):
        rc, out, err = self.verify("--fail-first", "--ticket", "T-1")        # unknown ticket
        self.assertEqual(rc, 2, out + err)
        self.assertEqual(self.ts("create", "T-61", "--title", "No remote", "--scope", "src")[0], 0)
        self.write("tests/test_x.py", SIDE_TEST)
        rc, out, err = self.verify("--fail-first", "--ticket", "T-61")       # origin/main has no remote
        self.assertEqual(rc, 3, out + err)
        self.assertIn("origin/main has no configured remote", out)
        self.assertEqual(self.worktrees(), 1)
        self.base_with()
        os.remove(os.path.join(self.root, "tests/test_calc.py"))
        os.remove(os.path.join(self.root, "tests/test_x.py"))
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60")
        self.assertEqual(rc, 3, out + err)
        self.assertIn("no new or changed test files", out)
        self.assertEqual(self.worktrees(), 1)

    def test_usage(self):
        self.base_with(tiers={"harness": [UNIT], "app": [UNIT]})
        self.assertEqual(self.verify("--fail-first")[0], 2)                                   # no ticket
        self.assertEqual(self.verify("--tests", "tests/test_calc.py")[0], 2)                  # no --fail-first
        self.assertEqual(self.verify("--fail-first", "--ticket", "T-60", "--baseline")[0], 2)
        self.assertEqual(self.verify("--fail-first", "--ticket", "T-60", "--json")[0], 2)
        self.assertEqual(self.verify("--fail-first", "--ticket", "T-60", "--harness", "--app")[0], 2)
        self.assertEqual(self.verify("--fail-first", "--ticket", "T-60", "--tests", "../outside.py")[0], 2)
        self.assertEqual(self.verify("--fail-first", "--ticket", "T-60", "--tests", "tests/missing.py")[0], 2)
        self.write(".env.local", "SOME_TOKEN=x\n")
        self.assertEqual(self.verify("--fail-first", "--ticket", "T-60", "--tests", ".env.local")[0], 2)
        rc, out, err = self.verify("--fail-first", "--ticket", "T-60", "--tier", "app")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("[FAILED] app/unit", out)
        self.assertEqual(self.worktrees(), 1)


FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
if [ "$1" = ps ]; then cat "$FAKE_STATE" 2>/dev/null; fi
exit 0
"""
FAKE_NPX = "#!/bin/sh\necho npx-ran\nexit 0\n"
START_CONTAINER = ("import time\n"
                   "open(%r, 'a').write('abc123\\tvt-lint-1\\n')\n"
                   "time.sleep(60)\n")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ScopedFallbackTests(RepoCase):
    """#40: a scoped command the profile opts into; a scoped pass is never a full pass."""

    def entry(self, **extra):
        return check("tsc", "import time; time.sleep(60)", timeout=1,
                     scopedCommand=[PY, "-c", "import sys; print('scoped saw', sys.argv[1:])", "{changed}"], **extra)

    def test_a_timed_out_full_check_falls_back_and_says_so(self):
        self.profile(tiers={"app": [self.entry()]}, budget=20)
        self.write("src/a.ts", "export const a = 2;\n")
        rc, out, err = self.verify("--app")
        self.assertEqual(rc, 0, out + err)
        self.assertRegex(out, r"\[PASSED\] app/tsc \([\d.]+s\) — SCOPED \(the full check timed out; scopedCommand "
                              r"over the changed files, not the whole project\): scoped saw \[.*'src/a.ts'\]")
        self.assertIn("TIER app: SCOPED (not a full run: app/tsc ran over the changed files only", out)
        self.assertTrue(out.rstrip().endswith("RESULT: SCOPED"), out)

    def test_a_scoped_failure_fails_and_no_scopedcommand_stays_not_available(self):
        bad = check("tsc", "import time; time.sleep(60)", timeout=1,
                    scopedCommand=[PY, "-c", "import sys; sys.exit(1)"])
        self.profile(tiers={"app": [bad]}, budget=20)
        rc, out, _ = self.verify("--app")
        self.assertEqual(rc, 1, out)
        self.assertIn("[FAILED] app/tsc", out)
        self.assertIn("SCOPED (the full check timed out", out)
        self.profile(tiers={"app": [check("tsc", "import time; time.sleep(60)", timeout=1)]}, budget=20)
        rc, out, _ = self.verify("--app")
        self.assertEqual(rc, 3, out)
        self.assertNotIn("SCOPED", out)

    def test_scoped_always_skips_the_full_check_and_json_and_evidence_carry_it(self):
        marker = os.path.join(self.root, "full-ran.txt")
        full = "open(%r, 'w').write('x')" % marker
        self.profile(tiers={"app": [check("tsc", full, scoped="always",
                                          scopedCommand=[PY, "-c", "print('scoped only')"])]}, budget=20)
        self.assertEqual(self.ts("create", "T-90", "--title", "S", "--ac", "w", "--scope", "src",
                                 "--tiers", "app")[0], 0)
        rc, out, _ = self.verify("--ticket", "T-90", "--json")
        self.assertEqual(rc, 0, out)
        doc = json.loads(out)
        self.assertEqual(doc["scoped"], ["app/tsc"])
        self.assertIn("SCOPED (profile says scoped: always", doc["checks"][0]["detail"])
        self.assertFalse(os.path.exists(marker))
        self.assertIn("VERIFY SCOPED: app/tsc", self.ts("show", "T-90")[1])

    def test_a_scoped_pass_is_recorded_scoped_and_done_check_refuses_it(self):
        self.profile(tiers={"app": [self.entry()]}, budget=20)
        self.assertEqual(self.ts("create", "T-91", "--title", "S", "--ac", "w", "--scope", "src",
                                 "--tiers", "app")[0], 0)
        self.write("src/a.ts", "export const a = 2;\n")
        rc, out, err = self.verify("--ticket", "T-91")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("RESULT: SCOPED", out)
        self.assertEqual(self.ts("show", "T-91", "--field", "verify_result")[1], "SCOPED")
        self.assertEqual(self.ts("show", "T-91", "--field", "verify_tier_results")[1], "app=SCOPED")
        self.assertNotIn("scoped-ok", self.ts("show", "T-91")[1])
        out = self.ts("done-check", "T-91")[1]
        self.assertIn("tier app is SCOPED", out)
        self.assertNotIn("ACCEPTED", out)

    def test_scoped_acceptable_on_every_scoped_check_lets_done_check_accept_the_tier(self):
        self.profile(tiers={"app": [self.entry(scopedAcceptable=True)]}, budget=20)
        self.assertEqual(self.ts("create", "T-92", "--title", "S", "--ac", "w", "--scope", "src",
                                 "--tiers", "app")[0], 0)
        self.write("src/a.ts", "export const a = 2;\n")
        rc, out, err = self.verify("--ticket", "T-92")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("TIER app: SCOPED (not a full run", out)
        shown = self.ts("show", "T-92")[1]
        self.assertIn("scoped-ok app", shown)
        self.assertIn("VERIFY SCOPED: app/tsc", shown)
        out = self.ts("done-check", "T-92")[1]
        self.assertIn("ACCEPTED: tier app SCOPED", out)
        self.assertNotIn("tier app is SCOPED", out)

    def test_the_budget_keeps_room_for_the_scoped_run(self):
        self.profile(tiers={"app": [check("tsc", "import time; time.sleep(60)", timeout=600, scopedTimeout=1,
                                          scopedCommand=[PY, "-c", "print('fast')"])]}, budget=4)
        rc, out, _ = self.verify("--app")
        self.assertEqual(rc, 0, out)
        self.assertIn("SCOPED (the full check timed out", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class TicketFilesScopeTests(RepoCase):
    """#65: another ticket's malformed file does not fail this ticket's verify."""

    def setUp(self):
        super().setUp()
        self.profile(tiers={"harness": [{"name": "ticket-state", "cmd": [PY, TICKET, "validate", "--all"],
                                         "timeout": 60}]})
        self.write("docs/work/active/T-7.md", "---\nbogus\n---\n")
        git(self.root, "add", "-A")
        git(self.root, "-c", "user.email=t@example.com", "-c", "user.name=T", "commit", "-q", "-m", "other")
        git(self.root, "update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(self.ts("create", "T-42", "--title", "Mine", "--ac", "works", "--scope", "src")[0], 0)

    def test_a_malformed_other_ticket_is_a_warning_naming_the_file(self):
        rc, out, err = self.verify("--ticket", "T-42")
        self.assertEqual(rc, 0, out + err)
        self.assertRegex(out, r"\[PASSED\] harness/ticket-state .*WARNING: 1 other ticket file\(s\) are malformed.*"
                              r"docs/work/active/T-7\.md")
        self.assertEqual(self.ts("show", "T-42", "--field", "verify_result")[1], "PASSED")

    def test_without_a_ticket_the_whole_check_still_fails(self):
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 1, out)

    def test_a_malformed_file_changed_on_this_branch_still_fails(self):
        self.write("docs/work/active/T-7.md", "---\nbogus\nmore\n---\n")
        rc, out, _ = self.verify("--ticket", "T-42")
        self.assertEqual(rc, 1, out)
        self.assertIn("[FAILED] harness/ticket-state", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class DependencyPrecheckTests(RepoCase):
    """#66: a missing node_modules is NOT AVAILABLE with the fix, not a misleading npm failure."""

    def setUp(self):
        super().setUp()
        self.bin = os.path.join(self.root, "fakebin")
        self.write("fakebin/npx", FAKE_NPX)
        os.chmod(os.path.join(self.bin, "npx"), 0o755)
        self.path = self.bin + os.pathsep + os.environ.get("PATH", "")

    def test_missing_node_modules_is_not_available_with_the_fix(self):
        self.write("package.json", "{}\n")
        self.profile(tiers={"app": [{"name": "tsc", "cmd": ["npx", "tsc"], "timeout": 30}]})
        rc, out, _ = self.verify("--app", PATH=self.path)
        self.assertEqual(rc, 3, out)
        self.assertRegex(out, r"\[NOT AVAILABLE\] app/tsc \([\d.]+s\) — node_modules missing in this checkout")
        self.assertIn("npm install", out)
        self.assertIn("verify.baselineDependencyDirs", out)
        self.assertNotIn("npx-ran", out)
        os.makedirs(os.path.join(self.root, "node_modules"))
        rc, out, _ = self.verify("--app", PATH=self.path)
        self.assertEqual(rc, 0, out)
        self.assertIn("npx-ran", out)

    def test_a_listed_folder_gates_checks_that_run_from_it_only(self):
        self.profile(tiers={"harness": [{"name": "py", "cmd": [".venv/bin/pytest"], "timeout": 30},
                                        check("other", OK)]},
                     verify_extra={"baselineDependencyDirs": [".venv"]})
        rc, out, _ = self.verify("--harness")
        self.assertEqual(rc, 3, out)
        self.assertRegex(out, r"\[NOT AVAILABLE\] harness/py .*\.venv missing in this checkout")
        self.assertIn("[PASSED] harness/other", out)

    def test_npx_yes_runs_without_local_modules(self):
        self.write("package.json", "{}\n")
        self.profile(tiers={"app": [{"name": "inst", "cmd": ["npx", "--yes", "tsc"], "timeout": 30}]})
        self.assertEqual(self.verify("--app", PATH=self.path)[0], 0)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ContainerCleanupTests(RepoCase):
    """#78: a killed or timed out check's containers (named by verify.containerPrefix) are stopped."""

    def setUp(self):
        super().setUp()
        self.fb = tempfile.mkdtemp(prefix="vt-fakebin-")
        self.addCleanup(shutil.rmtree, self.fb, True)
        self.log, self.state = os.path.join(self.fb, "docker.log"), os.path.join(self.fb, "state")
        _write(self.fb, "docker", FAKE_DOCKER)
        os.chmod(os.path.join(self.fb, "docker"), 0o755)
        _write(self.fb, "state", "old999\tvt-keep\n")
        self.env = dict(PATH=self.fb + os.pathsep + os.environ.get("PATH", ""), FAKE_LOG=self.log,
                        FAKE_STATE=self.state)
        self.profile(tiers={"app": [check("lint", START_CONTAINER % self.state, timeout=2)]},
                     verify_extra={"containerPrefix": "vt-"})

    def stops(self):
        if not os.path.exists(self.log):
            return []
        return [l for l in _read(self.log).splitlines() if l.startswith("stop ")]

    def test_a_timed_out_check_stops_only_the_containers_it_started(self):
        rc, out, err = self.verify("--app", **self.env)
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.stops(), ["stop -t 10 abc123"])
        self.assertIn("vt-lint-1", err)

    def test_a_container_an_earlier_check_started_is_left_running(self):
        up = "open(%r, 'a').write('def456\\tvt-up-1\\n')" % self.state
        self.profile(tiers={"app": [check("up", up), check("lint", START_CONTAINER % self.state, timeout=2)]},
                     verify_extra={"containerPrefix": "vt-"})
        rc, out, err = self.verify("--app", **self.env)
        self.assertEqual(rc, 3, out)
        self.assertEqual(self.stops(), ["stop -t 10 abc123"])
        self.assertNotIn("vt-up-1", err)

    def test_sigterm_stops_them_too(self):
        p = subprocess.Popen([PY, VERIFY, "--app"], cwd=self.root, env=clean_env(**self.env),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        deadline = time.time() + 30
        while time.time() < deadline and "abc123" not in (_read(self.state) if os.path.exists(self.state) else ""):
            time.sleep(0.05)
        p.terminate()
        p.communicate(timeout=60)
        self.assertEqual(p.returncode, 130)
        self.assertEqual(self.stops(), ["stop -t 10 abc123"])

    def test_without_a_container_prefix_nothing_is_touched(self):
        self.profile(tiers={"app": [check("lint", START_CONTAINER % self.state, timeout=1)]})
        self.verify("--app", **self.env)
        self.assertEqual(self.stops(), [])


if __name__ == "__main__":
    unittest.main()
