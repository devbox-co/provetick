"""Tests for bin/harness-doctor: a read-only health check of the harness for one project.

Every test builds a temp HOME (with ~/.claude/plugins: installed_plugins.json, known_marketplaces,
a marketplace copy and a version cache), a temp git project, a temp plugin data folder and a fake
`gh` on PATH, then runs the tool as a real subprocess (its CLI contract: --json, exit codes, marks,
never printing a value). GIT_CONFIG_GLOBAL, HARNESS_MANAGED_SETTINGS and TMPDIR point into the
temp folder too, so nothing reads or touches the real home.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_doctor.py' -v
"""

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
TOOL = os.path.join(PLUGIN, "bin", "harness-doctor")
HAVE_GIT = shutil.which("git") is not None
MKT = "test-market"
with open(os.path.join(PLUGIN, ".claude-plugin", "plugin.json"), encoding="utf-8") as _fh:
    VERSION = json.load(_fh)["version"]
CLEARED = ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "HARNESS_INSTALLED_PLUGINS",
           "HARNESS_SWITCHES", "HARNESS_SHIM_PATH", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_SUBAGENT_MODEL",
           "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL",
           "GH_TOKEN", "GITHUB_TOKEN", "XDG_CONFIG_HOME", "TICKET_STATE_ROOT")

FAKE_GH = """#!/bin/sh
# fake gh for harness-doctor tests: FAKE_GH_RC sets the exit code, FAKE_GH_SLEEP a delay
# FAKE_GH_ERR is printed on stderr (real gh error text, e.g. the macOS sandbox's)
if [ -n "$FAKE_GH_SLEEP" ]; then exec sleep "$FAKE_GH_SLEEP"; fi
# FAKE_GH_TOKEN_OK: `gh auth token` reads a stored token (a real dead token, not the sandbox)
if [ "$1 $2" = "auth token" ] && [ -n "$FAKE_GH_TOKEN_OK" ]; then echo "gho_faketokenfaketokenfake"; exit 0; fi
if [ -n "$FAKE_GH_ERR" ]; then printf '%s\n' "$FAKE_GH_ERR" >&2; fi
exit "${FAKE_GH_RC:-0}"
"""

FAKE_DOCKER = """#!/bin/sh
# fake docker for harness-doctor tests: every call is logged to FAKE_DOCKER_LOG; FAKE_DOCKER_OUT is
# printed on stdout, FAKE_DOCKER_ERR on stderr, FAKE_DOCKER_RC is the exit code
if [ -n "$FAKE_DOCKER_LOG" ]; then echo "$*" >> "$FAKE_DOCKER_LOG"; fi
if [ -n "$FAKE_DOCKER_OUT" ]; then printf '%s\\n' "$FAKE_DOCKER_OUT"; fi
if [ -n "$FAKE_DOCKER_ERR" ]; then printf '%s\\n' "$FAKE_DOCKER_ERR" >&2; fi
exit "${FAKE_DOCKER_RC:-0}"
"""


def write(base, rel, text):
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text if isinstance(text, str) else json.dumps(text, indent=2))
    return p


def git(cwd, *args):
    subprocess.run(["git", "-C", cwd] + list(args), check=True, capture_output=True,
                   env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid"))


def snapshot(top):
    out = {}
    for d, dirs, files in os.walk(top):
        dirs[:] = [x for x in dirs if x != ".git"]
        for name in dirs + files:
            p = os.path.join(d, name)
            st = os.lstat(p)
            out[os.path.relpath(p, top)] = (st.st_size, st.st_mtime_ns, st.st_mode)
    return out


@unittest.skipUnless(HAVE_GIT, "git is needed")
class DoctorBase(unittest.TestCase):
    """A healthy setup: registered and enabled for the project, one cached version, a current
    marketplace copy, the status line shim, gh logged in and set up for git."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.home = os.path.join(self.base, "home")
        self.root = os.path.join(self.base, "proj")
        self.data = os.path.join(self.base, "data")
        self.fakebin = os.path.join(self.base, "fakebin")
        self.tmpdir = os.path.join(self.base, "tmp")
        for d in (self.home, self.root, self.data, self.fakebin, self.tmpdir):
            os.makedirs(d)
        git(self.root, "init", "-q")
        self.plugins = os.path.join(self.home, ".claude", "plugins")
        self.registry = [{"scope": "project", "projectPath": self.root, "version": VERSION,
                          "installPath": os.path.join(self.plugins, "cache", MKT, "harness", VERSION)}]
        self.write_registry()
        os.makedirs(os.path.join(self.plugins, "cache", MKT, "harness", VERSION))
        loc = os.path.join(self.plugins, "marketplaces", MKT)
        write(self.plugins, "known_marketplaces.json", {MKT: {"installLocation": loc}})
        write(loc, ".claude-plugin/marketplace.json",
              {"name": MKT, "plugins": [{"name": "harness", "source": "./plugins/harness"}]})
        self.market_version(VERSION)
        write(self.root, ".claude/settings.json", {"enabledPlugins": {"harness@%s" % MKT: True}})
        write(self.root, ".claude/harness-profile.json", {"project": "demo"})
        self.shim = write(self.home, ".claude/bin/harness-statusline", "#!/bin/sh\necho harness\n")
        os.chmod(self.shim, 0o755)
        write(self.home, ".claude/settings.json", {"statusLine": {"type": "command", "command": self.shim}})
        self.gitconfig = write(self.base, "gitconfig",
                               '[credential "https://github.com"]\n\thelper = !gh auth git-credential\n')
        gh = write(self.fakebin, "gh", FAKE_GH)
        os.chmod(gh, 0o755)
        self.env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        self.env.update(HOME=self.home, CLAUDE_PLUGIN_DATA=self.data, GIT_CONFIG_GLOBAL=self.gitconfig,
                        GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", PYTHONDONTWRITEBYTECODE="1",
                        HARNESS_MANAGED_SETTINGS=os.path.join(self.base, "managed-settings.json"),
                        TMPDIR=self.tmpdir, PATH=self.fakebin + os.pathsep + os.environ.get("PATH", ""))

    def write_registry(self):
        write(self.plugins, "installed_plugins.json", {"version": 2, "plugins": {"harness@%s" % MKT: self.registry}})

    def market_version(self, v):
        write(self.plugins, "marketplaces/%s/plugins/harness/.claude-plugin/plugin.json" % MKT,
              {"name": "harness", "version": v})

    def run_tool(self, *args, env=None, cwd=None):
        proc = subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True,
                              cwd=cwd or self.root, env=dict(self.env, **(env or {})), timeout=60)
        return proc.returncode, proc.stdout, proc.stderr

    def doctor(self, *args, env=None, cwd=None, offline=True):
        extra = ["--offline"] if offline else []
        extra += ["--budget", "15"]   # a loaded test machine; the cut-off itself is tested with a slow gh
        rc, out, err = self.run_tool("--json", "--root", cwd or self.root, *(extra + list(args)), env=env, cwd=cwd)
        self.assertIn(rc, (0, 1), err)
        data = json.loads(out)
        self.assertEqual(rc, 0 if data["ok"] else 1)
        return rc, data

    def checks(self, data, cid):
        return [c for c in data["checks"] if c["id"] == cid]

    def status(self, data, cid):
        found = self.checks(data, cid)
        self.assertTrue(found, "no %s check in %s" % (cid, [c["id"] for c in data["checks"]]))
        order = {"ok": 0, "warn": 1, "fail": 2}
        return max((c["status"] for c in found), key=order.get)


class HealthyTests(DoctorBase):
    def test_healthy_setup_has_no_problem(self):
        rc, data = self.doctor(offline=False)
        self.assertEqual(rc, 0, data)
        for cid in ("python", "version", "cache", "registered", "stale", "enabled", "hooks", "hook-import",
                    "switches", "profile", "double-hooks", "gh-login", "setup-git", "repo-access",
                    "stats", "crashes", "statusline", "models", "model-env", "worktree-env", "worktree-writable",
                    "git-hooks", "worktrees"):
            self.assertEqual(self.status(data, cid), "ok", (cid, self.checks(data, cid)))
        self.assertIn("escalate=claude-opus-5-5", self.checks(data, "models")[0]["text"])
        self.assertEqual(self.checks(data, "docker"), [])       # no docker files: no docker line
        self.assertEqual(self.checks(data, "restart"), [])      # runs the installed version
        self.assertIn(self.status(data, "guard-bash"), ("ok", "warn"))   # warn = slow on a busy machine

    def test_read_only(self):
        write(self.root, ".env.local", "API_KEY=x\n")
        before = snapshot(self.base)
        self.doctor(offline=False)
        self.run_tool()
        after = snapshot(self.base)
        after = {k: v for k, v in after.items() if not k.startswith("tmp")}
        before = {k: v for k, v in before.items() if not k.startswith("tmp")}
        self.assertEqual(before, after)
        self.assertEqual(os.listdir(self.data), [])

    def test_project_modules_never_run(self):
        marker = os.path.join(self.base, "planted-ran")
        for mod in ("json", "os", "importlib"):
            write(self.root, mod + ".py", "open(%r, 'w').write('x')\n" % marker)
        rc, data = self.doctor()
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(self.status(data, "hook-import"), "ok")

    def test_text_output_marks_and_fix_lines(self):
        write(self.root, ".claude/settings.json", {"enabledPlugins": {"harness@%s" % MKT: False}})
        rc, out, _ = self.run_tool("--offline", env={"PYTHONIOENCODING": "utf-8"})
        self.assertEqual(rc, 1)
        self.assertIn("✗ enabled", out)
        self.assertIn("✓ hooks", out)
        self.assertIn("fix: set \"harness@%s\": true" % MKT, out)
        self.assertIn("NOT fully protecting", out)
        rc, out, _ = self.run_tool("--offline", env={"PYTHONIOENCODING": "ascii"})
        self.assertEqual(rc, 1)
        self.assertIn("FAIL enabled", out)

    def test_usage(self):
        rc, _, err = self.run_tool("--bogus")
        self.assertEqual(rc, 2)
        rc, _, err = self.run_tool("--root", os.path.join(self.base, "nope"))
        self.assertEqual(rc, 2)
        self.assertIn("--root", err)


class VersionTests(DoctorBase):
    def test_older_than_min_version_fails(self):
        write(self.root, ".claude/harness-profile.json", {"minVersion": "99.0.0"})
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        c = self.checks(data, "version")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn("claude plugin update harness@%s --scope project" % MKT, c["fix"])

    def claude_stub(self, version):
        p = write(self.base, "claude-%s" % version, "#!/bin/sh\necho '%s (Claude Code)'\n" % version)
        os.chmod(p, 0o755)
        return {"CLAUDE_CODE_EXECPATH": p, "AI_AGENT": ""}

    def test_claude_code_below_session_min_fails(self):
        write(self.root, ".claude/harness-profile.json", {"project": "demo", "session": {"minClaudeCode": "2.1.0"}})
        rc, data = self.doctor(env=self.claude_stub("2.0.5"))
        self.assertEqual(rc, 1)
        c = self.checks(data, "claude-code")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn("Claude Code 2.0.5 is older than the profile's session.minClaudeCode 2.1.0", c["text"])
        rc, data = self.doctor(env=self.claude_stub("2.1.3"))
        self.assertEqual(self.status(data, "claude-code"), "ok")
        rc, data = self.doctor(env={"CLAUDE_CODE_EXECPATH": "", "AI_AGENT": "", "PATH": self.fakebin + os.pathsep +
                                    os.path.dirname(shutil.which("git"))})
        if not shutil.which("claude", path=os.path.dirname(shutil.which("git"))):
            self.assertEqual(self.status(data, "claude-code"), "warn")

    def test_no_session_min_means_no_claude_code_check(self):
        rc, data = self.doctor(env=self.claude_stub("0.0.1"))
        self.assertEqual(self.checks(data, "claude-code"), [])

    def test_newer_in_marketplace_warns(self):
        self.market_version("99.1.0")
        rc, data = self.doctor()
        c = self.checks(data, "version")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("99.1.0", c["text"])

    def test_newer_install_for_this_project_says_restart(self):
        # issue 60: an update landed while the session runs the old copy
        self.registry[0]["version"] = "99.2.0"
        self.write_registry()
        _, data = self.doctor()
        c = self.checks(data, "restart")
        self.assertEqual(len(c), 1, data)
        self.assertEqual(c[0]["status"], "warn")
        self.assertIn("99.2.0", c[0]["text"])
        self.assertIn(VERSION, c[0]["text"])
        self.assertIn("Reload Window", c[0]["fix"])
        self.assertIn("restart Claude Code", c[0]["fix"])

    def test_newer_install_of_another_project_says_nothing(self):
        self.registry.append({"scope": "project", "projectPath": self.home, "version": "99.3.0"})
        self.write_registry()
        _, data = self.doctor()
        self.assertEqual(self.checks(data, "restart"), [])

    def test_several_cached_versions_give_the_version_proof_line(self):
        os.makedirs(os.path.join(self.plugins, "cache", MKT, "harness", "0.0.1"))
        _, data = self.doctor()
        c = self.checks(data, "cache")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("sort -V | tail -1", c["fix"])
        self.assertIn("cache/%s/harness" % MKT, c["fix"])


class RegistryTests(DoctorBase):
    def test_not_installed_here_fails(self):
        self.registry = [{"scope": "project", "projectPath": self.home, "version": VERSION}]
        self.write_registry()
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        self.assertEqual(self.status(data, "registered"), "fail")

    def test_user_scope_counts(self):
        self.registry = [{"scope": "user", "version": VERSION}]
        self.write_registry()
        _, data = self.doctor()
        self.assertEqual(self.status(data, "registered"), "ok")

    def test_stale_entries_warn(self):
        self.registry.append({"scope": "project", "projectPath": os.path.join(self.base, "gone-worktree")})
        self.write_registry()
        rc, data = self.doctor()
        self.assertEqual(rc, 0)
        self.assertEqual(self.status(data, "stale"), "warn")

    def test_stale_entry_fix_keeps_the_shared_data_folder(self):
        gone = os.path.join(self.base, "gone worktree")
        self.registry.append({"scope": "project", "projectPath": gone})
        self.write_registry()
        _, data = self.doctor()
        c = self.checks(data, "stale")[0]
        self.assertIn("claude plugin uninstall harness@%s --scope project --keep-data" % MKT, c["fix"])
        self.assertIn("mkdir -p '%s'" % gone, c["fix"])              # quoted: the path has a space
        self.assertIn("installed_plugins.json", c["fix"])            # or edit the entry by hand
        # an uninstall without --keep-data would wipe consent and stats for every project
        for part in c["fix"].split("uninstall")[1:]:
            self.assertIn("--keep-data", part.split(";")[0].split("`")[0])

    def test_missing_registry_fails(self):
        os.remove(os.path.join(self.plugins, "installed_plugins.json"))
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        self.assertEqual(self.status(data, "registered"), "fail")

    def test_worktree_with_main_checkout_entry_only_warns(self):
        write(self.root, "README.md", "x\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "init")
        wt = os.path.join(self.base, "wt")
        git(self.root, "worktree", "add", "-q", wt)
        _, data = self.doctor(cwd=wt)
        self.assertEqual(self.status(data, "registered"), "warn")

    def test_disabled_locally_beats_project_enable(self):
        write(self.root, ".claude/settings.local.json", {"enabledPlugins": {"harness@%s" % MKT: False}})
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        c = self.checks(data, "enabled")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn("settings.local.json", c["text"])

    def test_not_listed_in_enabled_plugins_warns(self):
        write(self.root, ".claude/settings.json", {})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "enabled"), "warn")


class HookAndSwitchTests(DoctorBase):
    def test_repo_copy_of_plugin_hooks_fails(self):
        write(self.root, ".claude/settings.json", {
            "enabledPlugins": {"harness@%s" % MKT: True},
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": 'python3 "$CLAUDE_PROJECT_DIR/.claude/hooks/guard-bash.py"'}]}]}})
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        c = self.checks(data, "double-hooks")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn("guard-bash.py", c["text"])

    def test_other_repo_hooks_are_fine(self):
        write(self.root, ".claude/settings.json", {
            "enabledPlugins": {"harness@%s" % MKT: True},
            "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "scripts/notify.sh"}]}]}})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "double-hooks"), "ok")

    def test_safety_switch_off_names_the_file(self):
        write(self.root, ".claude/switches.local.json", {"hard_stops": "off", "completion_gate": "off"})
        write(self.root, ".claude/switches.json", {"egress_guard": "off"})
        rc, data = self.doctor()
        self.assertEqual(rc, 0)
        texts = [c["text"] for c in self.checks(data, "switches")]
        self.assertTrue(any("hard_stops" in t and "switches.local.json" in t for t in texts), texts)
        self.assertTrue(any("egress_guard" in t and "team file" in t for t in texts), texts)
        self.assertFalse(any("completion_gate" in t for t in texts), texts)

    def test_local_switch_overrides_team_off(self):
        write(self.root, ".claude/switches.json", {"hard_stops": "off"})
        write(self.root, ".claude/switches.local.json", {"hard_stops": "on"})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "switches"), "ok")

    def test_worktree_reads_main_checkout_local_switches(self):
        write(self.root, "README.md", "x\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "init")
        wt = os.path.join(self.base, "wt")
        git(self.root, "worktree", "add", "-q", wt)
        write(self.root, ".claude/switches.local.json", {"self_protect": "off"})
        _, data = self.doctor(cwd=wt)
        texts = [c["text"] for c in self.checks(data, "switches")]
        self.assertTrue(any("self_protect" in t and "main checkout" in t for t in texts), texts)

    def test_broken_switch_file_warns(self):
        write(self.root, ".claude/switches.json", "{not json")
        _, data = self.doctor()
        self.assertEqual(self.status(data, "switches"), "warn")

    def test_guard_profile_error_fails(self):
        write(self.root, ".claude/harness-profile.json", {"guards": {"hardStops": "nope"}})
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        self.assertEqual(self.status(data, "profile"), "fail")

    def test_guard_bash_deciding_on_plain_echo_fails(self):
        write(self.root, ".claude/harness-profile.json", {"guards": {"hardStops": [
            {"id": "every-echo", "pattern": "^echo\\b", "decision": "ask", "reason": "test stop on echo"}]}})
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        c = self.checks(data, "guard-bash")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn("says ask", c["text"])

    def test_broken_hook_scripts_fail(self):
        copy = os.path.join(self.base, "plugin")
        shutil.copytree(PLUGIN, copy, ignore=shutil.ignore_patterns("tests", "evals", "__pycache__", "docs"))
        with open(os.path.join(copy, "hooks", "egress-guard.py"), "a", encoding="utf-8") as fh:
            fh.write("\nimport harness_doctor_missing_module\n")
        os.remove(os.path.join(copy, "hooks", "subagent-stop.py"))
        proc = subprocess.run([sys.executable, os.path.join(copy, "bin", "harness-doctor"), "--json", "--offline",
                               "--budget", "15", "--root", self.root], capture_output=True, text=True,
                              cwd=self.root, env=self.env, timeout=60)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(self.status(data, "hooks"), "fail")
        self.assertIn("subagent-stop.py", self.checks(data, "hooks")[0]["text"])
        c = self.checks(data, "hook-import")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn("egress-guard.py (ModuleNotFoundError)", c["text"])

    def test_other_profile_error_warns(self):
        write(self.root, ".claude/harness-profile.json", {"ticketPrefix": 5})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "profile"), "warn")

    def test_no_profile_warns(self):
        os.remove(os.path.join(self.root, ".claude", "harness-profile.json"))
        _, data = self.doctor()
        self.assertEqual(self.status(data, "profile"), "warn")


class GitHubTests(DoctorBase):
    def test_not_logged_in_warns(self):
        rc, data = self.doctor(offline=False, env={"FAKE_GH_RC": "1"})
        self.assertEqual(rc, 0)
        self.assertEqual(self.status(data, "gh-login"), "warn")
        self.assertIn("gh auth login", self.checks(data, "gh-login")[0]["fix"])
        self.assertEqual(self.status(data, "repo-access"), "warn")

    def test_slow_github_is_cut_off(self):
        # No wall-clock assert (it fails on a loaded machine): gh sleeps 120 s, longer than
        # run_tool's 60 s timeout, so a doctor that waited for gh fails the test with
        # TimeoutExpired; one that kept its 2.5 s budget answers "not checked".
        rc, out, err = self.run_tool("--json", "--budget", "2.5", env={"FAKE_GH_SLEEP": "120"})
        data = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertIn("not checked", self.checks(data, "gh-login")[0]["text"])

    def test_sandbox_certificate_error_is_named_not_a_relogin(self):
        # Issue 26: inside the macOS sandbox gh cannot use the system trust service
        err = ("X Failed to log in to github.com account dev-example (keyring)\n"
               "error connecting to api.github.com: tls: failed to verify certificate: x509: OSStatus -26276")
        rc, data = self.doctor(offline=False, env={"FAKE_GH_RC": "1", "FAKE_GH_ERR": err})
        self.assertEqual(rc, 0)
        login = self.checks(data, "gh-login")[0]
        self.assertEqual(login["status"], "warn")
        self.assertIn("sandbox blocks gh's certificate check", login["text"])
        self.assertIn("do not log in again", login["text"])
        for part in ('"gh *"', "sandbox.excludedCommands", "gh auth login --insecure-storage", "gh auth token"):
            self.assertIn(part, login["fix"])
        self.assertNotIn("type `gh auth login`", login["fix"])
        self.assertIn("`gh auth status` typed directly", login["fix"])   # the doctor's own gh stays sandboxed
        access = self.checks(data, "repo-access")[0]
        self.assertIn("sandbox", access["text"])
        self.assertNotIn("no access", access["text"])

    def test_sandbox_keychain_error_is_named_not_a_relogin(self):
        for err in ("X Failed to log in to github.com account dev-example (default)\n"
                    "- The token in default is invalid.",
                    "failed to read token: A Module Directory Service error has occurred."):
            rc, data = self.doctor(offline=False, env={"FAKE_GH_RC": "1", "FAKE_GH_ERR": err})
            login = self.checks(data, "gh-login")[0]
            self.assertEqual(login["status"], "warn")
            self.assertIn("sandbox blocks gh's keychain read", login["text"], err)
            self.assertIn("--insecure-storage", login["fix"])
            self.assertNotIn("type `gh auth login`", login["fix"])

    def test_real_invalid_token_keeps_the_login_advice(self):
        # review of issue 26: the same "token in default is invalid" with a readable token is a dead token
        err = "X Failed to log in to github.com account dev-example (default)\n- The token in default is invalid."
        rc, data = self.doctor(offline=False, env={"FAKE_GH_RC": "1", "FAKE_GH_ERR": err, "FAKE_GH_TOKEN_OK": "1"})
        login = self.checks(data, "gh-login")[0]
        self.assertNotIn("sandbox", login["text"])
        self.assertIn("gh auth login", login["fix"])
        self.assertNotIn("gho_faketoken", json.dumps(data))

    def test_plain_logged_out_error_keeps_the_login_advice(self):
        _, data = self.doctor(offline=False, env={
            "FAKE_GH_RC": "1", "FAKE_GH_ERR": "You are not logged into any GitHub hosts. To log in, run: gh auth login"})
        login = self.checks(data, "gh-login")[0]
        self.assertNotIn("sandbox", login["text"])
        self.assertIn("gh auth login", login["fix"])

    def test_no_gh_setup_git_warns(self):
        write(self.base, "gitconfig", "")
        _, data = self.doctor()
        self.assertEqual(self.status(data, "setup-git"), "warn")
        self.assertIn("gh auth setup-git", self.checks(data, "setup-git")[0]["fix"])


class WorktreeWritableTests(DoctorBase):
    """Issue 29: a sandbox denyWrite on ./.claude blocks every agent worktree (.claude/worktrees)."""

    def sandbox_settings(self, deny, rel=".claude/settings.json"):
        write(self.root, rel, {"enabledPlugins": {"harness@%s" % MKT: True},
                               "sandbox": {"filesystem": {"denyWrite": deny}}})

    def test_bare_dot_claude_fails_with_the_narrow_list(self):
        self.sandbox_settings(["./.claude", "./secrets"])
        rc, data = self.doctor()
        self.assertEqual(rc, 1)
        c = self.checks(data, "worktree-writable")[0]
        self.assertEqual(c["status"], "fail")
        self.assertIn(".claude/settings.json", c["text"])
        self.assertIn("./.claude", c["text"])
        self.assertNotIn("./secrets", c["text"])
        for part in ("./.claude/settings.json", "./.claude/switches.local.json", "./.claude/skills",
                     "./.claude/rules", "./.claude/agents", "./.claude/hooks", "./.claude/harness-profile.json",
                     "./.claude/harness-facts.md"):
            self.assertIn('"%s"' % part, c["fix"])
        self.assertNotIn('"./.claude"]', c["fix"])

    def test_any_parent_of_the_worktrees_folder_fails(self):
        for deny in ([".claude/"], ["."], ["./.claude/**"], [self.root], [self.base], [".claude/worktrees"]):
            self.sandbox_settings(deny, rel=".claude/settings.local.json")
            _, data = self.doctor()
            self.assertEqual(self.status(data, "worktree-writable"), "fail", deny)

    def test_narrow_list_is_fine(self):
        self.sandbox_settings(["./.claude/settings.json", "./.claude/skills", "./.claude/hooks", "./src/generated",
                               "~/.ssh"])
        _, data = self.doctor()
        self.assertEqual(self.status(data, "worktree-writable"), "ok")


class AskRulesTests(DoctorBase):
    """Issue 73: a project permissions.ask rule on git commit / push / gh pr create always prompts."""

    def ask(self, rules, rel=".claude/settings.json"):
        write(self.root, rel, {"enabledPlugins": {"harness@%s" % MKT: True}, "permissions": {"ask": rules}})

    def test_routine_ask_rules_warn_with_the_fix(self):
        self.ask(["Bash(git commit:*)", "Bash(git push:*)", "Bash(gh pr create:*)", "Bash(rm -rf:*)"])
        rc, data = self.doctor()
        cs = self.checks(data, "ask-rules")
        self.assertEqual(len(cs), 1)
        self.assertEqual(cs[0]["status"], "warn")
        for part in ("git commit", "git push", "gh pr create"):
            self.assertIn(part, cs[0]["text"])
        self.assertNotIn("rm -rf", cs[0]["text"])
        self.assertIn("remove", cs[0]["fix"])
        self.assertIn("permissions.ask", cs[0]["fix"])
        self.assertIn("main/production", cs[0]["fix"])

    def test_local_project_settings_count_too(self):
        self.ask(["Bash(git push *)"], rel=".claude/settings.local.json")
        _, data = self.doctor()
        self.assertEqual(self.status(data, "ask-rules"), "warn")
        self.assertIn(".claude/settings.local.json", self.checks(data, "ask-rules")[0]["text"])

    def test_protected_branch_and_force_push_asks_are_fine(self):
        self.ask(["Bash(git push origin main:*)", "Bash(git push --force:*)", "Bash(git push * production)",
                  "Bash(git push -f:*)", "Bash(git push origin master)", "Bash(git status:*)"])
        _, data = self.doctor()
        self.assertEqual(self.status(data, "ask-rules"), "ok")

    def test_no_ask_rules_is_ok(self):
        _, data = self.doctor()
        self.assertEqual(self.status(data, "ask-rules"), "ok")

    def test_protected_names_are_whole_refs_and_force_flags_are_case_sensitive(self):
        """0.3.2 code review 6: `main` inside a feature branch name, or `-F` (a commit message
        file), is not a protected push; a protected branch is one whole ref, in any case."""
        for rule in ("Bash(git push origin feat/main-ui:*)", "Bash(git push origin prod-tools *)",
                     "Bash(git commit -F msg.txt:*)", "Bash(git push origin mainline:*)"):
            self.ask([rule])
            _, data = self.doctor()
            self.assertEqual(self.status(data, "ask-rules"), "warn", rule)
        self.ask(["Bash(git push origin MAIN:*)", "Bash(git push origin refs/heads/main)",
                  "Bash(git push origin release/1.2:*)", "Bash(git push origin HEAD:production)",
                  "Bash(git push --force-with-lease:*)", "Bash(git push origin +feat/x)",
                  "Bash(git push origin --delete feat/x)"])
        _, data = self.doctor()
        self.assertEqual(self.status(data, "ask-rules"), "ok")


class GitHookTests(DoctorBase):
    """Issue 35: a repo git hook that runs a command the project blocks fails every commit."""

    def settings(self, deny=None, sandbox=None):
        data = {"enabledPlugins": {"harness@%s" % MKT: True}}
        if deny is not None:
            data["permissions"] = {"deny": deny}
        if sandbox is not None:
            data["sandbox"] = sandbox
        write(self.root, ".claude/settings.json", data)

    def test_husky_hook_running_a_denied_command_warns_with_the_no_verify_rule(self):
        write(self.root, ".husky/pre-commit", "npx lint-staged\n")
        write(self.root, ".husky/_/pre-commit", '. "$(dirname "$0")/h"\n')
        self.settings(deny=["Bash(npx *)", "Bash(rm -rf *)"])
        rc, data = self.doctor()
        self.assertEqual(rc, 0)
        c = self.checks(data, "git-hooks")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn(".husky/pre-commit", c["text"])
        self.assertIn("npx", c["text"])
        self.assertIn("Bash(npx *)", c["text"])
        self.assertNotIn("sandbox", c["text"])
        self.assertIn("--no-verify", c["fix"])
        self.assertIn("ticket", c["fix"])
        self.assertIn("verify", c["fix"])

    def test_git_hooks_folder_and_legacy_prefix_rule(self):
        hook = write(self.root, os.path.join(".git", "hooks", "pre-push"),
                     "#!/bin/sh\nset -e\nFOO=1 npm test && echo ok\n")
        os.chmod(hook, 0o755)
        sample = write(self.root, os.path.join(".git", "hooks", "pre-commit.sample"), "#!/bin/sh\nyarn lint\n")
        os.chmod(sample, 0o755)
        self.settings(deny=["Bash(npm:*)", "Bash(yarn:*)"])
        _, data = self.doctor()
        c = self.checks(data, "git-hooks")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("pre-push", c["text"])
        self.assertIn("npm", c["text"])
        self.assertNotIn("yarn", c["text"])            # a .sample hook never runs

    def test_sandbox_blocks_package_manager_cache(self):
        write(self.root, ".husky/pre-commit", "# lint\nnpx lint-staged\n")
        self.settings(sandbox={"enabled": True})
        _, data = self.doctor()
        c = self.checks(data, "git-hooks")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("sandbox", c["text"])
        self.assertIn("~/.npm", c["text"])

    def test_sandbox_excluded_git_commit_runs_hooks_outside_it(self):
        write(self.root, ".husky/pre-commit", "npx lint-staged\n")
        self.settings(sandbox={"enabled": True, "excludedCommands": ["git commit *"]})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "git-hooks"), "ok")

    def test_hooks_path_setting_is_followed(self):
        hook = write(self.root, "tools/hooks/pre-commit", "#!/bin/sh\npnpm lint\n")
        os.chmod(hook, 0o755)
        git(self.root, "config", "core.hooksPath", "tools/hooks")
        self.settings(deny=["Bash(pnpm *)"])
        _, data = self.doctor()
        c = self.checks(data, "git-hooks")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("tools/hooks/pre-commit", c["text"])

    def test_allowed_hook_commands_are_fine(self):
        write(self.root, ".husky/pre-commit", "scripts/verify --staged\n")
        self.settings(deny=["Bash(npx *)"], sandbox={"enabled": True})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "git-hooks"), "ok")


class DependencyDirsTests(DoctorBase):
    """Issue 66: a worktree without node_modules."""

    def test_missing_node_modules_warns_with_the_fix_and_present_is_ok(self):
        _, data = self.doctor()
        self.assertEqual(self.checks(data, "dependency-dirs"), [])       # no package.json: no line
        write(self.root, "package.json", "{}\n")
        _, data = self.doctor()
        c = self.checks(data, "dependency-dirs")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("node_modules missing", c["text"])
        self.assertIn("npm install", c["fix"])
        os.makedirs(os.path.join(self.root, "node_modules"))
        _, data = self.doctor()
        self.assertEqual(self.status(data, "dependency-dirs"), "ok")


class DockerTests(DoctorBase):
    """Issue 43: running check containers a stopped verify run left behind."""

    def setUp(self):
        super().setUp()
        p = write(self.fakebin, "docker", FAKE_DOCKER)
        os.chmod(p, 0o755)
        self.log = os.path.join(self.base, "docker.log")
        write(self.root, "Dockerfile", "FROM scratch\n")
        write(self.root, ".claude/harness-profile.json",
              {"project": "demo", "verify": {"containerPrefix": "demo-check-"}})

    def calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as fh:
            return fh.read().splitlines()

    def test_running_check_containers_print_the_stop_line_and_are_never_stopped(self):
        rc, data = self.doctor(env={"FAKE_DOCKER_LOG": self.log,
                                    "FAKE_DOCKER_OUT": "demo-check-lint\tUp 2 hours\ndemo-check-unit\tUp 3 hours"})
        self.assertEqual(rc, 0)
        c = self.checks(data, "docker")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("demo-check-lint", c["text"])
        self.assertIn("docker stop demo-check-lint demo-check-unit", c["fix"])
        self.assertTrue(self.calls())
        self.assertTrue(all(line.startswith("ps ") for line in self.calls()), self.calls())
        self.assertIn("name=^demo-check-", self.calls()[0])

    def test_no_running_containers_is_ok(self):
        _, data = self.doctor(env={"FAKE_DOCKER_LOG": self.log})
        self.assertEqual(self.status(data, "docker"), "ok")

    def test_sandbox_blocked_socket_gives_the_owner_lines(self):
        err = ("permission denied while trying to connect to the Docker daemon socket at "
               "unix:///var/run/docker.sock: dial unix /var/run/docker.sock: connect: operation not permitted")
        rc, data = self.doctor(env={"FAKE_DOCKER_RC": "1", "FAKE_DOCKER_ERR": err})
        self.assertEqual(rc, 0)
        c = self.checks(data, "docker")[0]
        self.assertNotEqual(c["status"], "fail")
        self.assertIn("not checked", c["text"])
        self.assertIn("sandbox", c["text"])
        self.assertIn('docker ps --filter "name=^demo-check-"', c["text"] + c["fix"])
        self.assertIn("docker stop", c["text"] + c["fix"])

    def test_daemon_not_running(self):
        err = "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"
        _, data = self.doctor(env={"FAKE_DOCKER_RC": "1", "FAKE_DOCKER_ERR": err})
        c = self.checks(data, "docker")[0]
        self.assertNotEqual(c["status"], "fail")
        self.assertIn("daemon", c["text"])

    def test_docker_not_installed(self):
        os.remove(os.path.join(self.fakebin, "docker"))
        path = os.pathsep.join([self.fakebin, os.path.dirname(shutil.which("git")),
                                os.path.dirname(sys.executable)])
        if shutil.which("docker", path=path):
            self.skipTest("docker sits next to git or python here")
        _, data = self.doctor(env={"PATH": path})
        c = self.checks(data, "docker")[0]
        self.assertNotEqual(c["status"], "fail")
        self.assertIn("not checked", c["text"])

    def test_prefix_defaults_to_the_project_name(self):
        write(self.root, ".claude/harness-profile.json", {"project": "demo"})
        self.doctor(env={"FAKE_DOCKER_LOG": self.log})
        self.assertIn("name=^demo", self.calls()[0])

    def test_no_docker_files_no_check(self):
        os.remove(os.path.join(self.root, "Dockerfile"))
        write(self.root, ".claude/harness-profile.json", {"project": "demo"})
        _, data = self.doctor(env={"FAKE_DOCKER_LOG": self.log})
        self.assertEqual(self.checks(data, "docker"), [])
        self.assertEqual(self.calls(), [])


class WorktreeSummaryTests(DoctorBase):
    def test_removable_worktrees_give_the_prune_command(self):
        write(self.root, "README.md", "x\n")
        write(self.root, ".gitignore", ".claude/worktrees/\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "init")
        done = os.path.join(self.root, ".claude", "worktrees", "done")
        git(self.root, "worktree", "add", "-q", "-b", "feat/done", done)
        wip = os.path.join(self.root, ".claude", "worktrees", "wip")
        git(self.root, "worktree", "add", "-q", "-b", "feat/wip", wip)
        write(wip, "draft.txt", "x\n")
        _, data = self.doctor()
        c = self.checks(data, "worktrees")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("3 checkout", c["text"])
        self.assertIn("1 can be removed", c["text"])
        self.assertIn("1 with uncommitted", c["text"])
        self.assertIn("harness-worktrees prune", c["fix"])
        self.assertTrue(os.path.isdir(done))   # read-only


class WorktreeFolderTests(DoctorBase):
    """The sibling ../<repo>-wt folder and permissions.additionalDirectories (harness-setup offers it)."""

    def test_no_folder_no_line(self):
        _, data = self.doctor()
        self.assertEqual(self.checks(data, "worktree-folder"), [])

    def test_folder_not_listed_warns_with_the_setup_fix(self):
        os.makedirs(self.root + "-wt")
        _, data = self.doctor()
        c = self.checks(data, "worktree-folder")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("../proj-wt", c["text"])
        self.assertIn("permission prompt", c["text"])
        self.assertIn("--write --accept-allow", c["fix"])

    def test_folder_listed_in_user_settings_is_ok(self):
        os.makedirs(self.root + "-wt")
        write(self.home, ".claude/settings.json", {"statusLine": {"type": "command", "command": self.shim},
                                                   "permissions": {"additionalDirectories": [self.root + "-wt"]}})
        _, data = self.doctor()
        c = self.checks(data, "worktree-folder")[0]
        self.assertEqual(c["status"], "ok")
        self.assertIn("~/.claude/settings.json", c["text"])

    def test_from_a_linked_worktree_the_main_repo_folder_counts(self):
        write(self.root, "README.md", "x\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "init")
        wt = os.path.join(self.root + "-wt", "feat")
        git(self.root, "worktree", "add", "-q", "-b", "feat/x", wt)
        write(wt, ".claude/harness-profile.json", {"project": "demo"})
        _, data = self.doctor(cwd=wt)
        c = self.checks(data, "worktree-folder")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("../proj-wt", c["text"])


class LocalStateTests(DoctorBase):
    def test_recent_crashes_counted(self):
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write(self.data, "errors.jsonl", "\n".join([
            json.dumps({"at": now, "component": "guard-bash", "error": "KeyError"}),
            json.dumps({"at": "2001-01-01T00:00:00Z", "component": "guard-files", "error": "OSError"}),
            "not json"]) + "\n")
        _, data = self.doctor()
        c = self.checks(data, "crashes")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("1 harness crash", c["text"])
        self.assertIn("guard-bash x1", c["text"])

    def test_statusline_missing_and_own_command(self):
        write(self.home, ".claude/settings.json", {})
        _, data = self.doctor()
        self.assertEqual(self.status(data, "statusline"), "warn")
        canary = "CANARY_" + secrets.token_hex(8)
        write(self.root, ".claude/settings.local.json",
              {"statusLine": {"type": "command", "command": "my-line --token %s" % canary}})
        rc, out, _ = self.run_tool("--json", "--offline")
        self.assertNotIn(canary, out)
        self.assertEqual(self.status(json.loads(out), "statusline"), "ok")

    def test_shim_missing_warns(self):
        os.remove(self.shim)
        _, data = self.doctor()
        self.assertEqual(self.status(data, "statusline"), "warn")

    def test_model_env_overrides_warn_without_values(self):
        canary = "CANARY_" + secrets.token_hex(8)
        write(self.home, ".claude/settings.json", {
            "statusLine": {"type": "command", "command": self.shim},
            "env": {"CLAUDE_CODE_SUBAGENT_MODEL": canary}})
        rc, out, _ = self.run_tool("--json", "--offline",
                                   env={"ANTHROPIC_BASE_URL": "https://%s.example.invalid" % canary})
        self.assertNotIn(canary, out)
        data = json.loads(out)
        texts = " ".join(c["text"] for c in self.checks(data, "model-env"))
        self.assertIn("ANTHROPIC_BASE_URL is set", texts)
        self.assertIn("proxy", texts)
        self.assertIn("CLAUDE_CODE_SUBAGENT_MODEL is set (~/.claude/settings.json)", texts)
        self.assertEqual(self.status(data, "model-env"), "warn")

    def test_worktreeinclude_lists_env_file(self):
        write(self.root, ".env.local", "A=1\n")
        _, data = self.doctor()
        self.assertEqual(self.status(data, "worktree-env"), "warn")
        write(self.root, ".worktreeinclude", "\n".join(["# copied into new worktrees", ".env.local", ""]))
        _, data = self.doctor()
        self.assertEqual(self.status(data, "worktree-env"), "ok")

    def test_profile_env_file_name_is_used(self):
        write(self.root, ".claude/harness-profile.json", {"envFiles": {"local": ".env.dev"}})
        write(self.root, ".env.dev", "A=1\n")
        write(self.root, ".worktreeinclude", ".env.local\n")
        _, data = self.doctor()
        c = self.checks(data, "worktree-env")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn(".env.dev", c["fix"])

    def test_also_env_files_are_checked_too(self):
        write(self.root, ".claude/harness-profile.json", {"envFiles": {"also": [".env"]}})
        write(self.root, ".env.local", "A=1\n")
        write(self.root, ".env", "B=1\n")
        write(self.root, ".worktreeinclude", ".env.local\n")
        _, data = self.doctor()
        c = self.checks(data, "worktree-env")[0]
        self.assertEqual(c["status"], "warn")
        self.assertIn("`.env`", c["fix"])
        self.assertNotIn(".env.local", c["text"])
        write(self.root, ".worktreeinclude", ".env.local\n.env\n")
        _, data = self.doctor()
        self.assertEqual(self.status(data, "worktree-env"), "ok")

    def test_stats_switch_off(self):
        write(self.root, ".claude/switches.json", {"stats": "off"})
        _, data = self.doctor()
        self.assertIn("stats switch is off", self.checks(data, "stats")[0]["text"])

    def test_layout_problems_warn(self):
        _, data = self.doctor()
        self.assertEqual(self.status(data, "layout"), "warn")
        self.assertIn("harness-init --write", self.checks(data, "layout")[0]["fix"])


if __name__ == "__main__":
    unittest.main()
