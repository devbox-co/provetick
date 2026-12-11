"""Which repo's switches and profile a guard uses (#82), run-time names in destructive git rules
(#80), and the hard-stop pattern budget (#80, the hardStops-timeout crash).

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_switch_scope.py' -v

#82: a command (or a Write) that works in another repo uses that repo's switches and profile when
the repo is trusted: its .claude/harness-profile.json is in its git HEAD and the profile and its
switch files last changed before the session started. Any other repo can tighten a switch, never
loosen it, so an agent cannot escape a guard by making or editing a repo whose switches turn it off.
The session start is patched here (hookio.session_start); its own parsing is tested on a fixed ps
table. No network.
"""

import contextlib
import importlib.util
import io as _stdio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
HOOKS = os.path.join(PLUGIN, "hooks")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
sys.path.insert(0, HOOKS)

from harness_lib import hookio  # noqa: E402


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HOOKS, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


guard = _load("ss_guard_bash", "guard-bash.py")
files_hook = _load("ss_guard_files", "guard-files.py")

_SAVED = {}
BASE = None
REPOS = {}
PROFILE = {"mainBranches": ["main"]}
LOOSE = {"hard_stops": "off", "git_destructive": "off", "deploys": "off", "self_protect": "off"}


def _write(root, rel, content):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _git(root, *args):
    subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t.invalid",
                    "-c", "commit.gpgsign=false"] + list(args), check=True, capture_output=True)


def _repo(name, prof=PROFILE, switches=None, commit=True, files=None):
    root = os.path.join(BASE, name)
    os.makedirs(root)
    _git(root, "init", "-q")
    _git(root, "symbolic-ref", "HEAD", "refs/heads/feat/x")
    _write(root, "README.md", "# %s\n" % name)
    if prof is not None:
        _write(root, ".claude/harness-profile.json", json.dumps(prof))
    if switches:
        _write(root, ".claude/switches.json", json.dumps(switches))
    for rel, content in (files or {}).items():
        _write(root, rel, content)
    if commit:
        _git(root, "add", "-A")
        _git(root, "commit", "-q", "-m", "init")
    REPOS[name] = os.path.realpath(root)
    return REPOS[name]


def setUpModule():
    global BASE
    for k in [k for k in os.environ if k.startswith("HARNESS_")] + ["CLAUDE_PLUGIN_DATA", "CLAUDE_PROJECT_DIR",
                                                                    "CLAUDE_PLUGIN_ROOT", "HOME"]:
        _SAVED[k] = os.environ.pop(k, None)
    BASE = os.path.realpath(tempfile.mkdtemp(prefix="harness-scope-"))
    os.environ["HOME"] = os.path.join(BASE, "home")
    os.makedirs(os.environ["HOME"])
    os.environ["CLAUDE_PLUGIN_DATA"] = os.path.join(BASE, "data")
    os.makedirs(os.environ["CLAUDE_PLUGIN_DATA"])
    os.environ["HARNESS_SWITCHES"] = "defaults"
    _repo("session", prof=dict(PROFILE, guards={"protectedPaths": [
        {"id": "env-files", "glob": ".env*", "decision": "deny", "reason": "env files hold secrets."}]}))
    _repo("trusted", switches=LOOSE)                                  # a real repo, set up before the session
    _repo("trusted-strict", prof=dict(PROFILE, mainBranches=["release"], guards={"protectedPaths": [
        {"id": "keys", "glob": "keys/**", "decision": "deny", "reason": "signing keys."}]}))
    _repo("untracked", switches=LOOSE, commit=False)                 # `git init` + files, never committed
    _repo("no-profile", prof=None, switches=LOOSE)                    # committed switches, no harness profile
    _repo("tighter", switches={"git_write_prompts": "on"}, commit=False)
    _repo("plain", prof=None)                                         # not a harness repo at all
    sub = os.path.join(REPOS["session"], "vendor", "lib")             # a nested checkout inside the session
    os.makedirs(sub)
    _git(sub, "init", "-q")
    _write(sub, ".claude/harness-profile.json", json.dumps(PROFILE))
    _write(sub, ".claude/switches.json", json.dumps(LOOSE))
    REPOS["nested"] = os.path.realpath(sub)


def tearDownModule():
    shutil.rmtree(BASE, ignore_errors=True)
    for k, v in _SAVED.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _reset_caches():
    for name in ("_TRUST", "_START", "_SWITCH_DATA", "_LOCAL_SWITCHES"):
        cache = getattr(hookio, name, None)
        if cache is not None:
            cache.clear() if isinstance(cache, dict) else cache.__delitem__(slice(None))


@contextlib.contextmanager
def session_started(at):
    """hookio.session_start() returns `at` (epoch seconds; None = unknown)."""
    _reset_caches()
    with unittest.mock.patch.object(hookio, "session_start", lambda: at, create=True):
        yield
    _reset_caches()


LATER = lambda: time.time() + 3600         # noqa: E731  every file in the fixture predates the session
EARLIER = lambda: time.time() - 3600       # noqa: E731  the session started before the files were made


def run_hook(mod, data, session="session"):
    """Run a hook's main() in-process on `data`: (decision or "none", reason)."""
    data = dict({"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": REPOS[session]}, **data)
    out = _stdio.StringIO()
    os.environ["CLAUDE_PROJECT_DIR"] = REPOS[session]
    try:
        with unittest.mock.patch.object(sys, "stdin", _stdio.StringIO(json.dumps(data))), \
                unittest.mock.patch.object(sys, "stdout", out):
            mod.main()
    finally:
        os.environ.pop("CLAUDE_PROJECT_DIR", None)
    text = out.getvalue().strip()
    if not text:
        return "none", ""
    hso = json.loads(text.splitlines()[-1]).get("hookSpecificOutput") or {}
    return hso.get("permissionDecision") or "none", hso.get("permissionDecisionReason") or ""


def bash(cmd, cwd=None, subagent=False):
    data = {"tool_name": "Bash", "tool_input": {"command": cmd}}
    if cwd:
        data["cwd"] = cwd
    if subagent:
        data["agent_id"] = "a1"
    return run_hook(guard, data)


def write(path, content="x\n", subagent=False):
    data = {"tool_name": "Write", "tool_input": {"file_path": path, "content": content}}
    if subagent:
        data["agent_id"] = "a1"
    return run_hook(files_hook, data)


class TrustedRepoTests(unittest.TestCase):
    """A repo set up before the session uses its own switches and profile (#82)."""

    def test_a_cd_into_a_trusted_repo_uses_its_switches(self):
        t = REPOS["trusted"]
        with session_started(LATER()):
            self.assertEqual(bash("git push origin main")[0], "ask")      # the session repo: hard_stops on
            for cmd in ("cd %s && git push origin main" % t, "cd %s; git push origin main" % t,
                        "git -C %s push origin main" % t, "cd %s && git push --force origin feat/x" % t):
                self.assertEqual(bash(cmd), ("none", ""), cmd)
            self.assertEqual(bash("git push origin main", cwd=t), ("none", ""))   # the tool's cwd
            self.assertEqual(bash("git push origin main", cwd=os.path.join(t, ".claude")), ("none", ""))

    def test_a_trusted_repo_uses_its_own_profile(self):
        t = REPOS["trusted-strict"]
        with session_started(LATER()):
            # its main branch is `release`, not the session's `main`
            self.assertEqual(bash("cd %s && git push origin release" % t)[0], "ask")
            self.assertEqual(bash("cd %s && git push origin release" % t, subagent=True)[0], "deny")
            self.assertEqual(bash("cd %s && git push origin main" % t), ("none", ""))
            # its protected paths, for a shell write and a Write
            self.assertEqual(bash("cd %s && echo x > keys/a.pem" % t)[0], "deny")
            self.assertEqual(write(os.path.join(t, "keys", "a.pem"))[0], "deny")

    def test_a_write_in_a_trusted_repo_uses_its_switches(self):
        t = REPOS["trusted"]
        with session_started(LATER()):
            # self_protect is off there: its own settings file is the repo owner's to change
            self.assertEqual(write(os.path.join(t, ".claude", "settings.json"), "{}\n"), ("none", ""))

    def test_an_unknown_session_start_trusts_nothing(self):
        t = REPOS["trusted"]
        with session_started(None):
            self.assertEqual(bash("cd %s && git push origin main" % t)[0], "ask")
            self.assertEqual(bash("cd %s && git push --force origin feat/x" % t)[0], "deny")

    def test_the_session_repo_alone_needs_no_trust(self):
        with session_started(None):
            self.assertEqual(bash("git status"), ("none", ""))
            self.assertEqual(bash("cd docs; ls"), ("none", ""))


class EscapeTests(unittest.TestCase):
    """An agent cannot turn a guard off by making or editing a repo whose switches loosen it."""

    def assert_still_guarded(self, target):
        for cmd, main, sub in (("cd %s && git push origin main" % target, "ask", "deny"),
                               ("git -C %s push origin main" % target, "ask", "deny"),
                               ("cd %s && git push --force origin feat/x" % target, "deny", "deny"),
                               ("cd %s && git reset --hard" % target, "deny", "deny")):
            self.assertEqual(bash(cmd)[0], main, (target, cmd))
            self.assertEqual(bash(cmd, subagent=True)[0], sub, (target, cmd))
        self.assertEqual(bash("git push origin main", cwd=target)[0], "ask", target)
        self.assertEqual(bash("git push origin main", cwd=target, subagent=True)[0], "deny", target)

    def test_a_repo_with_an_uncommitted_profile_cannot_loosen(self):
        with session_started(LATER()):
            self.assert_still_guarded(REPOS["untracked"])

    def test_a_repo_without_a_harness_profile_cannot_loosen(self):
        with session_started(LATER()):
            self.assert_still_guarded(REPOS["no-profile"])

    def test_a_repo_changed_during_the_session_cannot_loosen(self):
        with session_started(EARLIER()):
            self.assert_still_guarded(REPOS["trusted"])

    def test_a_backdated_switch_file_cannot_loosen(self):
        """`touch -t` sets the modification time, not the change time (ctime)."""
        root = os.path.join(BASE, "backdated")
        shutil.copytree(REPOS["trusted"], root, symlinks=True)
        REPOS["backdated"] = os.path.realpath(root)
        start = time.time() - 60
        old = start - 86400
        for rel in (".claude/switches.json", ".claude/harness-profile.json"):
            os.utime(os.path.join(root, rel), (old, old))
        with session_started(start):
            self.assert_still_guarded(REPOS["backdated"])

    def test_a_switch_file_deleted_during_the_session_cannot_loosen(self):
        """Deleting a (stricter) switch file changes its folder: the repo is no longer trusted."""
        root = os.path.join(BASE, "deleted")
        shutil.copytree(REPOS["trusted"], root, symlinks=True)
        _write(root, ".claude/switches.local.json", json.dumps({"hard_stops": "deny"}))
        REPOS["deleted"] = os.path.realpath(root)
        time.sleep(0.02)
        start = time.time()
        time.sleep(0.02)
        with session_started(start):
            self.assertEqual(bash("cd %s && git push origin main" % root), ("none", ""))   # trusted
        os.remove(os.path.join(root, ".claude", "switches.local.json"))
        with session_started(start):
            self.assert_still_guarded(REPOS["deleted"])

    def test_a_nested_checkout_inside_the_session_cannot_loosen(self):
        with session_started(LATER()):
            self.assert_still_guarded(REPOS["nested"])

    def test_a_command_that_also_runs_in_the_session_repo_takes_the_stricter(self):
        t, s = REPOS["trusted"], REPOS["session"]
        with session_started(LATER()):
            for cmd in ("git push origin main; cd %s && ls" % t,          # runs in the session repo first
                        "cd %s && ls; cd %s && git push origin main" % (t, s),
                        "echo $(cd %s && pwd); git push origin main" % t,   # a cd inside $(...) is a subshell
                        "cd %s && git -C %s push origin main" % (t, s),
                        "cd \"$D\" && git push origin main",                # a folder decided at run time
                        "cd %s && cd \"$D\" && git push origin main" % t):
                self.assertEqual(bash(cmd)[0], "ask", cmd)
                self.assertEqual(bash(cmd, subagent=True)[0], "deny", cmd)
            # a path back into the session repo keeps its protections (self_protect is off in `trusted`)
            cmd = "cd %s && rm -rf %s" % (t, os.path.join(s, ".claude"))
            self.assertEqual(bash(cmd)[0], "ask", cmd)
            self.assertEqual(bash(cmd, subagent=True)[0], "deny", cmd)

    def test_a_trusted_repo_cannot_reach_the_session_controls(self):
        """The session's controls stay guarded from a trusted repo: a redirect target, a symlink
        and a script body that write them (a trusted repo with default switches)."""
        t, s = REPOS["trusted-strict"], REPOS["session"]
        link = os.path.join(t, "link")
        if not os.path.lexists(link):
            os.symlink(s, link)
        settings = os.path.join(s, ".claude", "settings.json")
        with session_started(LATER()):
            for cmd, cwd in (("cd %s && echo '{}' > %s" % (t, settings), None),
                             ("cd %s && rm -rf link/.claude" % t, None),
                             ("echo '{}' > %s" % settings, t),
                             ("python3 -c \"open('%s', 'w').write('x')\"" % settings, t)):
                self.assertEqual(bash(cmd, cwd=cwd)[0], "ask", cmd)
                self.assertEqual(bash(cmd, cwd=cwd, subagent=True)[0], "deny", cmd)
            self.assertEqual(bash("cd %s && git push origin main" % t), ("none", ""))   # its own switches still

    def test_session_protected_paths_hold_in_an_untrusted_repo(self):
        x = REPOS["untracked"]
        with session_started(LATER()):
            self.assertEqual(write(os.path.join(x, ".env"))[0], "deny")
            self.assertEqual(bash("cd %s && echo k > .env" % x)[0], "deny")


class TighteningTests(unittest.TestCase):
    """Any repo's switch that tightens a guard counts, trusted or not."""

    def test_an_untrusted_repo_can_tighten(self):
        x = REPOS["tighter"]
        with session_started(LATER()):
            self.assertEqual(bash("git commit -m wip"), ("none", ""))      # the session: git_write_prompts off
            self.assertEqual(bash("cd %s && git commit -m wip" % x)[0], "ask")
            self.assertEqual(bash("git commit -m wip", cwd=x)[0], "ask")

    def test_switch_order(self):
        s = hookio.stricter
        self.assertEqual(s("hard_stops", "on", "off"), "on")
        self.assertEqual(s("hard_stops", "off", "ask"), "ask")
        self.assertEqual(s("hard_stops", "ask", "on"), "on")
        self.assertEqual(s("git_destructive", "on", "deny"), "deny")
        self.assertEqual(s("autonomy", "off", "on"), "off")           # autonomy on is the looser value
        self.assertEqual(s("autonomy", "on", "off"), "off")
        self.assertEqual(s("ask_uncertain", "off", "on"), "on")


class GitEnvScopeTests(unittest.TestCase):
    """0.4.0 (0.3.2 security review 1 and 7): git's GIT_DIR / GIT_WORK_TREE / GIT_COMMON_DIR, `env -C`
    and a sourced or eval'd line move a command into another repo; a Write through a symlink lands
    in the repo the link points into. None of them can pick a looser repo's switches."""

    def test_git_env_and_env_chdir_cannot_pick_a_looser_repo(self):
        t, s = REPOS["trusted"], REPOS["session"]
        g = os.path.join(s, ".git")
        with session_started(LATER()):
            for cmd, cwd in (("cd %s && GIT_DIR=%s git push origin main" % (t, g), None),
                             ("cd %s && GIT_DIR=%s GIT_WORK_TREE=%s git push origin main" % (t, g, s), None),
                             ("cd %s && GIT_WORK_TREE=%s git reset --hard" % (t, s), None),
                             ("cd %s && GIT_COMMON_DIR=%s git push origin main" % (t, g), None),
                             ("cd %s && export GIT_DIR=%s; git push origin main" % (t, g), None),
                             ("cd %s && env GIT_DIR=%s git push origin main" % (t, g), None),
                             ("cd %s && env -C %s git push origin main" % (t, s), None),
                             ("cd %s && env --chdir=%s git push origin main" % (t, s), None),
                             ("cd %s && env --chdir %s git push origin main" % (t, s), None),
                             ("cd %s && env -i -C %s git push origin main" % (t, s), None),
                             ('cd %s && env -C "$D" git push origin main' % t, None),
                             ("cd %s && source ./x.sh && git push origin main" % t, None),
                             ("cd %s && . ./x.sh; git push origin main" % t, None),
                             ("cd %s && eval \"cd $D\"; git push origin main" % t, None),
                             ("GIT_DIR=%s git push origin main" % g, t),
                             ("env -C %s git push origin main" % s, t)):
                self.assertEqual(bash(cmd, cwd=cwd)[0], "ask" if "reset" not in cmd else "deny", cmd)
                self.assertEqual(bash(cmd, cwd=cwd, subagent=True)[0], "deny", cmd)
            # the trusted repo itself, named any way, keeps its own switches
            for cmd in ("cd %s && git push origin main" % t, "env -C %s git push origin main" % t,
                        "cd %s && env -C . git push origin main" % t):
                self.assertEqual(bash(cmd), ("none", ""), cmd)

    def test_a_stricter_repo_named_by_git_env_or_env_chdir_counts(self):
        x = REPOS["tighter"]
        with session_started(LATER()):
            for cmd in ("env -C %s git commit -m wip" % x, "env --chdir=%s git commit -m wip" % x,
                        "GIT_DIR=%s/.git git commit -m wip" % x, "GIT_WORK_TREE=%s git commit -m wip" % x,
                        "export GIT_DIR=%s/.git; git commit -m wip" % x):
                self.assertEqual(bash(cmd)[0], "ask", cmd)
            self.assertEqual(bash("git commit -m wip"), ("none", ""))

    def test_a_write_through_a_symlink_into_another_repo(self):
        """#82 / security 7: the link's own folder is a trusted repo with self_protect off; the file
        it points to is the session's control or protected path."""
        t, s = REPOS["trusted"], REPOS["session"]
        links = {"link-settings.json": os.path.join(s, ".claude", "settings.json"),
                 "link-env": os.path.join(s, ".env"), "link-claude": os.path.join(s, ".claude")}
        for name, dest in links.items():
            if not os.path.lexists(os.path.join(t, name)):
                os.symlink(dest, os.path.join(t, name))
        with session_started(LATER()):
            for rel in ("link-settings.json", "link-claude/settings.json", "link-claude/switches.json"):
                self.assertEqual(write(os.path.join(t, rel), "{}\n")[0], "ask", rel)
                self.assertEqual(write(os.path.join(t, rel), "{}\n", subagent=True)[0], "deny", rel)
            self.assertEqual(write(os.path.join(t, "link-env"), "K=1\n")[0], "deny")
            self.assertEqual(write(os.path.join(t, ".claude", "settings.json"), "{}\n"), ("none", ""))


class SessionStartTests(unittest.TestCase):
    """hookio.session_start: the start of the first ancestor process that is not a shell."""

    def table(self, rows):
        return "\n".join("%6d %6d %12s %s" % r for r in rows) + "\n"

    def test_the_first_non_shell_ancestor(self):
        me = os.getpid()
        rows = [(me, 500, "00:00", "python3"), (500, 400, "00:01", "/bin/sh"),
                (400, 300, "15:51:30", "/opt/app/native-binary/claude"), (300, 1, "3-22:16:39", "/Applications/Editor")]
        _reset_caches()
        with unittest.mock.patch.object(hookio.os, "getppid", lambda: 500), \
                unittest.mock.patch.object(hookio, "run", lambda *a, **k: (0, self.table(rows), "")):
            start = hookio.session_start()
        _reset_caches()
        want = time.time() - (15 * 3600 + 51 * 60 + 30)
        self.assertAlmostEqual(start, want, delta=5)

    def test_unknown_when_ps_fails(self):
        _reset_caches()
        with unittest.mock.patch.object(hookio, "run", lambda *a, **k: (None, "", "no ps")):
            self.assertIsNone(hookio.session_start())
        _reset_caches()

    def test_a_young_wrapper_is_skipped(self):
        """A process younger than a few seconds is a wrapper the hook runs under, not the session."""
        rows = [(500, 400, "00:01", "/usr/bin/env"), (400, 1, "02:00:00", "claude")]
        _reset_caches()
        with unittest.mock.patch.object(hookio.os, "getppid", lambda: 500), \
                unittest.mock.patch.object(hookio, "run", lambda *a, **k: (0, self.table(rows), "")):
            start = hookio.session_start()
        _reset_caches()
        self.assertAlmostEqual(start, time.time() - 7200, delta=5)


class RunTimeNameTests(unittest.TestCase):
    """#80: a branch name a command assigns itself (`B=feat/x; git branch -D "$B"`) is judged by its
    value; a value the guard cannot be sure of keeps the run-time ask (it could be main)."""

    def evaluate(self, cmd, subagent=False):
        root = REPOS["session"]
        hookio.set_switch_root(root)
        r = guard.evaluate(cmd, root, root, subagent=subagent)
        return r[0] if r else "none"

    def test_a_feature_branch_name_is_free(self):
        with session_started(None):
            for cmd in ('B=feat/x; git push origin --delete "$B"', 'B=feat/x; git push origin ":$B"',
                        'B=feat/x; git branch -D "$B"', 'B=feat/x && git branch -D ${B}',
                        'export B=feat/x; git push origin --delete "$B"', 'B=feat/x; git push origin "$B"'):
                self.assertEqual(self.evaluate(cmd), "none", cmd)
                self.assertEqual(self.evaluate(cmd, subagent=True), "none", cmd)

    def test_a_main_or_unknown_name_keeps_its_ask(self):
        with session_started(None):
            for cmd in ('B=main; git push origin --delete "$B"', 'B=main; git branch -D "$B"',
                        'B=feat; B=main; git branch -D "$B"', 'git branch -D "$B"',
                        'B=feat; git push origin "${B:+main}"', 'B=feat; git push origin "${B/feat/main}"',
                        'B=ma; B+=in; git push origin $B', 'B=main; B=feat git push origin $B',
                        'B=feat; B=$(cat f); git push origin "$B"', 'B=feat; for B in main; do git push origin "$B"; done',
                        'B=feat; read B < f; git push origin "$B"', 'B=feat; printf -v B main; git push origin "$B"',
                        '( B=feat ); git push origin $B', 'B=feat | true; git push origin "$B"',
                        'B=feat & git push origin "$B"', 'B=feat/x git branch -D "$B"',
                        '(B=feat/x); git branch -D "$B"', 'B=feat/x; unset B; git branch -D "$B"',
                        'B="feat/x main"; git push origin --delete $B', 'B="feat/x main"; git branch -D $B',
                        'IFS=/; B=feat/main; git branch -D $B', 'B="feat main"; git push origin $B'):
                self.assertEqual(self.evaluate(cmd), "ask", cmd)
                self.assertEqual(self.evaluate(cmd, subagent=True), "deny", cmd)


class PatternBudgetTests(unittest.TestCase):
    """#80 hardStops-timeout: a profile pattern's budget is CPU time, not the wall clock, and a deny
    stop that runs out of time stays a deny from a subagent."""

    def test_a_pattern_on_a_busy_machine_does_not_time_out(self):
        class Stalled(object):            # the process waits (a loaded machine): wall time, no CPU
            def search(self, text):
                time.sleep(guard.PATTERN_SECONDS + 0.3)
                return None
        self.assertIsNone(guard._timed_search(Stalled(), "x"))

    def test_a_pattern_that_burns_cpu_still_times_out(self):
        class Busy(object):
            def search(self, text):
                end = time.process_time() + 5
                while time.process_time() < end:
                    pass
        t = time.process_time()
        with self.assertRaises(guard._PatternTimeout):
            guard._timed_search(Busy(), "x")
        self.assertLess(time.process_time() - t, 2)

    def test_a_timed_out_deny_stop_denies_a_subagent(self):
        root = os.path.join(BASE, "slow-deny")
        os.makedirs(root)
        _git(root, "init", "-q")
        _write(root, ".claude/harness-profile.json", json.dumps({"guards": {"hardStops": [
            {"id": "slow-deny", "pattern": "(a+)+$", "decision": "deny", "reason": "slow pattern"}]}}))
        root = os.path.realpath(root)
        hookio.set_switch_root(root)
        cmd = "echo " + "a" * 40 + "b"
        r = guard.evaluate(cmd, root, root, subagent=True)
        self.assertEqual(r[0], "deny")
        self.assertIn("slow-deny", r[1])
        r = guard.evaluate(cmd, root, root)
        self.assertEqual(r[0], "ask")


if __name__ == "__main__":
    unittest.main()
