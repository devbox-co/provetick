"""Tests for unknown profile keys (issue #31): a key at the wrong level or misspelled is named, with
the nearest known key, in the session-start banner, by harness-doctor and by harness-check; it never
stops the profile from loading.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_profile_keys.py' -v
No network. Each test uses a temp git repo, a temp HOME and a temp CLAUDE_PLUGIN_DATA.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
sys.path.insert(0, os.path.join(PLUGIN, "lib"))

from harness_lib import profile, profilekeys  # noqa: E402

ISSUE_PROFILE = {"prodHosts": ["db.example.test"]}


class Repo(object):
    def __init__(self, prof):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="harness-keys-"))
        self.root = os.path.join(self.base, "repo")
        self.home = os.path.join(self.base, "home")
        self.data = os.path.join(self.base, "data")
        for d in (self.root, self.home, self.data):
            os.makedirs(d)
        subprocess.run(["git", "init", "-q", self.root], check=True)
        os.makedirs(os.path.join(self.root, ".claude"))
        self.write(prof)

    def write(self, prof):
        with open(os.path.join(self.root, ".claude", "harness-profile.json"), "w") as fh:
            json.dump(prof, fh)
        profile._CACHE.clear()
        profilekeys._CACHE.clear()

    def env(self):
        e = {k: v for k, v in os.environ.items()
             if not k.startswith("HARNESS_") and k not in ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT")}
        e.update(HOME=self.home, CLAUDE_PLUGIN_DATA=self.data, CLAUDE_PROJECT_DIR=self.root,
                 HARNESS_SWITCHES="defaults")
        return e

    def run(self, argv, stdin=""):
        return subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=120,
                              cwd=self.root, env=self.env())

    def cleanup(self):
        shutil.rmtree(self.base, ignore_errors=True)


class Base(unittest.TestCase):
    prof = ISSUE_PROFILE

    def setUp(self):
        self.r = Repo(self.prof)
        self.addCleanup(self.r.cleanup)


class LibraryTests(Base):
    def test_top_level_prod_hosts_names_guards_prod_hosts(self):
        self.assertEqual(profilekeys.unknown(self.r.root), [("prodHosts", "guards.prodHosts")])
        self.assertIn("prodHosts (did you mean guards.prodHosts?)", profilekeys.text(self.r.root))

    def test_unknown_keys_never_stop_loading(self):
        prof = profile.load(self.r.root)
        self.assertEqual(prof["guards"]["prodHosts"], [])        # ignored, as before: a warning only
        self.assertIsNone(profile.errors(self.r.root))
        self.assertIsNone(profile.guard_errors(self.r.root))

    def test_misspelled_and_nested_keys(self):
        self.r.write({"guards": {"prodHost": ["x"], "protectedPaths": [
            {"id": "env", "glob": ".env*", "decision": "deny", "reason": "r", "reads": True}]},
            "verify": {"tiers": {"custom": [{"name": "a", "cmd": ["true"]}]}, "budgetSecond": 5},
            "$schema": "x", "_comment": "free"})
        self.assertEqual(profilekeys.unknown(self.r.root), [
            ("guards.prodHost", "guards.prodHosts"),
            ("guards.protectedPaths[0].reads", "guards.protectedPaths[].read"),
            ("verify.budgetSecond", "verify.budgetSeconds")])

    def test_every_known_key_is_quiet(self):
        self.r.write({"envFiles": {"also": [".env"], "valueScan": True}, "postEdit": [],
                      "session": {"show": ["dirty"]}, "completionGate": {"claims": "done"},
                      "paths": {"glossary": "GLOSSARY.md"}, "brain": {"baselineFile": ""},
                      "tickets": {"requiredCriteria": {}, "legacyGlob": []},
                      "verify": {"baseRef": "", "modeTiers": {}, "baselineDependencyDirs": []},
                      "guards": {"dbHostsAllow": [], "expandPackageScripts": False,
                                 "hardStops": [{"id": "x", "kind": "cli", "program": ["p"], "decision": "ask",
                                                "reason": "r", "switch": "prod_remote"}]}})
        self.assertEqual(profilekeys.unknown(self.r.root), [])
        self.assertEqual(profilekeys.text(self.r.root), "")

    def test_no_profile_and_a_broken_profile_are_quiet(self):
        os.remove(os.path.join(self.r.root, ".claude", "harness-profile.json"))
        profilekeys._CACHE.clear()
        self.assertEqual(profilekeys.unknown(self.r.root), [])
        with open(os.path.join(self.r.root, ".claude", "harness-profile.json"), "w") as fh:
            fh.write("{not json")
        profilekeys._CACHE.clear()
        self.assertEqual(profilekeys.unknown(self.r.root), [])

    def test_unrelated_name_gets_no_guess(self):
        self.r.write({"zzqqxx": 1})
        self.assertEqual(profilekeys.unknown(self.r.root), [("zzqqxx", None)])
        self.assertIn("zzqqxx", profilekeys.text(self.r.root))
        self.assertNotIn("did you mean", profilekeys.text(self.r.root))


class SurfaceTests(Base):
    """The warning appears once in the banner, in harness-doctor and in harness-check."""

    def test_session_start_banner(self):
        p = self.r.run([sys.executable, os.path.join(PLUGIN, "hooks", "session-start.py")],
                       json.dumps({"hook_event_name": "SessionStart", "source": "startup", "cwd": self.r.root}))
        self.assertEqual(p.returncode, 0, p.stderr)
        lines = [l for l in p.stdout.splitlines() if "did you mean guards.prodHosts?" in l]
        self.assertEqual(len(lines), 1, p.stdout)
        self.assertIn("prodHosts", lines[0])

    def test_harness_doctor(self):
        p = self.r.run([os.path.join(PLUGIN, "bin", "harness-doctor"), "--json"])
        data = json.loads(p.stdout)
        checks = [c for c in data["checks"] if c["id"] == "profile"]
        self.assertEqual(len(checks), 1)
        self.assertEqual(checks[0]["status"], "warn")
        self.assertIn("did you mean guards.prodHosts?", checks[0]["text"])

    def test_harness_check(self):
        p = self.r.run([os.path.join(PLUGIN, "bin", "harness-check"), "sizes"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)            # a warning, never a failure
        self.assertIn("did you mean guards.prodHosts?", p.stdout)


class FingerprintExcludeTests(unittest.TestCase):
    """profile.fingerprint_excludes: a paths value that would cover the whole tree or tracked code is
    never left out of the scope fingerprint (fail closed), with a warning the caller can show."""

    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="harness-fpx-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        subprocess.run(["git", "init", "-q", self.root], check=True)
        for rel in ("src/a.ts", "docs/decisions/D-1.md", "docs/work/active/.gitkeep", "docs/evals/results/r.md",
                    "lib/results/run.py"):
            p = os.path.join(self.root, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write("x\n")
        subprocess.run(["git", "-C", self.root, "add", "-A"], check=True)

    def excludes(self, paths, warnings=None):
        return profile.fingerprint_excludes({"paths": paths}, self.root, warnings)

    def test_a_work_folder_of_dot_is_never_an_exclude(self):
        for value in (".", "./"):
            with self.subTest(work=value):
                warns = []
                out = self.excludes({"work": value}, warns)
                self.assertFalse([x for x in out if x in (":(exclude).", ":(exclude)./")], out)
                self.assertTrue(any("paths.work" in w for w in warns), warns)

    def test_a_doc_path_holding_tracked_code_is_never_an_exclude(self):
        warns = []
        out = self.excludes({"work": "docs/work", "decisions": "src", "evals": "lib/cases"}, warns)
        self.assertNotIn(":(exclude)src", out)
        self.assertNotIn(":(exclude)lib/results", out)
        self.assertTrue(any("paths.decisions" in w and "src/a.ts" in w for w in warns), warns)
        self.assertTrue(any("paths.evals" in w for w in warns), warns)

    def test_paperwork_folders_stay_excluded(self):
        warns = []
        out = self.excludes({"work": "docs/work", "decisions": "docs/decisions", "evals": "docs/evals/cases"}, warns)
        for rel in ("docs/work", "docs/decisions", "docs/evals/results", ".claude/settings.local.json"):
            self.assertIn(":(exclude)" + rel, out)
        self.assertEqual(warns, [])


if __name__ == "__main__":
    unittest.main()
