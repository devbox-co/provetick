"""docs-lint brain baseline (C-25) and the legacy decision file name pattern (C-26).

- `brain.baselineFile` (a JSON file inside the project) lists known ERROR findings by check, file
  and message (no line numbers, so an edit above a finding does not make it new), with a count.
  `docs-lint brain --update-baseline` writes it; with it, docs-lint brain exits 1 only on findings that are
  not in it. `--update-baseline --check X` replaces only X's entries.
- `brain.decisionNamePattern` (a regex with one number group, matched at the start of the file
  name) replaces the built-in `^(\\d{4})-` for legacy decision files up to `legacyMaxDecision`.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_brain_baseline.py' -v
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
BIN = os.path.join(PLUGIN, "bin")
TEMPLATES = os.path.join(PLUGIN, "templates")
TODAY = "2026-12-04"
HAVE_GIT = shutil.which("git") is not None
BASELINE = "docs/brain-lint-baseline.json"
PROFILE = {"project": "example-app", "mainBranches": ["main"],
           "paths": {"lessons": "docs/brain/lessons", "systemTruth": "docs/PROJECT_STATE.md"}}


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


@unittest.skipUnless(HAVE_GIT, "git is required")
class Base(unittest.TestCase):
    brain = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = os.path.realpath(self.tmp.name)
        self.root = os.path.join(base, "repo")
        home = os.path.join(base, "home")
        os.makedirs(home)
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("CLAUDE_PROJECT_DIR", "HARNESS_PROFILE_OVERLAY", "BRAIN_LINT_EXTRA")}
        self.env.update({"CLAUDE_PROJECT_DIR": self.root, "HOME": home,
                         "CLAUDE_PLUGIN_DATA": os.path.join(base, "data"), "HARNESS_SWITCHES": "defaults",
                         "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                         "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})
        shutil.copytree(TEMPLATES, self.root)
        write(self.root, ".gitignore", ".harness/\n.claude/switches.local.json\n")
        self.set_brain(self.brain)
        subprocess.run(["git", "-C", self.root, "init", "-q", "-b", "main"], env=self.env, check=True)
        subprocess.run(["git", "-C", self.root, "add", "-A"], env=self.env, check=True)
        subprocess.run(["git", "-C", self.root, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"],
                       env=self.env, check=True)

    def set_brain(self, brain):
        prof = dict(PROFILE)
        if brain:
            prof["brain"] = brain
        write(self.root, ".claude/harness-profile.json", json.dumps(prof, indent=2))

    def lint(self, *args):
        p = subprocess.run([sys.executable, os.path.join(BIN, "docs-lint"), "brain", "--today", TODAY] + list(args),
                           cwd=self.root, env=self.env, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout, p.stderr

    def lint_json(self, *args):
        rc, out, err = self.lint("--json", *args)
        self.assertIn(rc, (0, 1), out + err)
        return rc, json.loads(out)

    def errors(self, data, check=None):
        return [f for f in data["findings"] if f["severity"] == "ERROR" and (check is None or f["check"] == check)]


class BaselineTests(Base):
    brain = {"baselineFile": BASELINE}

    def legacy(self):
        write(self.root, "docs/old.md", "# Old\n\nSee [gone](gone.md).\n\nAlso [missing](missing.md).\n")
        write(self.root, "docs/decisions/D-0001-pick.md", "# D-0001\n")

    def test_without_a_baseline_legacy_findings_fail(self):
        self.set_brain({})
        self.legacy()
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertNotIn("baseline", data)
        self.assertTrue(all("baseline" not in f for f in data["findings"]))

    def test_update_then_legacy_passes_and_a_new_finding_fails(self):
        self.legacy()
        rc, out, err = self.lint()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("not found", out)                      # configured but not written yet
        rc, out, err = self.lint("--update-baseline")
        self.assertEqual(rc, 0, out + err)
        self.assertIn(BASELINE, out)
        saved = json.loads(read(self.root, BASELINE))
        keys = {(e["check"], e["file"], e["message"]) for e in saved["findings"]}
        self.assertIn(("links", "docs/old.md", "`gone.md` does not resolve (docs/gone.md)"), keys)
        self.assertTrue(all("line" not in e for e in saved["findings"]))
        rc, data = self.lint_json()
        self.assertEqual(rc, 0)
        self.assertEqual(data["baseline"]["new"], 0)
        self.assertGreaterEqual(data["baseline"]["known"], 3)
        self.assertTrue(all(f["baseline"] for f in self.errors(data)))
        rc, out, _ = self.lint()
        self.assertEqual(rc, 0)
        self.assertIn("BASELINE", out)
        write(self.root, "docs/new.md", "# New\n\nSee [nowhere](nowhere.md).\n")
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        new = [f for f in self.errors(data) if not f["baseline"]]
        self.assertEqual([f["file"] for f in new], ["docs/new.md"])
        self.assertEqual(data["baseline"]["new"], 1)

    def test_an_edit_above_a_known_finding_does_not_make_it_new(self):
        self.legacy()
        self.lint("--update-baseline")
        write(self.root, "docs/old.md", "# Old\n\nIntro.\n\nMore intro.\n\nSee [gone](gone.md).\n\n"
                                        "Also [missing](missing.md).\n")
        rc, data = self.lint_json()
        self.assertEqual(rc, 0, data["findings"])

    def test_a_second_identical_finding_is_new(self):
        self.legacy()
        self.lint("--update-baseline")
        write(self.root, "docs/old.md", "# Old\n\nSee [gone](gone.md).\n\nAlso [missing](missing.md).\n\n"
                                        "Again [gone](gone.md).\n")
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertEqual(data["baseline"]["new"], 1)

    def test_fixed_entries_are_reported_and_still_pass(self):
        self.legacy()
        self.lint("--update-baseline")
        os.remove(os.path.join(self.root, "docs/decisions/D-0001-pick.md"))
        rc, out, err = self.lint()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("no longer found", out)

    def test_update_with_check_replaces_only_that_checks_entries(self):
        self.legacy()
        self.lint("--update-baseline")
        before = json.loads(read(self.root, BASELINE))["findings"]
        self.assertTrue(any(e["check"] == "ids" for e in before))
        os.remove(os.path.join(self.root, "docs/old.md"))
        rc, out, err = self.lint("--update-baseline", "--check", "links")
        self.assertEqual(rc, 0, out + err)
        after = json.loads(read(self.root, BASELINE))["findings"]
        self.assertFalse(any(e["check"] == "links" for e in after))
        self.assertEqual([e for e in after if e["check"] == "ids"], [e for e in before if e["check"] == "ids"])

    def test_the_harness_tier_form_uses_the_baseline(self):
        self.legacy()
        self.lint("--update-baseline")
        rc, out, err = self.lint("--check", "required-files", "--check", "ids")
        self.assertEqual(rc, 0, out + err)

    def test_update_without_a_configured_file_is_a_usage_error(self):
        self.set_brain({})
        rc, out, err = self.lint("--update-baseline")
        self.assertEqual(rc, 2)
        self.assertIn("brain.baselineFile", err)

    def test_a_baseline_outside_the_project_is_refused(self):
        self.set_brain({"baselineFile": "../outside.json"})
        self.legacy()
        rc, out, err = self.lint("--update-baseline")
        self.assertEqual(rc, 2)
        self.assertIn("outside", err)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.root), "outside.json")))
        rc, out, err = self.lint()
        self.assertEqual(rc, 2)

    def test_a_broken_baseline_file_is_a_usage_error(self):
        write(self.root, BASELINE, "not json")
        rc, out, err = self.lint()
        self.assertEqual(rc, 2)
        self.assertIn(BASELINE, err)

    def test_update_rewrites_a_broken_baseline_file_only_without_check(self):
        self.legacy()
        write(self.root, BASELINE, "not json")
        rc, out, err = self.lint("--update-baseline", "--check", "links")
        self.assertEqual(rc, 2)
        self.assertIn("without --check", err)
        self.assertEqual(read(self.root, BASELINE), "not json")
        rc, out, err = self.lint("--update-baseline")
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(json.loads(read(self.root, BASELINE))["findings"])
        rc, out, err = self.lint()
        self.assertEqual(rc, 0, out + err)


class DecisionPatternTests(Base):
    def decisions(self, *names):
        for n in names:
            write(self.root, "docs/decisions/" + n, "# %s\n" % n)

    def test_without_a_pattern_letter_prefixed_names_fail(self):
        self.set_brain({"legacyMaxDecision": 2})
        self.decisions("X-0001-a.md", "X-0002-b.md")
        rc, data = self.lint_json("--check", "ids")
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.errors(data, "ids")), 2)

    def test_a_pattern_accepts_the_legacy_files_up_to_the_max(self):
        self.set_brain({"legacyMaxDecision": 2, "decisionNamePattern": r"^X-(\d{4})-"})
        self.decisions("X-0001-a.md", "X-0002-b.md", "20261201-dated.md")
        rc, data = self.lint_json("--check", "ids")
        self.assertEqual(rc, 0, data["findings"])
        self.decisions("X-0003-c.md", "X-0001-again.md", "0004-plain.md")
        rc, data = self.lint_json("--check", "ids")
        msgs = sorted((f["file"].rsplit("/", 1)[1], f["message"]) for f in self.errors(data, "ids"))
        self.assertEqual(len(msgs), 3, msgs)
        self.assertIn("outside the legacy range", dict(msgs)["X-0003-c.md"])
        self.assertIn("duplicate decision number 0001", " ".join(m for _, m in msgs))
        self.assertIn("must be YYYYMMDD-<slug>.md", dict(msgs)["0004-plain.md"])

    def test_a_bad_pattern_is_one_error_naming_the_setting(self):
        for bad in ("(", r"^X-\d{4}-", r"^(X)-(\d{4})-", r"^([A-Z])-"):
            self.set_brain({"legacyMaxDecision": 2, "decisionNamePattern": bad})
            self.decisions("X-0001-a.md")
            rc, out, err = self.lint("--json", "--check", "ids")
            self.assertEqual(rc, 1, bad + out + err)
            data = json.loads(out)
            named = [f for f in self.errors(data, "ids") if "brain.decisionNamePattern" in f["message"]]
            self.assertEqual(len(named), 1, (bad, data["findings"]))


if __name__ == "__main__":
    unittest.main()
