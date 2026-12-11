"""The public build: a plugin copy that ships without keys/stats-admin.pub, stats-admin.fingerprint,
report-issue.txt and authors.txt, whose plugin.json "repository" names the public repo.

With the keys absent:
  1. usage-stats sending is off, every place that mentions it says so plainly (harness-report
     status / consent / send, harness-doctor), with no traceback and no network call;
  2. crash issues, `issue`, queued feedback and shared lessons still work, and only after the
     person's consent (or, for `issue`, their --yes), against the plugin.json repo; a consent
     stored for another repo does not carry over.
With the keys present (the team build) the old behaviour stands.

Each class copies plugins/harness once into a temp dir and runs the COPY's bin/ tools, with
HARNESS_TEST_MODE=1, a temp data folder, a fake gh and a fake curl first on PATH, and none of
the test-mode overrides that would hide the copy's keys folder or plugin.json repo
(HARNESS_UPSTREAM_REPO, HARNESS_STATS_KEYS_DIR, HARNESS_STATS_PUBKEY, ...).

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p test_public_build.py
"""

import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
sys.path.insert(0, HERE)
from harness_lib import hookio, stats  # noqa: E402
from test_stats import FAKE_GH, FAKE_CURL  # noqa: E402

KEY_FILES = ("authors.txt", "report-issue.txt", "stats-admin.pub", "stats-admin.fingerprint")
PUBLIC_REPO = "devbox-co/provetick"
TEAM_REPO = "team-owner/team-harness"
OLD_REPO = "old-owner/provetick"
OFF = "off in this build"
HAVE_OPENSSL = shutil.which("openssl") is not None
SCRUB_ENV = ("HARNESS_UPSTREAM_REPO", "HARNESS_STATS_KEYS_DIR", "HARNESS_STATS_PUBKEY",
             "HARNESS_STATS_KEY_FINGERPRINT", "HARNESS_REPORTS_ISSUE", "HARNESS_ADMIN_KEY_PASSPHRASE",
             "GH_TOKEN", "GITHUB_TOKEN", "HARNESS_REPORT_EVERY_DAYS")


def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def copy_plugin(dst, repo):
    """plugins/harness copied to dst without the four key files, plugin.json "repository" = repo."""
    shutil.copytree(PLUGIN, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules"))
    for name in KEY_FILES:
        try:
            os.remove(os.path.join(dst, "keys", name))
        except FileNotFoundError:
            pass
    path = os.path.join(dst, ".claude-plugin", "plugin.json")
    with open(path, encoding="utf-8") as fh:
        meta = json.load(fh)
    meta["repository"] = "https://github.com/%s" % repo
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)


def make_test_key(keys):
    """A 2048-bit test key's public half and pin in keys/, plus report issue 7 and one author."""
    os.makedirs(keys, exist_ok=True)   # the public copy ships no keys/ folder at all
    tmp = tempfile.mkdtemp(prefix="pb-key-")
    try:
        priv = os.path.join(tmp, "k.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", priv], check=True, capture_output=True, timeout=300)
        subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out",
                        os.path.join(keys, "stats-admin.pub")], check=True, capture_output=True, timeout=60)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    with open(os.path.join(keys, "stats-admin.pub"), "rb") as fh:
        fp = stats.pubkey_fingerprint(fh.read())
    with open(os.path.join(keys, "stats-admin.fingerprint"), "w") as fh:
        fh.write(fp + "\n")
    with open(os.path.join(keys, "report-issue.txt"), "w") as fh:
        fh.write("7\n")
    with open(os.path.join(keys, "authors.txt"), "w") as fh:
        fh.write("tester\n")
    return fp


class BuildBase(unittest.TestCase):
    REPO = PUBLIC_REPO

    @classmethod
    def setUpClass(cls):
        cls.ctmp = tempfile.mkdtemp(prefix="pb-plugin-")
        cls.plugin = os.path.join(cls.ctmp, "harness")
        copy_plugin(cls.plugin, cls.REPO)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.ctmp, ignore_errors=True)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pb-test-")
        self.root = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(self.root, ".claude"))
        subprocess.run(["git", "init", "-q", self.root], check=True, capture_output=True)
        self.data = os.path.join(self.tmp, "data")
        self.ghdir = os.path.join(self.tmp, "gh")
        fakebin = os.path.join(self.tmp, "fakebin")
        for d in (self.data, self.ghdir, fakebin, os.path.join(self.tmp, "home")):
            os.makedirs(d, exist_ok=True)
        for name, text in (("gh", FAKE_GH), ("curl", FAKE_CURL)):
            with open(os.path.join(fakebin, name), "w") as fh:
                fh.write(text)
            os.chmod(os.path.join(fakebin, name), 0o755)
        env = {"HOME": os.path.join(self.tmp, "home"), "CLAUDE_PLUGIN_DATA": self.data,
               "CLAUDE_PROJECT_DIR": self.root, "HARNESS_SWITCHES": "defaults",
               "HARNESS_TEST_MODE": "1", "HARNESS_TEST_CONSENT_ANSWER": "{code}",
               "FAKE_GH_DIR": self.ghdir, "PYTHONDONTWRITEBYTECODE": "1",
               "PATH": fakebin + os.pathsep + os.environ.get("PATH", "")}
        self.envp = mock.patch.dict(os.environ, env)
        self.envp.start()
        for name in SCRUB_ENV:
            os.environ.pop(name, None)
        self.saved_root = list(hookio._ROOT_OVERRIDE)
        hookio.set_switch_root(self.root)

    def tearDown(self):
        self.envp.stop()
        hookio._ROOT_OVERRIDE[:] = self.saved_root
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------------ helpers
    def tool(self, name, *args):
        r = subprocess.run([sys.executable, os.path.join(self.plugin, "bin", name)] + list(args),
                           capture_output=True, text=True, env=dict(os.environ), cwd=self.root,
                           timeout=120, stdin=subprocess.DEVNULL)
        self.assertNotIn("Traceback", r.stdout + r.stderr)
        return r

    def calls(self, name="calls.jsonl"):
        p = os.path.join(self.ghdir, name)
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def network(self):
        return self.calls() + self.calls("curl.jsonl")

    def creates(self):
        return [c for c in self.calls() if c[:2] == ["issue", "create"]]

    def comments(self):
        return [c for c in self.calls() if c[:2] == ["issue", "comment"]]

    def consent(self):
        r = self.tool("harness-report", "consent", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def seed_events(self):
        stats.record("ticket_event", event="done", mode="standard")
        stats.record("verify_run", tier="app", result="PASSED", seconds=30)

    def seed_crash(self):
        at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
        with open(os.path.join(self.data, "errors.jsonl"), "w") as fh:
            fh.write(json.dumps({"at": ts(at), "component": "guard-files", "error": "KeyError",
                                 "where": "guard-files.py:12"}) + "\n")

    def queue_feedback(self):
        path = os.path.join(self.tmp, "fb.md")
        with open(path, "w") as fh:
            fh.write("The verify skill could name the failing tier first.\n")
        r = self.tool("harness-report", "feedback", "--kind", "idea", "--title",
                      "Verify could name the failing tier", "--body-file", path, "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)

    def doctor_stats(self):
        r = self.tool("harness-doctor", "--json", "--offline", "--budget", "15", "--root", self.root)
        data = json.loads(r.stdout)
        found = [c for c in data["checks"] if c["id"] == "stats"]
        self.assertEqual(len(found), 1, found)
        return found[0]


class PublicBuildTests(BuildBase):
    """The copy has no keys: stats are off, issues and feedback go to the public repo with consent."""

    def test_the_copy_has_no_key_files(self):
        for name in KEY_FILES:
            self.assertFalse(os.path.exists(os.path.join(self.plugin, "keys", name)), name)

    def test_status_keeps_its_line_and_says_stats_are_off(self):
        r = self.tool("harness-report", "status")
        self.assertEqual(r.returncode, 0)
        # the one stdout line the session banner, doctor and the panel parse stays as it was
        self.assertEqual(r.stdout.strip(), "harness stats: consent no, last sent never, key missing")
        self.assertIn(OFF, r.stderr)
        self.assertEqual(self.network(), [])

    def test_consent_explains_stats_are_off_and_names_the_public_repo(self):
        r = self.tool("harness-report", "consent")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(OFF, r.stdout)
        self.assertIn(PUBLIC_REPO, r.stdout)
        self.assertNotIn("when the key arrives", r.stdout)
        self.assertNotIn("the admin has not published", r.stdout)
        self.assertEqual(self.network(), [])

    def test_consent_yes_records_the_public_repo_and_no_key(self):
        r = self.consent()
        self.assertIn(OFF, r.stdout)
        self.assertNotIn("when the key arrives", r.stdout)
        with open(os.path.join(self.data, "stats", "consent.json")) as fh:
            c = json.load(fh)
        self.assertEqual(c["repo"], PUBLIC_REPO)
        self.assertIsNone(c["key_fingerprint"])
        self.assertEqual(self.network(), [])

    def test_send_and_auto_stay_local_even_with_consent(self):
        self.seed_events()
        self.consent()
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 1)
        self.assertIn(OFF, r.stderr)
        self.assertIn("nothing was encrypted or sent", r.stderr)
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.network(), [])

    def test_doctor_says_stats_are_off(self):
        c = self.doctor_stats()
        self.assertEqual(c["status"], "ok", c)
        self.assertIn(OFF, c["text"])
        self.assertEqual(self.network(), [])

    def test_crash_issue_needs_consent_then_goes_to_the_public_repo(self):
        self.seed_crash()
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.network(), [])        # no consent: nothing
        self.consent()
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        made = self.creates()
        self.assertEqual(len(made), 1, self.calls())
        self.assertEqual(made[0][made[0].index("--repo") + 1], PUBLIC_REPO)
        self.assertIn(stats.BUG_LABEL, made[0])
        self.assertEqual(self.comments(), [])        # never the encrypted report

    def test_queued_feedback_posts_only_after_consent_to_the_public_repo(self):
        self.queue_feedback()
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.network(), [])
        self.consent()
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        made = self.creates()
        self.assertEqual(len(made), 1, self.calls())
        self.assertEqual(made[0][made[0].index("--repo") + 1], PUBLIC_REPO)
        self.assertIn("harness-feedback", made[0])

    def test_consent_for_an_old_repo_does_not_carry_over(self):
        with open(self._stats_file("consent.json"), "w") as fh:
            json.dump({"consented_at": "2026-12-01T00:00:00Z", "plugin_version": "0.4.0",
                       "key_fingerprint": None, "repo": OLD_REPO,
                       "scope": ["stats", "crash", "feedback"], "text_version": 4}, fh)
        r = self.tool("harness-report", "status")
        self.assertIn("consent stale", r.stdout)
        self.seed_crash()
        self.queue_feedback()
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.tool("harness-report", "problems")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.network(), [])

    def _stats_file(self, name):
        os.makedirs(os.path.join(self.data, "stats"), mode=0o700, exist_ok=True)
        return os.path.join(self.data, "stats", name)

    def test_issue_is_a_draft_until_yes_then_goes_to_the_public_repo(self):
        r = self.tool("harness-report", "issue", "--title", "Doctor hangs offline",
                      "--actual", "it waits for the network")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("DRAFT", r.stdout)
        self.assertIn(PUBLIC_REPO, r.stdout)
        self.assertEqual(self.network(), [])
        r = self.tool("harness-report", "issue", "--title", "Doctor hangs offline",
                      "--actual", "it waits for the network", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        made = self.creates()
        self.assertEqual(len(made), 1, self.calls())
        self.assertEqual(made[0][made[0].index("--repo") + 1], PUBLIC_REPO)

    def test_shared_lesson_queues_locally_and_names_the_public_repo(self):
        body = os.path.join(self.tmp, "lesson.md")
        with open(body, "w") as fh:
            fh.write("Merging is not deploying: check the deploy job before saying done.\n")
        r = self.tool("harness-learn", "--root", self.root, "add", "--scope", "shared", "--title",
                      "Merge is not deploy", "--body-file", body, "--date", "2026-12-04")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("harness-report feedback --kind lesson", r.stdout)
        self.assertIn("gh issue create --repo %s " % PUBLIC_REPO, r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.data, "outbox",
                                                    "L-20261204-merge-is-not-deploy.md")))
        self.assertEqual(self.network(), [])


@unittest.skipUnless(HAVE_OPENSSL, "needs openssl for a test key")
class TeamBuildTests(BuildBase):
    """The same copy with a pinned key, report issue and authors list: behaviour as before."""
    REPO = TEAM_REPO

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.fp = make_test_key(os.path.join(cls.plugin, "keys"))

    def test_status_has_no_off_note(self):
        r = self.tool("harness-report", "status")
        self.assertEqual(r.stdout.strip(), "harness stats: consent no, last sent never, key ok")
        self.assertNotIn(OFF, r.stdout + r.stderr)

    def test_consent_shows_the_pinned_key(self):
        r = self.tool("harness-report", "consent")
        self.assertIn(self.fp, r.stdout)
        self.assertIn(TEAM_REPO, r.stdout)
        self.assertNotIn(OFF, r.stdout)
        r = self.consent()
        self.assertIn("Consent recorded for key %s and %s" % (self.fp[:16], TEAM_REPO), r.stdout)
        with open(os.path.join(self.data, "stats", "consent.json")) as fh:
            self.assertEqual(json.load(fh)["key_fingerprint"], self.fp)

    def test_doctor_reports_the_key_without_the_off_note(self):
        c = self.doctor_stats()
        self.assertIn("key ok", c["text"])
        self.assertNotIn(OFF, c["text"])

    def test_auto_sends_the_report_and_files_the_crash(self):
        self.seed_events()
        self.seed_crash()
        self.consent()
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        sent = self.comments()
        self.assertEqual(len(sent), 1, self.calls())
        self.assertEqual(sent[0][:3], ["issue", "comment", "7"])
        made = self.creates()
        self.assertEqual(len(made), 1, self.calls())
        self.assertEqual(made[0][made[0].index("--repo") + 1], TEAM_REPO)

    def test_a_key_that_fails_its_pin_still_blocks_crash_issues(self):
        self.seed_crash()
        self.consent()
        fp_file = os.path.join(self.plugin, "keys", "stats-admin.fingerprint")
        with open(fp_file) as fh:
            saved = fh.read()
        try:
            with open(fp_file, "w") as fh:
                fh.write("cd" * 32 + "\n")
            r = self.tool("harness-report", "auto", "--run")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.network(), [])
        finally:
            with open(fp_file, "w") as fh:
                fh.write(saved)


if __name__ == "__main__":
    unittest.main()
