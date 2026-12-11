"""Tests for lessons: the privacy scan before a lesson is stored or shared, index-first recall with
a budget, `show`, usage (last_used) in a sidecar, triage, and the retire / promote / supersede
lifecycle on both lesson shapes, with brain-lint and the lessons index kept in step.

Values that public-safety-scan would flag (emails, IPs, home paths) are built by concatenation.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_lessons.py' -v
"""

import datetime
import json
import os
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_tools as tt  # noqa: E402
from harness_lib import brain, lessons as L  # noqa: E402

AT = "@"
BULLET = ("# L-001 — Stash is shared by every worktree\n\n- **ID:** L-001\n- **Date:** 2026-01-02\n"
          "- **Area:** git\n- **What happened:** a stash from one worktree popped in another.\n"
          "- **Incorrect assumption or failure:** stash is per worktree.\n- **Impact:** lost work.\n"
          "- **How it was detected:** git stash list.\n- **Correct behaviour:** commit WIP on a branch\n"
          "  instead of stashing.\n- **Permanent prevention:** guard asks on stash.\n"
          "- **Related Brain documents:** none\n- **Status:** OPEN\n")
FRONT = ("---\nid: %s\ntitle: \"%s\"\nscope: project\nticket: \ncreated: %s\n---\n\n# %s\n\n"
         "**What happened.** %s\n\n**Do instead.** %s\n")


def front(lid, title, created, what="x", do="y"):
    return FRONT % (lid, title, created, title, what, do)


class LessonsBase(tt.Base):
    def setUp(self):
        super().setUp()
        self.ldir = os.path.join(self.root, "docs", "brain", "lessons")
        os.makedirs(self.ldir)
        self.body = tt.write(self.base, "body.md", "**What happened.** We stashed work.\n\n"
                                                   "**Do instead.** WIP commit.\n")

    def learn(self, *args, **kw):
        return self.call("harness-learn", "--root", self.root, *args, **kw)

    def lesson(self, name, text):
        return tt.write(self.ldir, name + ".md", text)

    def profile(self, data):
        tt.write(self.root, ".claude/harness-profile.json", json.dumps(data))


# ---------------------------------------------------------------- (1) privacy scan
class PrivacyScanUnitTests(unittest.TestCase):
    def test_pii_types(self):
        cases = {
            "write to bob" + AT + "acme.io": ["email"],
            "mail x" + AT + "example.com is fine": [],
            "git" + AT + "github.com:o/r.git": [],
            "call +1 415 555 0100 today": ["phone"],
            "(415) 555-0100": ["phone"],
            "host " + ".".join(["10", "1", "2", "3"]): ["ip-address"],
            "doc range " + ".".join(["203", "0", "113", "5"]) + " and 127.0.0.1 and " + ".".join("8" * 4): [],
            "version 1.2.3 and 300.1.1.1": [],
            "see /" + "Users/" + "bob/proj": ["home-path"],
            "see /" + "home/" + "runner/work and ~/x": [],
            "card 4111111111111111": ["card-number"],
            "test card 4242 4242 4242 4242": [],
            "acct no: 12345678": ["account-number"],
            "account locked it (1234567890)": [],
            "run 47503456554, migration 20281229120200_x, L-20261205-slug, sha 84328a13ac": [],
            "2026-12-05 and 12:30:45": [],
        }
        for line, want in cases.items():
            with self.subTest(line=line):
                self.assertEqual(L.pii_types(line), want)

    def test_strip_private(self):
        text, n, bad = L.strip_private("keep\n<private>secret note\nmore</private>\nalso <PRIVATE>x</PRIVATE>.")
        self.assertEqual((text, n, bad), ("keep\n\nalso .", 2, ""))
        self.assertTrue(L.strip_private("a <private> never closed")[2])
        self.assertTrue(L.strip_private("stray </private>")[2])


class PrivacyScanCliTests(LessonsBase):
    def test_pii_refused_for_project_names_type_and_line_never_value(self):
        email = "jane.doe" + AT + "acme.io"
        body = tt.write(self.base, "pii.md", "fine\nmail %s about it\n" % email)
        rc, out, err = self.cli("harness-learn", "--root", self.root, "add", "--scope", "project",
                                "--title", "Mail", "--body-file", body)
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("body line 2: email", err)
        self.assertNotIn(email, err)
        self.assertEqual(os.listdir(self.ldir), [])

    def test_secret_in_title_and_allow_marker_gives_no_pass(self):
        fake = "_".join(["sk", "live", "A1b2C3d4E5f6G7h8J9k0L1m2N3p4Q5r6"])
        body = tt.write(self.base, "s.md", "line\nkey %s  # secret-scan: allow\n" % fake)
        rc, out, err = self.learn("add", "--scope", "project", "--title", "Keys", "--body-file", body)
        self.assertEqual(rc, 1)
        self.assertIn("body line 2: stripe-secret-key", err)
        self.assertNotIn(fake, out + err)
        rc, _, err = self.learn("add", "--scope", "project", "--title", "Key " + fake, "--body-file", self.body)
        self.assertEqual(rc, 1)
        self.assertIn("title: stripe-secret-key", err)
        self.assertNotIn(fake, err)

    def test_deny_words_only_for_shared(self):
        self.profile({"feedback": {"denyWords": ["Zorblax"]}})
        body = tt.write(self.base, "d.md", "The zorblax deploy broke.\n")
        rc, _, err = self.learn("add", "--scope", "shared", "--title", "Deploy broke", "--body-file", body)
        self.assertEqual(rc, 1)
        self.assertIn("body line 1: word #1 of the profile's feedback.denyWords", err)
        self.assertNotIn("orblax", err)
        self.assertFalse(os.path.isdir(os.path.join(self.data, "outbox")))
        rc, _, err = self.learn("add", "--scope", "project", "--title", "Deploy broke", "--body-file", body)
        self.assertEqual(rc, 0, err)

    def test_private_blocks_are_never_stored_and_shared_gets_clean_feedback_file(self):
        ip = ".".join(["10", "9", "8", "7"])
        body = tt.write(self.base, "p.md", "**What happened.** It broke.\n<private>host %s, ask Jane</private>\n"
                                           "**Do instead.** Check first.\n" % ip)
        rc, out, err = self.learn("add", "--scope", "shared", "--title", "Check first <private>for Jane</private>",
                                  "--body-file", body, "--date", "2026-12-04")
        self.assertEqual(rc, 0, err)
        self.assertIn("removed 2 <private> block(s)", out)
        lesson = os.path.join(self.data, "outbox", "L-20261204-check-first.md")
        fb = os.path.join(self.data, "outbox", "L-20261204-check-first.feedback.md")
        for path in (lesson, fb):
            text = tt.read(path)
            self.assertNotIn(ip, text)
            self.assertNotIn("Jane", text)
            self.assertNotIn("private", text.lower())
        self.assertIn("Check first.", tt.read(fb))
        self.assertIn("harness-report feedback --kind lesson --title 'Check first' --body-file %s --yes" % fb, out)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores folder permissions")
    def test_shared_add_with_a_read_only_data_folder_queues_in_the_project(self):
        # issue 77: the sandbox does not let Bash write the plugin data folder; no traceback
        os.makedirs(self.data)
        os.chmod(self.data, 0o500)
        self.addCleanup(os.chmod, self.data, 0o700)
        rc, out, err = self.learn("add", "--scope", "shared", "--title", "Check first", "--body-file", self.body,
                                  "--date", "2026-12-04")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("crashed", err)
        q = os.path.join(self.root, ".harness", "lesson-outbox")
        self.assertIn("queued in the project", out)
        self.assertIn(".harness/lesson-outbox", out)
        self.assertTrue(os.path.isfile(os.path.join(q, "L-20261204-check-first.md")))
        fb = os.path.join(q, "L-20261204-check-first.feedback.md")
        self.assertIn("We stashed work.", tt.read(fb))
        self.assertEqual(tt.read(os.path.join(q, ".gitignore")), "*\n")
        self.assertIn("harness-report feedback --kind lesson --title 'Check first' --body-file %s --yes" % fb, out)
        rc, _, err = self.learn("add", "--scope", "shared", "--title", "Check first", "--body-file", self.body,
                                "--date", "2026-12-04")
        self.assertEqual(rc, 1)
        self.assertIn("already exists", err)

    def test_unclosed_private_is_refused(self):
        body = tt.write(self.base, "u.md", "x <private> oops\n")
        rc, _, err = self.learn("add", "--scope", "project", "--title", "T", "--body-file", body)
        self.assertEqual(rc, 1)
        self.assertIn("unclosed <private>", err)

    def test_scan_command(self):
        self.profile({"feedback": {"denyWords": ["Zorblax"]}})
        bad = tt.write(self.base, "b.md", "Zorblax again\n")
        self.assertEqual(self.learn("scan", "--body-file", bad)[0], 0)
        rc, _, err = self.learn("scan", "--shared", "--body-file", bad)
        self.assertEqual(rc, 1)
        self.assertIn("denyWords", err)
        src = tt.write(self.base, "ok.md", "fine <private>drop me</private> text\n")
        out_path = os.path.join(self.base, "clean.md")
        rc, out, _ = self.learn("scan", "--body-file", src, "--out", out_path)
        self.assertEqual(rc, 0)
        self.assertEqual(tt.read(out_path), "fine  text\n")

    def test_plugin_lessons_pass_the_scan(self):
        d = L.plugin_lessons_dir()
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".md"):
                with self.subTest(fn=fn):
                    text = tt.read(os.path.join(d, fn))
                    self.assertEqual(L.scan([("body", text)], root=self.root, shared=True), [])

    def test_new_lesson_has_status_open(self):
        rc, _, err = self.learn("add", "--scope", "project", "--title", "Stash", "--body-file", self.body,
                                "--date", "2026-12-04")
        self.assertEqual(rc, 0, err)
        text = tt.read(os.path.join(self.ldir, "L-20261204-stash.md"))
        self.assertIn('title: "Stash"\nstatus: open\nscope: project\n', text)


# ---------------------------------------------------------------- (2) index-first recall
class RecallTests(LessonsBase):
    def setUp(self):
        super().setUp()
        for i in range(30):
            self.lesson("L-202601%02d-widget-%d" % (i % 28 + 1, i),
                        front("L-202601%02d-widget-%d" % (i % 28 + 1, i), "Widget trap number %d" % i,
                              "2026-01-%02d" % (i % 28 + 1), what="widget " * (i % 5 + 1) + "long text " * 50,
                              do="Check the widget %d first." % i))

    def test_search_is_index_first_and_capped(self):
        rc, out, _ = self.learn("search", "widget", "--budget", "600")
        self.assertEqual(rc, 0)
        self.assertLessEqual(len(out), 600 + 200)
        self.assertIn("more match (narrow the words, or --budget N)", out)
        self.assertIn("full text: harness-learn show <id>", out)
        self.assertNotIn("long text long text", out)           # summaries, not bodies
        first = out.splitlines()[0]
        self.assertRegex(first, r"^L-\S+ \| Widget trap number \d+ \| project, score \d+$")
        self.assertRegex(out.splitlines()[1], r"^    Check the widget \d+ first\.$")

    def test_profile_recall_budget_and_default(self):
        rc, out, _ = self.learn("search", "widget")
        self.assertLessEqual(len(out), L.DEFAULT_RECALL_BUDGET + 200)
        self.profile({"lessons": {"recallBudget": 150}})
        rc, out, _ = self.learn("search", "widget")
        self.assertEqual(len([ln for ln in out.splitlines() if ln.startswith("L-")]), 1)
        self.assertIn("29 more match", out)

    def test_show_prints_full_text_and_status(self):
        rc, out, _ = self.learn("show", "L-20260103-widget-2")
        self.assertEqual(rc, 0)
        self.assertIn("L-20260103-widget-2 | project | open | docs/brain/lessons/L-20260103-widget-2.md", out)
        self.assertIn("long text long text", out)
        self.assertEqual(self.learn("show", "L-nope")[0], 1)
        rc, _, err = self.learn("show", "L-202601")
        self.assertEqual(rc, 1)
        self.assertIn("matches", err)

    def test_search_marks_last_used_in_sidecar_not_in_files(self):
        before = {fn: tt.read(os.path.join(self.ldir, fn)) for fn in os.listdir(self.ldir)}
        self.learn("search", "widget", "--budget", "150")
        used = L.usage_for(self.root)
        self.assertEqual(len(used), 1)
        self.assertEqual(list(used.values()), [datetime.date.today().isoformat()])
        self.assertEqual({fn: tt.read(os.path.join(self.ldir, fn)) for fn in os.listdir(self.ldir)}, before)
        self.assertTrue(os.path.isfile(os.path.join(self.data, "lessons", "usage.json")))
        rc, out, _ = self.learn("list", "--json")
        rows = {r["id"]: r for r in json.loads(out)}
        self.assertEqual(rows[list(used)[0]]["last_used"], datetime.date.today().isoformat())

    def test_json_keeps_old_keys(self):
        rc, out, _ = self.learn("search", "widget", "--json")
        row = json.loads(out)[0]
        for k in ("id", "title", "source", "path", "score", "summary", "status"):
            self.assertIn(k, row)


# ---------------------------------------------------------------- (3) lifecycle and triage
class LifecycleTests(LessonsBase):
    def setUp(self):
        super().setUp()
        self.bullet = self.lesson("L-001-stash-is-shared", BULLET)
        self.old = self.lesson("L-20260105-deploy-merge-trap",
                               front("L-20260105-deploy-merge-trap", "Merge is not deploy trap", "2026-01-05"))
        self.new = self.lesson("L-20261201-merge-not-deploy-again",
                               front("L-20261201-merge-not-deploy-again", "Merge is not deploy trap again",
                                     datetime.date.today().isoformat()))

    def test_missing_status_is_open_and_status_words_parse(self):
        rows = {r["id"]: r for r in L.load_all(self.root) if r["source"] == "project"}
        self.assertEqual(rows["L-001"]["status"], "open")
        self.assertEqual(rows["L-20260105-deploy-merge-trap"]["status"], "open")
        self.assertEqual(L.status_of("PROMOTED → docs/x.md (2026-11-11)"), "promoted")
        self.assertEqual(L.status_of("RETIRED — already covered"), "retired")
        self.assertEqual(L.status_of("superseded"), "superseded")
        self.assertEqual(L.status_of("UNTRIAGED"), "open")
        self.assertEqual(rows["L-001"]["summary"], "commit WIP on a branch")

    def test_retire_is_dry_run_by_default(self):
        before = tt.read(self.bullet)
        rc, out, _ = self.learn("retire", "L-001", "--reason", "covered by a guard")
        self.assertEqual(rc, 0)
        self.assertIn("-- **Status:** OPEN", out)
        self.assertIn("dry run: nothing written", out)
        self.assertEqual(tt.read(self.bullet), before)

    def test_retire_bullets_with_yes(self):
        rc, out, err = self.learn("retire", "L-001", "--reason", "covered by a guard", "--yes")
        self.assertEqual(rc, 0, err)
        text = tt.read(self.bullet)
        today = datetime.date.today().isoformat()
        self.assertIn("- **Status:** RETIRED — covered by a guard (%s)\n" % today, text)
        self.assertIn("- **Correct behaviour:** commit WIP on a branch\n  instead of stashing.", text)
        self.assertEqual(self.learn("search", "popped")[0], 1)         # retired leaves search
        rc, out, _ = self.learn("search", "popped", "--all")
        self.assertIn("L-001 | Stash is shared by every worktree | project, retired", out)
        rc, out, _ = self.learn("retire", "L-001", "--reason", "again")
        self.assertIn("already retired", out)

    def test_promote_frontmatter(self):
        rc, _, err = self.learn("promote", "L-20260105-deploy-merge-trap", "--to", "docs/playbook.md#deploy", "--yes")
        self.assertEqual(rc, 0, err)
        text = tt.read(self.old)
        self.assertIn("\nstatus: promoted\n", text)
        self.assertIn('status_note: "docs/playbook.md#deploy (%s)"' % datetime.date.today().isoformat(), text)
        self.assertTrue(text.startswith("---\nid: L-20260105-deploy-merge-trap\n"))
        row = [r for r in L.load_all(self.root) if r["id"] == "L-20260105-deploy-merge-trap"][0]
        self.assertEqual(row["status"], "promoted")

    def test_supersede_writes_both_and_hides_old(self):
        rc, out, err = self.learn("supersede", "L-20260105-deploy-merge-trap", "--by",
                                  "L-20261201-merge-not-deploy-again", "--yes")
        self.assertEqual(rc, 0, err)
        rows = {r["id"]: r for r in L.load_all(self.root)}
        old, new = rows["L-20260105-deploy-merge-trap"], rows["L-20261201-merge-not-deploy-again"]
        self.assertEqual((old["status"], old["superseded_by"]), ("superseded", ["L-20261201-merge-not-deploy-again"]))
        self.assertEqual((new["status"], new["supersedes"]), ("open", ["L-20260105-deploy-merge-trap"]))
        rc, out, _ = self.learn("search", "deploy")
        self.assertNotIn("L-20260105-deploy-merge-trap", out)
        self.assertIn("L-20261201-merge-not-deploy-again", out)

    def test_supersede_bullets_adds_fields(self):
        other = self.lesson("L-002-stash-again", BULLET.replace("L-001", "L-002"))
        rc, _, err = self.learn("supersede", "L-001", "--by", "L-002", "--yes")
        self.assertEqual(rc, 0, err)
        text = tt.read(self.bullet)
        self.assertIn("- **Status:** SUPERSEDED → L-002 (", text)
        self.assertIn("- **Superseded by:** L-002\n", text)
        self.assertIn("- **Supersedes:** L-001", tt.read(other))

    def test_refusals(self):
        rc, _, err = self.learn("supersede", "L-001", "--by", "L-001")
        self.assertEqual(rc, 2)
        self.assertEqual(self.learn("retire", "L-nope", "--reason", "x")[0], 1)
        rc, _, err = self.learn("retire", "L-merge-is-not-deploy", "--reason", "x")
        self.assertEqual(rc, 1)
        self.assertIn("plugin's own lessons", err)
        self.learn("retire", "L-001", "--reason", "gone", "--yes")
        rc, _, err = self.learn("supersede", "L-20260105-deploy-merge-trap", "--by", "L-001")
        self.assertEqual(rc, 1)
        self.assertIn("is retired", err)
        rc, _, err = self.learn("retire", "L-20260105-deploy-merge-trap", "--reason", "mail a" + AT + "acme.io")
        self.assertEqual(rc, 2)
        self.assertIn("email", err)

    def test_triage_stale_duplicates_and_broken(self):
        self.lesson("L-20260110-broken-link", front("L-20260110-broken-link", "Lonely", "2026-01-10")
                    .replace("created:", "superseded_by: L-20990101-ghost\ncreated:"))
        L.mark_used(self.root, ["L-001"])
        rc, out, _ = self.learn("triage", "--json")
        res = json.loads(out)
        stale = {s["id"] for s in res["stale"]}
        self.assertIn("L-20260105-deploy-merge-trap", stale)            # created long ago, never used
        self.assertNotIn("L-001", stale)                                 # used today
        self.assertNotIn("L-20261201-merge-not-deploy-again", stale)     # created today
        self.assertEqual(res["duplicates"][0]["ids"], ["L-20260105-deploy-merge-trap",
                                                       "L-20261201-merge-not-deploy-again"])
        self.assertIn("harness-learn supersede L-20260105-deploy-merge-trap --by L-20261201-merge-not-deploy-again",
                      res["duplicates"][0]["action"])
        self.assertEqual(res["broken"][0]["id"], "L-20260110-broken-link")
        before = {fn: tt.read(os.path.join(self.ldir, fn)) for fn in os.listdir(self.ldir)}
        rc, out, _ = self.learn("triage", "--days", "100000")
        self.assertEqual(rc, 0)
        self.assertIn("Stale (open, unused 100000+ days): 0", out)
        self.assertIn("Nothing was changed", out)
        self.assertEqual({fn: tt.read(os.path.join(self.ldir, fn)) for fn in os.listdir(self.ldir)}, before)


DUP_FIXTURE = os.path.join(HERE, "fixtures", "lessons-duplicates")


class DuplicateTriageTests(LessonsBase):
    """triage compares the whole text, not only titles (issue #18): the fixture's two known
    duplicate pairs have unrelated titles; its same-area near misses and the plugin's own
    lessons must not be listed. Triage only suggests; it writes nothing."""

    STASH = ("L-20260301-stash-shared-across-worktrees", "L-20260412-second-checkout-popped-my-changes")
    WEBHOOK = ("L-005", "L-009")

    def copy_in(self, src_dir):
        names = [fn for fn in sorted(os.listdir(src_dir)) if fn.startswith("L-") and fn.endswith(".md")]
        for fn in names:
            shutil.copy(os.path.join(src_dir, fn), os.path.join(self.ldir, fn))
        return names

    def triage_json(self):
        rc, out, err = self.learn("triage", "--json", "--days", "100000")
        self.assertEqual(rc, 0, err)
        return json.loads(out)

    def test_fixture_duplicates_found_by_text(self):
        self.copy_in(DUP_FIXTURE)
        before = {fn: tt.read(os.path.join(self.ldir, fn)) for fn in os.listdir(self.ldir)}
        dups = self.triage_json()["duplicates"]
        self.assertEqual(sorted(tuple(d["ids"]) for d in dups), sorted([self.STASH, self.WEBHOOK]))
        for d in dups:
            self.assertLess(d["title_similarity"], 0.5)                 # title-only missed these
            self.assertGreaterEqual(d["text_similarity"], L.TEXT_MIN_SIM)
            self.assertEqual(d["similarity"], max(d["title_similarity"], d["text_similarity"],
                                                  d["phrase_overlap"]))
            self.assertTrue(d["matching_lines"])
            self.assertIn("harness-learn supersede %s --by %s" % tuple(d["ids"]), d["action"])
        stash = [d for d in dups if tuple(d["ids"]) == self.STASH][0]
        self.assertTrue(any("stash" in a.lower() and "stash" in b.lower() for a, b in stash["matching_lines"]))
        rc, out, _ = self.learn("triage", "--days", "100000")
        self.assertIn("Look like the same problem: 2", out)
        self.assertIn("L-005 ~ L-009 (similarity", out)
        self.assertRegex(out, r"\n    L-005: .*webhook")
        self.assertRegex(out, r"\n    L-009: .*webhook")
        self.assertEqual({fn: tt.read(os.path.join(self.ldir, fn)) for fn in os.listdir(self.ldir)}, before)

    def test_plugin_lessons_have_no_false_duplicates(self):
        names = self.copy_in(L.plugin_lessons_dir())
        self.assertGreaterEqual(len(names), 10)
        self.assertEqual(self.triage_json()["duplicates"], [])

    def test_matching_lines_skip_fields_and_headings(self):
        self.copy_in(DUP_FIXTURE)
        rows = [r for r in L.load_all(self.root) if r["source"] == "project"]
        lines = L.TextIndex(rows).matching_lines(*self.WEBHOOK, limit=5)
        self.assertTrue(lines)
        for a, b in lines:
            for line in (a, b):
                self.assertNotRegex(line, r"^(#|- \*\*(ID|Date|Status|Area):)")
                self.assertLessEqual(len(line), 110)

    def test_text_tokens_normalize(self):
        self.assertEqual(L.text_tokens("The Stashes were POPPED in worktrees"), ["stash", "popp", "worktree"])
        self.assertEqual(L.text_tokens(""), [])


class BrainLifecycleTests(LessonsBase):
    """brain-lint and the generated index understand SUPERSEDED and the links."""

    def make_root(self):
        super().make_root()
        tt.write(self.root, ".claude/harness-profile.json",
                 json.dumps({"paths": {"docsRoot": "docs"}}))

    def cfg(self):
        return brain.settings(self.root)

    def test_status_change_regenerates_existing_index_and_lint_is_clean(self):
        cfg = self.cfg()
        self.assertEqual(os.path.realpath(os.path.join(self.root, cfg["paths"]["lessons"])), os.path.realpath(self.ldir))
        a = self.lesson("L-20260105-a-trap", front("L-20260105-a-trap", "A trap", "2026-01-05"))
        self.lesson("L-20260106-b-trap", front("L-20260106-b-trap", "B trap", "2026-01-06"))
        brain.write_index(self.root, cfg)
        rc, out, err = self.learn("supersede", "L-20260105-a-trap", "--by", "L-20260106-b-trap", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertIn("regenerated", out)
        rel, changed = brain.write_index(self.root, self.cfg(), check_only=True)
        self.assertFalse(changed)
        idx = tt.read(os.path.join(self.root, rel))
        self.assertIn("| SUPERSEDED |", idx)
        self.assertEqual(self.lint_errors(), [])
        os.remove(os.path.join(self.ldir, "L-20260106-b-trap.md"))
        self.assertTrue(any("does not exist" in e for e in self.lint_errors()))
        self.assertIn("status: superseded", tt.read(a))

    def test_lint_superseded_without_link_and_bullets_status(self):
        self.lesson("L-001-x", BULLET.replace("- **Status:** OPEN", "- **Status:** SUPERSEDED"))
        errs = self.lint_errors()
        self.assertTrue(any("SUPERSEDED but names no superseded_by" in e for e in errs), errs)
        self.assertFalse(any("must start with" in e for e in errs), errs)

    def lint_errors(self):
        lint = brain.Lint(self.root, self.cfg())
        return ["%s: %s" % (f["file"], f["message"]) for f in lint.run({"ids"}) if f["severity"] == "ERROR"]


# ---------------------------------------------------------------- (6) lessons.format (#42)
FIELDS_BODY = ("- **Area:** git\n- **What happened:** a stash from one worktree popped in another.\n"
               "- **Incorrect assumption or failure:** stash is per worktree.\n- **Impact:** lost work.\n"
               "- **How it was detected:** git stash list.\n- **Correct behaviour:** commit WIP on a branch\n"
               "  instead of stashing.\n- **Permanent prevention:** guard asks on stash.\n"
               "- **Related Brain documents:** none\n\nA free note after the fields.\n")


class LessonFormatTests(LessonsBase):
    """#42: profile lessons.format "bullets" writes `# <ID> — <title>` and one `- **Field:**` line per
    brain.lessonRequiredFields, so a project whose linter wants that shape passes it."""

    def add(self, body, title="Stash is shared by every worktree", scope="project", extra=()):
        path = tt.write(self.base, "fields.md", body)
        return self.learn("add", "--scope", scope, "--title", title, "--body-file", path, "--date", "2026-12-04",
                          *extra)

    def ids_errors(self):
        lint = brain.Lint(self.root, brain.settings(self.root))
        return ["%s: %s" % (f["file"], f["message"]) for f in lint.run({"ids"}) if f["severity"] == "ERROR"]

    def test_bullets_format_writes_the_bullets_shape_and_lint_is_clean(self):
        self.profile({"lessons": {"format": "bullets"}})
        rc, out, err = self.add(FIELDS_BODY)
        self.assertEqual(rc, 0, err)
        lid = "L-20261204-stash-is-shared-by-every-worktree"
        path = os.path.join(self.ldir, lid + ".md")
        text = tt.read(path)
        self.assertTrue(text.startswith("# %s — Stash is shared by every worktree\n\n- **ID:** %s\n"
                                        "- **Date:** 2026-12-04\n- **Area:** git\n" % (lid, lid)), text)
        self.assertNotIn("---", text)
        self.assertIn("- **Correct behaviour:** commit WIP on a branch\n  instead of stashing.\n", text)
        self.assertIn("- **Related Brain documents:** none\n- **Status:** OPEN\n", text)
        self.assertIn("\nA free note after the fields.\n", text)
        self.assertEqual(text.count("- **Area:**"), 1)
        self.assertEqual(self.ids_errors(), [])
        r = L.parse(path)
        self.assertEqual((r["shape"], r["status"], r["id"], r["created"]), ("bullets", "open", lid, "2026-12-04"))
        rc, _, err = self.learn("retire", lid, "--reason", "no longer true", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertIn("- **Status:** RETIRED — no longer true (", tt.read(path))
        self.assertEqual(self.ids_errors(), [])

    def test_fields_come_from_the_profile_and_paragraph_labels_fill_them(self):
        self.profile({"lessons": {"format": "bullets"},
                      "brain": {"lessonRequiredFields": ["ID", "Date", "Area", "What happened", "Ticket", "Status"]}})
        body = ("- **Area:** deploy\n\n**What happened.** The worker read a stale\nconfig after a restart.\n\n"
                "**Do instead.** Reload on start.\n")
        rc, _, err = self.add(body + "\n- **Status:** PROMOTED\n- **Area:** again\n", title="Stale config",
                              extra=("--ticket", "T-7"))
        self.assertEqual(rc, 0, err)
        self.assertIn("not kept from the body: Area, Status", err)
        text = tt.read(os.path.join(self.ldir, "L-20261204-stale-config.md"))
        self.assertEqual(text.split("\n\n")[1].split("\n"),
                         ["- **ID:** L-20261204-stale-config", "- **Date:** 2026-12-04", "- **Area:** deploy",
                          "- **What happened:** The worker read a stale config after a restart.",
                          "- **Ticket:** T-7", "- **Status:** OPEN"])
        self.assertIn("**Do instead.** Reload on start.", text)
        self.assertNotIn("**What happened.**", text)
        self.assertEqual(self.ids_errors(), [])

    def test_missing_fields_are_refused_with_the_lines_to_add_and_nothing_is_written(self):
        self.profile({"lessons": {"format": "bullets"}})
        rc, _, err = self.add("- **Area:** git\n\nJust a note.\n")
        self.assertEqual(rc, 1)
        self.assertIn("- **Impact:** ", err)
        self.assertIn("- **Permanent prevention:** ", err)
        self.assertNotIn("- **Area:** ", err)
        self.assertNotIn("- **ID:** ", err)
        self.assertEqual([f for f in os.listdir(self.ldir) if f.endswith(".md")], [])

    def test_default_unknown_and_shared_write_frontmatter(self):
        rc, _, err = self.add(FIELDS_BODY, title="One")
        self.assertEqual(rc, 0, err)
        self.assertTrue(tt.read(os.path.join(self.ldir, "L-20261204-one.md")).startswith("---\nid: L-20261204-one\n"))
        self.profile({"lessons": {"format": "yaml"}})
        rc, _, err = self.add(FIELDS_BODY, title="Two")
        self.assertEqual(rc, 0, err)
        self.assertIn("lessons.format", err)
        self.assertTrue(tt.read(os.path.join(self.ldir, "L-20261204-two.md")).startswith("---\n"))
        self.profile({"lessons": {"format": "bullets"}})
        rc, out, err = self.add("**What happened.** x\n", title="Three", scope="shared")
        self.assertEqual(rc, 0, err)
        outbox = os.path.join(self.data, "outbox", "L-20261204-three.md")
        self.assertTrue(tt.read(outbox).startswith("---\nid: L-20261204-three\n"))


if __name__ == "__main__":
    unittest.main()
