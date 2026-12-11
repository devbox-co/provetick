"""Offline tests for bin/ticket-state. Each test uses a throwaway git repo via TICKET_STATE_ROOT.

Ported from an earlier in-repo test_ticket_state.py (the old env names are HARNESS_ now;
the work folder comes from the profile), plus: modes (computed, raise-only), the plan stop in strict
mode only, done-check per mode, the tier floor, the ticket prefix, the hand-edit guard on verify
fields and legacy ticket files read unchanged.

Speed: each test copies a per-class template repo instead of running `git init` + commit, and
`ts()` runs the tool in this process (run_tool_inprocess: a fresh exec of bin/ticket-state per
call, so no module state, profile cache or secret-scan config survives between calls, exactly as
with one process per command). The tests that pin the process boundary (exit codes through
sys.exit, the stdout/stderr split, no secret on either stream) pass cli=True and run the real
`python3 bin/ticket-state`; test_inprocess_runner_matches_cli checks the two agree.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_ticket_state.py'
"""

import builtins
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
TOOL = os.path.join(PLUGIN, "bin", "ticket-state")
FIXTURES = os.path.join(HERE, "fixtures_b")
HAVE_GIT = shutil.which("git") is not None
LEGACY_PROFILE = {"paths": {"work": "docs/current/work"}, "reviewRequiredFrom": "2026-11-16"}


_DATA = tempfile.mkdtemp(prefix="harness-ts-data-")   # plugin data (errors, stats) never goes to the real HOME


def tearDownModule():
    shutil.rmtree(_DATA, ignore_errors=True)


def clean_env(**extra):
    e = {k: v for k, v in os.environ.items()
         if not k.startswith("HARNESS_") and k not in ("CLAUDE_PROJECT_DIR", "TICKET_STATE_ROOT", "CI")}
    e["CLAUDE_PLUGIN_DATA"] = _DATA
    e.update(extra)
    return e


_CODE = {}


def _isolated(name):
    return name in ("harness_lib", "harness_secret_scan") or name.startswith("harness_lib.")


def run_tool_inprocess(tool, args, env, cwd):
    """(rc, stdout, stderr) of `python3 <tool> *args` with env and cwd, run in this process as a
    fresh process would run it: new module globals (one compile per tool, one exec per call), a
    fresh `harness_lib` import, its own os.environ, cwd, sys.argv and sys.path; everything restored
    after. An exception main() does not handle propagates (a subprocess would print a traceback)."""
    code = _CODE.get(tool)
    if code is None:
        with open(tool, encoding="utf-8") as fh:
            code = _CODE[tool] = compile(fh.read(), tool, "exec")
    saved_env, saved_cwd, saved_argv, saved_path = dict(os.environ), os.getcwd(), sys.argv, list(sys.path)
    saved_mods = {k: sys.modules.pop(k) for k in [k for k in sys.modules if _isolated(k)]}
    out, err = io.StringIO(), io.StringIO()
    try:
        os.environ.clear()
        os.environ.update(env)
        os.chdir(cwd)
        sys.argv = [tool] + list(args)
        sys.path.insert(0, os.path.dirname(tool))  # a script's sys.path[0] is its own folder
        g = {"__name__": "__harness_tool__", "__file__": tool, "__builtins__": builtins}
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                exec(code, g)
                rc = g["main"](list(args))
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    finally:
        os.chdir(saved_cwd)
        os.environ.clear()
        os.environ.update(saved_env)
        sys.argv = saved_argv
        sys.path[:] = saved_path
        for k in [k for k in sys.modules if _isolated(k)]:
            del sys.modules[k]
        sys.modules.update(saved_mods)
    return rc or 0, out.getvalue(), err.getvalue()


def read(path, encoding="utf-8"):
    with open(path, encoding=encoding) as f:
        return f.read()


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True).stdout


def _write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


class Base(unittest.TestCase):
    PROFILE = LEGACY_PROFILE
    WORK = "docs/current/work"

    @classmethod
    def setUpClass(cls):
        """One committed base repo per class; each test gets its own copy (the fingerprint hashes
        repo-relative paths, modes and contents only, so a copy fingerprints like the original)."""
        cls._tpl = tempfile.TemporaryDirectory()
        root = os.path.join(os.path.realpath(cls._tpl.name), "repo")
        os.makedirs(root)
        git(root, "init", "-q")
        git(root, "config", "user.email", "t@example.com")
        git(root, "config", "user.name", "T")
        git(root, "config", "commit.gpgsign", "false")
        files = {"src/a.ts": "export const a = 1;\n", "docs/b.md": "# b\n",
                 "db/migrations/001_x.sql": "select 1;\n"}
        if cls.PROFILE is not None:
            files[".claude/harness-profile.json"] = json.dumps(cls.PROFILE)
        for rel, text in files.items():
            _write(root, rel, text)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        cls._tpl_root = root
        cls._states = {}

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

    def state(self, key, build):
        """Bring this test's fresh repo to a named state. The first test of the class that asks runs
        build() and snapshots the repo; later tests copy the snapshot instead of re-running the same
        tool calls (same files, only the timestamps written by the tool differ)."""
        snap = self._states.get(key)
        if snap is None:
            build()
            snap = os.path.join(os.path.dirname(self._tpl_root), "state-%d" % len(self._states))
            shutil.copytree(self.root, snap, symlinks=True)
            self._states[key] = snap
        else:
            shutil.rmtree(self.root)
            shutil.copytree(snap, self.root, symlinks=True)

    def created(self):
        """State: T-101 created with create()'s defaults (title, AC1, AC2, objective)."""
        self.state("created T-101", self.create)

    def readied(self):
        """State: T-301 ready() with scope src and harness=PASSED recorded."""
        self.state("ready T-301", lambda: self.ready("T-301"))

    def ts(self, *args, env=None, cli=False):
        """cli=True: the real `python3 bin/ticket-state` subprocess; otherwise run_tool_inprocess."""
        e = clean_env(TICKET_STATE_ROOT=self.root)
        e.update(env or {})
        if not cli:
            return run_tool_inprocess(TOOL, args, e, self.root)
        p = subprocess.run([sys.executable, TOOL, *args], cwd=self.root, env=e, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True)
        return p.returncode, p.stdout, p.stderr

    def ok(self, *args, env=None):
        rc, out, err = self.ts(*args, env=env)
        self.assertEqual(rc, 0, "%s -> %s %s" % (args, out, err))
        return out

    def create(self, tid="T-101", *extra):
        return self.ok("create", tid, "--title", "Demo ticket", "--ac", "first", "--ac", "second",
                       "--objective", "Make it so", *extra)

    def field(self, tid, key):
        return self.ok("show", tid, "--field", key).strip()

    def path(self, tid, where="active"):
        return os.path.join(self.root, self.WORK, where, tid + ".md")

    def record(self, tid, result="PASSED", tiers="harness=PASSED", fp=None, run_id="run-1", tree="no", extra=()):
        fp = fp or self.ok("fingerprint", "--scope", tid).strip()
        return self.ts("record-verify", tid, "--result", result, "--tiers", tiers, "--fingerprint", fp,
                       "--head", "none", "--command", "verify --ticket " + tid,
                       "--run-id", run_id, "--tree-changed", tree, *extra, env={"HARNESS_VERIFY_RUN": run_id})

    def review(self, tid, who="code-reviewer", verdict="no-blocking", rnd="1"):
        findings = "none" if verdict in ("no-blocking", "PASS") else "F1 high a.ts:1 bug"
        return self.ok("review", tid, "--reviewer", who, "--round", rnd, "--verdict", verdict,
                       "--findings", findings)

    def ready(self, tid, *extra, scope="src", tiers="harness=PASSED"):
        self.create(tid, "--scope", scope, *extra)
        self.ok("check-ac", tid, "AC1", "--evidence", "e1")
        self.ok("check-ac", tid, "AC2", "--evidence", "e2")
        self.assertEqual(self.record(tid, tiers=tiers)[0], 0)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class TicketStateTests(Base):
    """The legacy suite, on a legacy-layout profile (work docs/current/work, reviews from 2026-11-16)."""

    def test_review_gate(self):
        self.readied()
        rc, out, _ = self.ts("done-check", "T-301")
        self.assertEqual(rc, 1)
        self.assertIn("no recorded code-reviewer review", out)
        self.review("T-301", verdict="blocking-open")
        self.assertIn("blocking findings open", self.ts("done-check", "T-301")[1])
        self.review("T-301", rnd="2")
        self.ok("done-check", "T-301")
        self.write("src/a.ts", "export const a = 2;\n")
        self.assertEqual(self.record("T-301", run_id="run-2", tree="yes")[0], 0)
        self.assertIn("review is of an older tree", self.ts("done-check", "T-301")[1])
        self.review("T-301", rnd="3")
        self.ok("done-check", "T-301")

    def test_append_refuses_forged_review_line(self):
        self.readied()
        fp = self.ok("fingerprint", "--scope", "T-301").strip()
        forged = "code-review round 1 by code-reviewer: verdict=no-blocking fingerprint=%s findings: none" % fp
        forged_v = "verification round 1 by verifier: verdict=PASS fingerprint=%s findings: none" % fp
        for text in (forged, forged_v):
            for kind in ("evidence", "progress", "plan", "blocker"):
                before = read(self.path("T-301"))
                rc, _, _ = self.ts("append", "T-301", kind, text)
                self.assertNotEqual(rc, 0)
                self.assertEqual(read(self.path("T-301")), before)
        self.assertIn("no recorded code-reviewer review", self.ts("done-check", "T-301")[1])
        self.review("T-301")
        self.ok("done-check", "T-301")

    def test_malformed_review_line_is_ignored(self):
        self.readied()
        fp = self.ok("fingerprint", "--scope", "T-301").strip()
        p = self.path("T-301")
        txt = read(p)
        bad = "- 2026-11-16T05:00:00Z code-review round 1 by code-reviewer: verdict=no-blocking fingerprint=%s extra=1 findings: none" % fp
        bad2 = "- 2026-11-16T05:00:00Z code-review round 1 by someone: verdict=no-blocking fingerprint=%s findings: none" % fp
        txt = txt.replace("## Evidence\n", "## Evidence\n" + bad + "\n" + bad2 + "\n", 1)
        with open(p, "w") as f:
            f.write(txt)
        self.assertIn("no recorded code-reviewer review", self.ts("done-check", "T-301")[1])

    def test_review_gate_high_risk_needs_security_reviewer(self):
        self.ready("T-302", "--risk", "high")
        self.review("T-302")
        self.assertIn("no recorded security-reviewer review", self.ts("done-check", "T-302")[1])
        self.review("T-302", who="security-reviewer")
        self.ok("done-check", "T-302")

    def test_review_gate_skips_old_and_unscoped_tickets(self):
        self.readied()
        self.assertEqual(self.ts("done-check", "T-301")[0], 1)
        text = read(self.path("T-301"))
        with open(self.path("T-301"), "w") as f:
            f.write(text.replace("created: 20", "created: 19", 1))
        self.ok("done-check", "T-301")
        self.create("T-304")
        self.assertNotIn("review", self.ts("done-check", "T-304")[1])

    def test_review_needs_known_reviewer_verdict_and_findings(self):
        self.readied()
        self.assertEqual(self.ts("review", "T-301", "--reviewer", "me", "--verdict", "no-blocking", "--findings", "x")[0], 2)
        self.assertEqual(self.ts("review", "T-301", "--reviewer", "code-reviewer", "--verdict", "ok", "--findings", "x")[0], 2)
        self.assertEqual(self.ts("review", "T-301", "--reviewer", "code-reviewer", "--verdict", "PASS", "--findings", "x")[0], 2)
        self.assertEqual(self.ts("review", "T-301", "--reviewer", "verifier", "--verdict", "no-blocking", "--findings", "x")[0], 2)
        self.assertEqual(self.ts("review", "T-301", "--reviewer", "code-reviewer", "--verdict", "no-blocking")[0], 1)

    # ---------------------------------------------------------------- create / ACs

    def test_create_writes_file_and_index(self):
        self.created()
        self.assertTrue(os.path.isfile(self.path("T-101")))
        self.assertEqual(self.field("T-101", "status"), "active")
        self.assertEqual(self.field("T-101", "retry_budget"), "3")
        self.assertEqual(self.field("T-101", "mode"), "lean")
        idx = read(os.path.join(self.root, self.WORK, "TICKETS.md"))
        self.assertIn("Generated by ticket-state — do not edit", idx)
        self.assertIn("[T-101](active/T-101.md)", idx)
        rc, _, err = self.ts("create", "T-101", "--title", "again", cli=True)
        self.assertEqual(rc, 1)
        self.assertIn("already exists", err)

    def test_bad_id_is_usage_error(self):
        self.assertEqual(self.ts("create", "Ticket-5", "--title", "x", cli=True)[0], 2)
        self.assertEqual(self.ts("frobnicate", cli=True)[0], 2)

    def test_inprocess_runner_matches_cli(self):
        """The in-process runner the other tests use gives the same exit code, stdout and stderr as
        the real CLI: success, failure (stdout reasons, stderr message), usage and argparse exits.
        (Not --help: its wrapping follows the terminal width, which differs in and out of process.)"""
        self.created()
        for args in (("show", "T-101", "--field", "mode"), ("done-check", "T-101"),
                     ("check-ac", "T-101", "AC9", "--evidence", "x"), ("show",)):
            self.assertEqual(self.ts(*args), self.ts(*args, cli=True), args)

    def test_check_ac_needs_evidence(self):
        self.created()
        rc, _, err = self.ts("check-ac", "T-101", "AC1")
        self.assertEqual(rc, 1)
        self.assertIn("evidence", err)
        rc, _, _ = self.ts("check-ac", "T-101", "AC1", "--evidence", "   ")
        self.assertEqual(rc, 1)
        self.ok("check-ac", "T-101", "AC1", "--evidence", "verify RESULT: PASSED")
        body = read(self.path("T-101"))
        self.assertIn("- [x] AC1: first — evidence: verify RESULT: PASSED", body)
        self.ok("check-ac", "T-101", "AC1", "--evidence", "tests/test_x.py passed")    # 0.4.0: re-check replaces
        body = read(self.path("T-101"))
        self.assertIn("- [x] AC1: first — evidence: tests/test_x.py passed", body)
        self.assertIn("re-checked AC1; earlier evidence: verify RESULT: PASSED", body)
        self.ok("add-ac", "T-101", "third")
        self.assertIn("- [ ] AC3: third", read(self.path("T-101")))

    def test_a_typed_ac_label_is_not_duplicated(self):
        self.ok("create", "T-102", "--title", "x", "--ac", "AC1 works: yes", "--ac", "AC2: also",
                "--ac", "ac7) numbered by position", "--ac", "ACME ships")
        self.ok("add-ac", "T-102", "AC5 - more")
        body = read(self.path("T-102"))
        for line in ("- [ ] AC1: works: yes", "- [ ] AC2: also", "- [ ] AC3: numbered by position",
                     "- [ ] AC4: ACME ships", "- [ ] AC5: more"):
            self.assertIn(line, body)
        self.assertNotIn("AC1: AC1", body)
        self.assertNotIn("AC2: AC2", body)
        self.assertEqual(self.ts("add-ac", "T-102", "AC6:")[0], 1)
        rc, _, err = self.ts("create", "T-103", "--title", "x", "--ac", "AC1:  ")
        self.assertEqual(rc, 1)
        self.assertIn("--ac: empty text", err)
        self.assertFalse(os.path.exists(self.path("T-103")))

    def test_refuses_secrets_and_local_paths(self):
        self.created()
        key = "sk_" + "live_" + "Ab3dE5gH7jK9mN1pQ2rS"
        rc, out, err = self.ts("append", "T-101", "evidence", "found " + key, cli=True)
        self.assertEqual(rc, 1)
        self.assertNotIn(key, out + err)
        self.assertNotIn(key, read(self.path("T-101")))
        for bad in ("/private" + "/tmp/x/out.txt", "/Us" + "ers/someone/file"):
            rc, _, err = self.ts("check-ac", "T-101", "AC1", "--evidence", bad)
            self.assertEqual(rc, 1, bad)
        self.assertEqual(self.ts("set", "T-101", "title=line1\nline2")[0], 1)

    def test_refuses_profile_extra_pattern(self):
        prof = dict(LEGACY_PROFILE, secrets={"extraPatterns": [{"name": "acme-token", "regex": r"\bacme_tok_[A-Za-z0-9]{12}\b"}]})
        self.write(".claude/harness-profile.json", json.dumps(prof))
        self.create()
        token = "acme" + "_tok_" + "Zq81Lm0Pw7Rt"
        rc, out, err = self.ts("append", "T-101", "evidence", "saw " + token)
        self.assertEqual(rc, 1)
        self.assertIn("acme-token", err)
        self.assertNotIn(token, out + err + read(self.path("T-101")))

    def test_blocker_and_clear(self):
        self.created()
        self.assertEqual(self.ts("set", "T-101", "status=blocked")[0], 1)
        self.ok("append", "T-101", "blocker", "waiting for the owner")
        self.ok("set", "T-101", "status=blocked")
        self.ok("clear-blocker", "T-101", "--note", "owner replied")
        self.assertEqual(self.field("T-101", "status"), "active")

    def test_lowering_risk_needs_quote(self):
        self.create("T-101", "--risk", "high")
        self.assertEqual(self.ts("set", "T-101", "risk=low")[0], 1)
        self.ok("set", "T-101", "risk=low", "--user-quote", "it is only docs")
        self.assertEqual(self.field("T-101", "risk"), "low")
        self.ok("update", "T-101", "risk=medium")
        self.assertEqual(self.field("T-101", "risk"), "medium")
        self.assertEqual(self.ts("set", "T-101", "verify_result=PASSED")[0], 1)

    # ---------------------------------------------------------------- verify / done

    def test_record_verify_needs_env(self):
        self.created()
        fp = self.ok("fingerprint", "--scope", "T-101").strip()
        base = ["record-verify", "T-101", "--result", "PASSED", "--tiers", "harness=PASSED",
                "--fingerprint", fp, "--head", "none", "--command", "x", "--run-id", "abc"]
        rc, _, err = self.ts(*base)
        self.assertEqual(rc, 1)
        self.assertIn("verify --ticket", err)
        self.assertEqual(self.ts(*base, env={"HARNESS_VERIFY_RUN": "other"})[0], 1)
        self.assertEqual(self.ts(*base, env={"OLD_VERIFY_RUN": "abc"})[0], 1)  # a name without the HARNESS_ prefix is not accepted
        rc, out, err = self.record("T-101")
        self.assertEqual(rc, 0, err)
        self.assertEqual(self.field("T-101", "verify_result"), "PASSED")
        self.assertEqual(self.field("T-101", "verify_run_id"), "run-1")

    def test_hand_edited_verify_fields_refused(self):
        self.readied()
        self.review("T-301")
        self.ok("done-check", "T-301")
        p = self.path("T-301")
        text = read(p).replace("verify_run_id: run-1", "verify_run_id: run-forged")
        with open(p, "w") as f:
            f.write(text)
        rc, out, _ = self.ts("done-check", "T-301")
        self.assertEqual(rc, 1)
        self.assertIn("do not match the last Verification record", out)
        # a FAILED record turned into PASSED by hand
        self.write("src/a.ts", "export const a = 9;\n")
        self.assertEqual(self.record("T-301", result="FAILED", tiers="harness=FAILED", run_id="run-2")[0], 0)
        text = read(p).replace("verify_result: FAILED", "verify_result: PASSED").replace(
            "verify_tier_results: harness=FAILED", "verify_tier_results: harness=PASSED")
        with open(p, "w") as f:
            f.write(text)
        self.assertIn("do not match the last Verification record", self.ts("done-check", "T-301")[1])

    def test_done_check_reasons_then_pass(self):
        self.create("T-101", "--scope", "src", "--tiers", "harness,app")
        self.ok("set", "T-101", "approvals_required=deploy")
        rc, out, _ = self.ts("done-check", "T-101")
        self.assertEqual(rc, 1)
        for reason in ("AC1 is not checked", "AC2 is not checked", "verify_result is none",
                       "tier harness is not run", "tier app is not run", "no verify_fingerprint",
                       "approval deploy has no APPROVED line"):
            self.assertIn(reason, out)
        self.assertEqual(self.ts("set", "T-101", "status=done")[0], 1)
        self.ok("check-ac", "T-101", "AC1", "--evidence", "e1")
        self.ok("check-ac", "T-101", "AC2", "--evidence", "e2")
        self.assertEqual(self.record("T-101", tiers="harness=PASSED")[0], 0)
        fp = self.field("T-101", "verify_fingerprint")
        self.assertEqual(self.record("T-101", tiers="app=PASSED", fp=fp, run_id="run-2")[0], 0)
        self.assertEqual(self.field("T-101", "verify_tier_results"), "harness=PASSED,app=PASSED")
        self.ok("approve", "T-101", "deploy", "--user-quote", "ship it")
        self.ok("append", "T-101", "blocker", "one more thing")
        rc, out, _ = self.ts("done-check", "T-101")
        self.assertIn("blocker is set", out)
        self.ok("clear-blocker", "T-101")
        rc, out, _ = self.ts("done-check", "T-101")
        self.assertIn("no recorded code-reviewer review", out)
        self.review("T-101")
        self.ok("done-check", "T-101")
        # an edit outside scope does not matter; inside scope it does
        self.write("docs/b.md", "# b changed\n")
        self.ok("done-check", "T-101")
        self.write("src/a.ts", "export const a = 2;\n")
        rc, out, _ = self.ts("done-check", "T-101")
        self.assertEqual(rc, 1)
        self.assertIn("tree changed since the last verify", out)
        self.write("src/a.ts", "export const a = 1;\n")
        self.ok("set", "T-101", "status=done-pending")
        # a FAILED verify demotes done-pending and replaces tiers on a new fingerprint
        self.write("src/a.ts", "export const a = 3;\n")
        self.assertEqual(self.record("T-101", result="FAILED", tiers="harness=FAILED", run_id="run-3")[0], 0)
        self.assertEqual(self.field("T-101", "status"), "active")
        self.assertEqual(self.field("T-101", "verify_tier_results"), "harness=FAILED")

    def test_fingerprint_changes_on_edit_and_ignores_work_dir(self):
        self.created()
        fp1 = self.ok("fingerprint").strip()
        self.assertRegex(fp1, r"^sha256:[0-9a-f]{64}$")
        self.ok("append", "T-101", "progress", "noted")  # writes the work folder only
        self.assertEqual(self.ok("fingerprint").strip(), fp1)
        self.write("src/new.ts", "x\n")  # untracked counts
        fp2 = self.ok("fingerprint").strip()
        self.assertNotEqual(fp1, fp2)
        self.write("src/new.ts", "y\n")
        self.assertNotEqual(self.ok("fingerprint").strip(), fp2)
        self.write(".env.local", "A=1\n")  # not ignored here, presence only
        fp3 = self.ok("fingerprint").strip()
        self.write(".env.local", "A=2\n")
        self.assertEqual(self.ok("fingerprint").strip(), fp3)

    def test_archive_and_list(self):
        self.created()
        self.create("T-7")
        self.assertEqual(self.ts("archive", "T-101")[0], 1)
        self.ok("set", "T-101", "status=abandoned")
        self.ok("archive", "T-101")
        self.assertFalse(os.path.exists(self.path("T-101")))
        self.assertTrue(os.path.isfile(self.path("T-101", "archive")))
        self.assertEqual(self.field("T-101", "phase"), "archive")
        rows = json.loads(self.ok("list", "--json"))
        self.assertEqual([r["id"] for r in rows], ["T-7"])
        self.assertEqual(set(rows[0]), {"id", "status", "phase", "risk", "title", "next_action", "verify_result",
                                        "verify_tiers", "depends_on", "claimed_by", "claimed_at", "kind", "parent"})
        self.assertEqual((rows[0]["depends_on"], rows[0]["claimed_by"]), ([], ""))
        self.assertIsInstance(rows[0]["verify_tiers"], list)
        self.assertTrue(rows[0]["verify_tiers"])
        idx = read(os.path.join(self.root, self.WORK, "TICKETS.md"))
        self.assertIn("[T-101](archive/T-101.md)", idx)
        self.assertIn("[T-7](active/T-7.md)", idx)
        out = self.ok("summary", "--max", "5")
        self.assertIn("T-7 active/intake risk=medium verify=none next:", out)
        self.ok("validate", "--all")

    def test_ownership_filters_list_and_summary(self):
        w = self.WORK + "/active/"
        self.ok("create", "T-1", "--title", "Stamped")
        self.assertEqual(self.field("T-1", "owner"), "T")
        self.ok("create", "T-2", "--title", "Theirs", "--owner", "Sam Lee (sam-dev)")
        for tid in ("T-3", "T-4", "T-5"):
            self.ok("create", tid, "--title", "Blank owner")
            self.ok("set", tid, "owner=")
        git(self.root, "add", w + "T-3.md")
        git(self.root, "commit", "-q", "-m", "theirs", "--author", "O <other@example.com>")
        git(self.root, "add", w + "T-1.md", w + "T-2.md", w + "T-4.md")
        git(self.root, "commit", "-q", "-m", "mine")
        ids = lambda *extra: sorted(r["id"] for r in json.loads(self.ok("list", "--json", *extra)))  # noqa: E731
        self.assertEqual(ids(), ["T-1", "T-2", "T-3", "T-4", "T-5"])
        self.assertEqual(ids("--mine"), ["T-1", "T-4", "T-5"])
        out = self.ok("summary", "--max", "5")
        self.assertIn("T-1 active/intake", out)
        self.assertNotIn("T-2 ", out)
        self.assertNotIn("T-3 ", out)
        self.assertIn("2 active tickets of other developers hidden", out)
        self.assertIn("T-2 active/intake", self.ok("summary", "--all-owners"))
        self.write(".claude/switches.local.json", json.dumps({"ticket_owner": "sam-dev, sam@example.com"}))
        self.assertEqual(ids("--mine"), ["T-2", "T-5"])

    def test_validate_flags_hand_edits_and_strays(self):
        self.created()
        p = self.path("T-101")
        text = read(p).replace("risk: medium", "risk: extreme")
        with open(p, "w") as f:
            f.write(text)
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("risk", out)
        self.write(self.WORK + "/active/notes.md", "x\n")
        rc, out, _ = self.ts("validate")
        self.assertIn("stray file", out)
        self.assertEqual(self.ts("list")[0], 1)

    def test_validate_flags_bad_mode(self):
        self.created()
        p = self.path("T-101")
        text = read(p).replace("mode: lean", "mode: yolo")
        with open(p, "w") as f:
            f.write(text)
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("mode 'yolo'", out)

    def test_lock_busy_and_stale(self):
        self.created()
        lock = os.path.join(self.root, self.WORK, ".lock")
        os.mkdir(lock)
        rc, _, err = self.ts("append", "T-101", "progress", "x", cli=True)
        self.assertEqual(rc, 4)
        self.assertIn("lock busy", err)
        old = time.time() - 120
        os.utime(lock, (old, old))
        self.ok("append", "T-101", "progress", "x")
        self.assertFalse(os.path.exists(lock))

    # ---------------------------------------------------------------- ids across branches

    def test_create_refuses_id_held_by_another_branch(self):
        main = git(self.root, "rev-parse", "--abbrev-ref", "HEAD").strip()
        git(self.root, "checkout", "-q", "-b", "other")
        self.create("T-301")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "other")
        git(self.root, "checkout", "-q", main)
        self.assertFalse(os.path.exists(self.path("T-301")))
        rc, _, err = self.ts("create", "T-301", "--title", "clash")
        self.assertEqual(rc, 1)
        self.assertIn("another branch", err)
        self.assertFalse(os.path.exists(self.path("T-301")))
        self.ok("create", "T-302", "--title", "free")

    def test_create_refuses_id_held_by_another_worktree(self):
        other = os.path.join(os.path.dirname(self.root), os.path.basename(self.root) + "-wt")
        git(self.root, "worktree", "add", "-q", "-b", "wtb", other)
        try:
            p = subprocess.run([sys.executable, TOOL, "create", "T-303", "--title", "in wt"], cwd=other,
                               env=clean_env(TICKET_STATE_ROOT=other),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            rc, _, err = self.ts("create", "T-303", "--title", "clash")
            self.assertEqual(rc, 1)
            self.assertIn("another worktree", err)
        finally:
            git(self.root, "worktree", "remove", "--force", other)

    def test_next_id_is_free_and_any_write_rebuilds_the_index(self):
        tid = self.ok("next-id").strip()
        self.assertTrue(re.match(r"^T-\d{14}$", tid), tid)
        self.ok("create", tid, "--title", "stamped")
        again = self.ok("next-id").strip()
        self.assertNotEqual(again, tid)
        self.assertTrue(re.match(r"^T-\d{14}(\d{2})?$", again), again)
        idx = os.path.join(self.root, self.WORK, "TICKETS.md")
        before = read(idx)
        os.remove(idx)
        self.ok("append", tid, "progress", "noted")   # every write regenerates TICKETS.md (reindex is gone)
        self.assertEqual(read(idx), before)


MODES_PROFILE = {
    "paths": {"work": "docs/current/work"},
    "reviewRequiredFrom": "",
    "modes": {"standard": ["src/**"], "strict": ["db/migrations/**"]},
    "verify": {"tierRules": [{"globs": ["src/**"], "tiers": ["app"]},
                             {"globs": ["db/migrations/**"], "tiers": ["db"]}]},
}


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ScopedTierTests(Base):
    """#40: a SCOPED tier (a scoped fallback ran over the changed files only) is not a full pass unless
    every scoped check of the tier opted in with scopedAcceptable (verify passes --scoped-ok)."""

    def scoped(self, *extra, run_id="run-1"):
        if run_id == "run-1":
            self.create("T-301", "--scope", "src")
            self.ok("check-ac", "T-301", "AC1", "--evidence", "e1")
            self.ok("check-ac", "T-301", "AC2", "--evidence", "e2")
            self.review("T-301")
        fp = self.ok("fingerprint", "--scope", "T-301").strip()
        return self.record("T-301", result="SCOPED", tiers="harness=SCOPED", fp=fp, run_id=run_id, extra=extra)

    def test_a_scoped_tier_is_recorded_and_done_check_says_it_is_not_a_full_pass(self):
        rc, out, err = self.scoped()
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.field("T-301", "verify_result"), "SCOPED")
        self.assertEqual(self.field("T-301", "verify_tier_results"), "harness=SCOPED")
        self.ok("validate", "T-301")
        rc, out, _ = self.ts("done-check", "T-301")
        self.assertEqual(rc, 1, out)
        self.assertIn("tier harness is SCOPED", out)
        self.assertIn("not a full pass", out)
        self.assertIn("scopedAcceptable", out)
        self.assertNotIn("ACCEPTED", out)

    def test_scoped_ok_lets_done_check_accept_the_tier(self):
        rc, out, err = self.scoped("--scoped-ok", "harness")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("scoped-ok harness", read(self.path("T-301")))
        rc, out, _ = self.ts("done-check", "T-301")
        self.assertEqual(rc, 0, out)
        self.assertIn("ACCEPTED: tier harness SCOPED", out)
        self.assertIn("done-check T-301: PASS", out)

    def test_scoped_ok_needs_a_tier_recorded_scoped(self):
        self.created()
        self.assertEqual(self.record("T-101", extra=("--scoped-ok", "harness"))[0], 2)
        self.assertEqual(self.record("T-101", result="SCOPED", tiers="harness=SCOPED",
                                     extra=("--scoped-ok", "app"))[0], 2)

    def test_a_later_scoped_run_without_the_opt_in_is_not_accepted(self):
        self.assertEqual(self.scoped("--scoped-ok", "harness")[0], 0)
        self.assertEqual(self.scoped(run_id="run-2")[0], 0)
        rc, out, _ = self.ts("done-check", "T-301")
        self.assertEqual(rc, 1, out)
        self.assertIn("tier harness is SCOPED", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ModeTests(Base):
    PROFILE = MODES_PROFILE

    def test_mode_computed_from_profile_globs(self):
        self.create("T-1", "--scope", "docs")
        self.create("T-2", "--scope", "src")
        self.create("T-3", "--scope", "src,db/migrations")
        self.create("T-4", "--scope", "db/migrations/002_new.sql")  # a file not created yet
        self.assertEqual(self.field("T-1", "mode"), "lean")
        self.assertEqual(self.field("T-2", "mode"), "standard")
        self.assertEqual(self.field("T-3", "mode"), "strict")
        self.assertEqual(self.field("T-4", "mode"), "strict")
        self.assertIn("mode: standard", read(self.path("T-2")))

    def test_mode_is_raise_only(self):
        rc, _, err = self.ts("create", "T-5", "--title", "x", "--scope", "db/migrations", "--mode", "lean")
        self.assertEqual(rc, 1)
        self.assertIn("raise-only", err)
        self.assertFalse(os.path.exists(self.path("T-5")))
        self.create("T-6", "--scope", "docs", "--mode", "strict")
        self.assertEqual(self.field("T-6", "mode"), "strict")
        rc, _, err = self.ts("set", "T-6", "mode=standard")
        self.assertEqual(rc, 1)
        self.assertIn("raise-only", err)
        self.assertEqual(self.ts("set", "T-6", "mode=lean", "--user-quote", "owner said so")[0], 1)
        self.assertEqual(self.field("T-6", "mode"), "strict")
        self.create("T-7", "--scope", "docs")
        self.ok("set", "T-7", "mode=standard")
        self.assertEqual(self.field("T-7", "mode"), "standard")
        self.ok("set", "T-7", "scope_paths=docs,db/migrations")
        self.assertEqual(self.field("T-7", "mode"), "strict")
        self.ok("set", "T-7", "scope_paths=docs", "--user-quote", "drop the migration")  # a smaller scope never lowers the mode
        self.assertEqual(self.field("T-7", "mode"), "strict")
        self.assertEqual(self.ts("set", "T-7", "mode=bogus")[0], 1)

    def test_a_refused_mode_lowering_prints_no_update_and_changes_nothing(self):
        self.create("T-11", "--scope", "docs", "--mode", "strict")
        before = read(self.path("T-11"))
        for args in (("mode=lean",), ("title=New", "mode=standard"), ("mode=lean", "title=New")):
            rc, out, err = self.ts("set", "T-11", *args, cli=True)
            self.assertEqual(rc, 1, args)
            self.assertEqual(out, "", args)
            self.assertNotIn("updated", out + err)
            self.assertIn("refused: modes are raise-only", err)
            self.assertEqual(read(self.path("T-11")), before)

    def test_plan_stop_only_in_strict(self):
        self.create("T-8", "--scope", "src")  # standard
        self.ok("set", "T-8", "phase=implement")
        self.create("T-9", "--scope", "docs")  # lean
        self.ok("set", "T-9", "phase=implement")
        self.create("T-10", "--scope", "db/migrations")  # strict
        self.ok("set", "T-10", "phase=plan")
        rc, _, err = self.ts("set", "T-10", "phase=implement")
        self.assertEqual(rc, 1)
        self.assertIn("approve T-10 plan", err)
        self.ok("approve", "T-10", "plan", "--user-quote", "go")
        self.ok("set", "T-10", "phase=implement")

    def test_done_check_lean(self):
        self.ready("T-20", scope="docs")
        self.assertEqual(self.field("T-20", "mode"), "lean")
        out = self.ts("done-check", "T-20")[1]
        self.assertIn("no recorded code-reviewer review", out)
        self.assertNotIn("verifier", out)
        self.assertNotIn("security-reviewer", out)
        self.assertNotIn("plan", out)
        self.review("T-20")
        self.ok("done-check", "T-20")

    def test_done_check_standard_needs_verifier_pass(self):
        self.ready("T-21", scope="src", tiers="harness=PASSED,app=PASSED")
        self.assertEqual(self.field("T-21", "verify_tiers"), "harness,app")
        self.review("T-21")
        out = self.ts("done-check", "T-21")[1]
        self.assertIn("no recorded verifier review", out)
        self.assertNotIn("security-reviewer", out)
        self.review("T-21", who="verifier", verdict="FAIL")
        self.assertIn("latest verifier review is FAIL, not PASS", self.ts("done-check", "T-21")[1])
        self.review("T-21", who="verifier", verdict="PASS", rnd="2")
        self.ok("done-check", "T-21")
        self.assertIn("verification round 2 by verifier: verdict=PASS", read(self.path("T-21")))

    def test_done_check_strict_needs_security_and_plan(self):
        self.ready("T-22", scope="db/migrations", tiers="harness=PASSED,db=PASSED")
        self.review("T-22")
        self.review("T-22", who="verifier", verdict="PASS")
        out = self.ts("done-check", "T-22")[1]
        self.assertIn("no recorded security-reviewer review", out)
        self.assertIn("mode strict: the plan has no APPROVED line", out)
        self.review("T-22", who="security-reviewer")
        self.assertIn("plan has no APPROVED line", self.ts("done-check", "T-22")[1])
        self.ok("approve", "T-22", "plan", "--user-quote", "go")
        self.ok("done-check", "T-22")

    def test_high_risk_still_needs_security_reviewer_in_lean(self):
        self.ready("T-23", "--risk", "high", scope="docs")
        self.review("T-23")
        self.assertIn("no recorded security-reviewer review", self.ts("done-check", "T-23")[1])
        self.review("T-23", who="security-reviewer")
        self.ok("done-check", "T-23")

    def test_tier_floor(self):
        self.create("T-30", "--scope", "src", "--tiers", "harness")
        self.assertEqual(self.field("T-30", "verify_tiers"), "harness,app")
        self.ok("set", "T-30", "verify_tiers=harness")
        self.assertEqual(self.field("T-30", "verify_tiers"), "harness,app")
        self.ok("set", "T-30", "scope_paths=src,db/migrations")
        self.assertEqual(self.field("T-30", "verify_tiers"), "harness,app,db")
        # a ticket written before the floor existed still has to pass the floor tiers
        self.ready("T-31", scope="docs")
        p = self.path("T-31")
        text = read(p).replace("scope_paths: docs", "scope_paths: src")
        with open(p, "w") as f:
            f.write(text)
        out = self.ts("done-check", "T-31")[1]
        self.assertIn("tier app is not run, not PASSED (tier floor for the scope)", out)


E2E_TIERS = {"e2e": [{"name": "flows", "cmd": ["true"]}]}
MODE_TIERS_PROFILE = dict(MODES_PROFILE, verify=dict(MODES_PROFILE["verify"], tiers=E2E_TIERS,
                                                     modeTiers={"strict": ["e2e"]}))


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ModeTiersTests(Base):
    """verify.modeTiers: the tiers a ticket's mode adds to the required tiers (cumulative)."""
    PROFILE = MODE_TIERS_PROFILE

    def set_profile(self, **verify_extra):
        prof = json.loads(json.dumps(MODE_TIERS_PROFILE))
        prof["verify"].update(verify_extra)
        modes_from = prof["verify"].pop("modesFrom", None)
        if modes_from is not None:
            prof["modesFrom"] = modes_from
        self.write(".claude/harness-profile.json", json.dumps(prof))

    def test_a_strict_ticket_requires_the_mode_tiers(self):
        self.create("T-70", "--scope", "db/migrations")
        self.assertEqual(self.field("T-70", "verify_tiers"), "harness,db,e2e")
        self.assertEqual(self.field("T-70", "required_tiers"), "harness,db,e2e")
        self.ok("check-ac", "T-70", "AC1", "--evidence", "e1")
        self.ok("check-ac", "T-70", "AC2", "--evidence", "e2")
        self.assertEqual(self.record("T-70", tiers="harness=PASSED,db=PASSED")[0], 0)
        out = self.ts("done-check", "T-70")[1]
        self.assertIn("tier e2e is not run, not PASSED", out)
        self.create("T-71", "--scope", "docs")             # lean: no mode tiers
        self.assertEqual(self.field("T-71", "verify_tiers"), "harness")

    def test_raising_the_mode_raises_verify_tiers(self):
        self.create("T-72", "--scope", "docs")
        self.ok("set", "T-72", "mode=strict")
        self.assertEqual(self.field("T-72", "verify_tiers"), "harness,e2e")
        self.assertIn("verify.modeTiers", read(self.path("T-72")))

    def test_mode_tiers_are_cumulative(self):
        self.set_profile(modeTiers={"standard": ["e2e"]})
        self.create("T-73", "--scope", "db/migrations")   # strict also gets standard's tiers
        self.assertEqual(self.field("T-73", "verify_tiers"), "harness,db,e2e")
        self.create("T-74", "--scope", "docs")
        self.assertEqual(self.field("T-74", "verify_tiers"), "harness")

    def test_tiers_added_to_the_profile_later_are_required_at_once(self):
        self.set_profile(modeTiers={})
        self.ready("T-75", scope="db/migrations", tiers="harness=PASSED,db=PASSED")
        self.review("T-75")
        self.review("T-75", who="verifier", verdict="PASS")
        self.review("T-75", who="security-reviewer")
        self.ok("approve", "T-75", "plan", "--user-quote", "go")
        self.ok("done-check", "T-75")
        self.set_profile()
        self.assertEqual(self.field("T-75", "required_tiers"), "harness,db,e2e")
        self.assertIn("tier e2e is not run, not PASSED (verify.modeTiers for mode strict)",
                      self.ts("done-check", "T-75")[1])
        self.set_profile(modesFrom="2999-01-01")           # grandfathered: not held to them
        self.assertEqual(self.field("T-75", "required_tiers"), "harness,db")

    def test_an_unknown_mode_tier_is_named_not_dropped(self):
        self.set_profile(modeTiers={"strict": ["full"]})
        self.create("T-76", "--scope", "db/migrations")
        self.assertEqual(self.field("T-76", "verify_tiers"), "harness,db")
        self.assertIn("verify.modeTiers.strict names tier full", self.ts("done-check", "T-76")[1])


CRITERIA = {"standard": [{"id": "SR-1", "text": "Self-review recorded"}],
            "strict": [{"id": "HR-1", "text": "Enforcement point cited"},
                       {"id": "HR-2", "text": "Secret scan clean"}]}
CRITERIA_PROFILE = dict(MODES_PROFILE, tickets={"requiredCriteria": CRITERIA})


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class RequiredCriteriaTests(Base):
    """tickets.requiredCriteria: project criteria a ticket gets when its mode is set or raised."""
    PROFILE = CRITERIA_PROFILE

    def test_a_strict_ticket_gets_the_criteria_of_its_mode_and_below(self):
        self.create("T-80", "--scope", "db/migrations")
        text = read(self.path("T-80"))
        self.assertIn("- [ ] AC3: [req:SR-1] Self-review recorded", text)
        self.assertIn("- [ ] AC4: [req:HR-1] Enforcement point cited", text)
        self.assertIn("- [ ] AC5: [req:HR-2] Secret scan clean", text)
        self.create("T-81", "--scope", "docs")             # lean: none
        self.assertNotIn("[req:", read(self.path("T-81")))

    def test_raising_the_mode_adds_them_once(self):
        self.create("T-82", "--scope", "docs")
        self.ok("set", "T-82", "mode=standard")
        self.assertIn("AC3: [req:SR-1]", read(self.path("T-82")))
        self.ok("set", "T-82", "mode=strict")
        self.ok("set", "T-82", "next_action=continue")
        text = read(self.path("T-82"))
        self.assertEqual(text.count("[req:SR-1]"), 1)
        self.assertEqual(text.count("[req:HR-1]"), 1)
        self.assertIn("required criterion HR-2 (tickets.requiredCriteria, mode strict)", text)

    def test_done_check_needs_evidence_or_a_reasoned_na(self):
        self.ready("T-83", scope="src", tiers="harness=PASSED,app=PASSED")    # standard
        self.review("T-83")
        self.review("T-83", who="verifier", verdict="PASS")
        out = self.ts("done-check", "T-83")[1]
        self.assertIn("AC3 is not checked", out)
        rc, _, err = self.ts("check-ac", "T-83", "AC3", "--evidence", "n/a")
        self.assertEqual(rc, 1)
        self.assertIn("n/a: <reason>", err)
        self.assertEqual(self.ts("check-ac", "T-83", "AC3", "--evidence", "N/A:")[0], 1)
        self.ok("check-ac", "T-83", "AC3", "--evidence", "n/a: docs-only change, nothing to review")
        self.ok("done-check", "T-83")
        # a hand edit that empties the reason, or removes the criterion, fails the gate
        p = self.path("T-83")
        text = read(p).replace("evidence: n/a: docs-only change, nothing to review", "evidence: n/a")
        with open(p, "w") as f:
            f.write(text)
        rc, out, err = self.ts("done-check", "T-83")
        self.assertIn("AC3 (required SR-1) is n/a without a reason", out, err)
        text = "\n".join(l for l in read(p).split("\n") if "[req:SR-1]" not in l)
        with open(p, "w") as f:
            f.write(text)
        out = self.ts("done-check", "T-83")[1]
        self.assertIn("required criterion SR-1 (tickets.requiredCriteria, mode standard) is missing", out)
        self.assertIn("set T-83 mode=standard", out)
        self.ok("set", "T-83", "mode=standard")                # re-adds it
        self.assertIn("[req:SR-1]", read(p))

    def test_a_typed_marker_cannot_stand_in_for_a_project_criterion(self):
        rc, _, err = self.ts("create", "T-87", "--title", "x", "--scope", "db/migrations",
                             "--ac", "[req:HR-1] trivial")
        self.assertEqual(rc, 1)
        self.assertIn("only ticket-state adds", err)
        self.assertFalse(os.path.exists(self.path("T-87")))
        self.create("T-88", "--scope", "docs")
        rc, _, err = self.ts("add-ac", "T-88", "[req:HR-2] trivial")
        self.assertEqual(rc, 1)
        self.assertIn("only ticket-state adds", err)
        self.ok("add-ac", "T-88", "[req:OTHER-1] a marker the profile does not define stays free text")

    def test_regular_acs_keep_the_old_evidence_rule(self):
        self.create("T-84", "--scope", "docs")
        self.ok("check-ac", "T-84", "AC1", "--evidence", "n/a")

    def test_grandfathered_tickets_get_none(self):
        self.write(".claude/harness-profile.json", json.dumps(dict(CRITERIA_PROFILE, modesFrom="2999-01-01")))
        self.create("T-85", "--scope", "db/migrations")
        self.assertNotIn("[req:", read(self.path("T-85")))
        self.assertNotIn("required criterion", self.ts("done-check", "T-85")[1])

    def test_malformed_entries_are_named(self):
        bad = {"strict": [{"id": "has space", "text": "x"}, {"id": "HR-9"}, "nope"]}
        self.write(".claude/harness-profile.json",
                   json.dumps(dict(MODES_PROFILE, tickets={"requiredCriteria": bad})))
        self.create("T-86", "--scope", "db/migrations")
        out = self.ts("done-check", "T-86")[1]
        self.assertIn("tickets.requiredCriteria.strict entry 1 is malformed", out)
        self.assertIn("tickets.requiredCriteria.strict entry 3 is malformed", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ValidateLayoutTests(Base):
    """validate --all: dot files (.gitkeep) are not stray; tickets.legacyGlob files are history."""
    PROFILE = None
    WORK = "docs/work"

    def test_dot_files_are_ignored_and_temp_files_still_warn(self):
        for where in ("active", "archive"):
            self.write("docs/work/%s/.gitkeep" % where, "")
        self.create("T-1")
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 0, out)
        self.assertNotIn(".gitkeep", out)
        self.write("docs/work/active/.T-1.md.tmp-123", "x")
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 0, out)
        self.assertIn("WARN docs/work/active/.T-1.md.tmp-123: leftover temp file", out)
        self.write("docs/work/active/notes.md", "x\n")
        self.assertEqual(self.ts("validate", "--all")[0], 1)    # other strays still fail

    def test_legacy_glob_files_are_read_only_history(self):
        self.write("docs/work/archive/T-20250101-old-slug.md", "free-form legacy text\n")
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("stray file", out)
        self.write(".claude/harness-profile.json", json.dumps({"tickets": {"legacyGlob": "archive/T-*-*.md"}}))
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 0, out)
        self.assertIn("1 legacy file(s) kept as read-only history", out)
        self.assertEqual(self.ts("show", "T-20250101-old-slug")[0], 2)   # never loaded or written
        self.write("docs/work/active/T-20250102-other.md", "x\n")       # the glob is relative to the work dir
        self.assertEqual(self.ts("validate", "--all")[0], 1)
        self.write(".claude/harness-profile.json",
                   json.dumps({"tickets": {"legacyGlob": ["archive/T-*-*.md", "active/T-*-*.md"]}}))
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 0, out)
        self.assertIn("2 legacy file(s)", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ModesFromTests(Base):
    """Tickets created before the profile's modesFrom keep the pre-mode rules (grandfathering)."""
    PROFILE = dict(MODES_PROFILE, modesFrom="2999-01-01")

    def set_modes_from(self, date):
        self.write(".claude/harness-profile.json", json.dumps(dict(MODES_PROFILE, modesFrom=date)))

    def test_old_strict_ticket_keeps_the_old_rules(self):
        self.ready("T-40", scope="db/migrations", tiers="harness=PASSED,db=PASSED")
        self.assertEqual(self.field("T-40", "mode"), "strict")  # the mode is still computed and stored
        self.ok("set", "T-40", "phase=implement")  # no plan stop
        out = self.ts("done-check", "T-40")[1]
        self.assertIn("no recorded code-reviewer review", out)
        for word in ("verifier", "security-reviewer", "plan"):
            self.assertNotIn(word, out)
        self.review("T-40")
        self.ok("done-check", "T-40")
        self.set_modes_from("2000-01-01")  # the same ticket under modes: verifier, security, plan
        out = self.ts("done-check", "T-40")[1]
        self.assertIn("no recorded verifier review", out)
        self.assertIn("no recorded security-reviewer review", out)
        self.assertIn("mode strict: the plan has no APPROVED line", out)

    def test_old_standard_ticket_needs_no_verifier(self):
        self.ready("T-41", scope="src", tiers="harness=PASSED,app=PASSED")
        self.review("T-41")
        self.ok("done-check", "T-41")
        self.set_modes_from("")  # empty = modes apply to every ticket
        self.assertIn("no recorded verifier review", self.ts("done-check", "T-41")[1])

    def test_old_high_risk_ticket_still_needs_security(self):
        self.ready("T-42", "--risk", "high", scope="docs")
        self.review("T-42")
        self.assertIn("no recorded security-reviewer review", self.ts("done-check", "T-42")[1])
        self.review("T-42", who="security-reviewer")
        self.ok("done-check", "T-42")

    def test_tier_floor_still_applies_to_old_tickets(self):
        self.create("T-43", "--scope", "src", "--tiers", "harness")
        self.assertEqual(self.field("T-43", "verify_tiers"), "harness,app")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class LegacyTicketTests(Base):
    PROFILE = MODES_PROFILE

    def setUp(self):
        super().setUp()
        dest = os.path.join(self.root, self.WORK, "active")
        os.makedirs(dest)
        shutil.copy(os.path.join(FIXTURES, "legacy", "T-1001.md"), dest)
        self.original = read(os.path.join(dest, "T-1001.md"))

    def test_legacy_ticket_reads_unchanged(self):
        self.assertNotIn("\nmode:", self.original)
        self.ok("validate", "--all")
        self.ok("validate", "T-1001")
        self.assertIn("T-1001 active/implement risk=medium", self.ok("list"))
        self.assertEqual(self.field("T-1001", "mode"), "strict")  # absent: computed from the scope
        self.assertEqual(read(self.path("T-1001")), self.original)  # reads never rewrite it
        rc, out, _ = self.ts("done-check", "T-1001")
        self.assertEqual(rc, 1)
        self.assertIn("plan has no APPROVED line", out)
        self.assertIn("AC1 is not checked", out)
        self.assertNotIn("tier db", out)  # the legacy rule for its own files: declared tiers only

    def test_first_write_through_set_adopts_too(self):
        self.ok("set", "T-1001", "next_action=carry on")
        text = read(self.path("T-1001"))
        self.assertIn("\nmode: strict\n", text)
        self.assertIn("verify_tiers: harness,db\n", text)
        self.assertIn("first write by the harness plugin", text)
        self.ok("validate", "T-1001")

    def test_first_write_adds_the_computed_mode(self):
        self.ok("append", "T-1001", "progress", "touched by the plugin")
        text = read(self.path("T-1001"))
        self.assertIn("\nrisk: medium\nmode: strict\nowner: T\n", text)
        self.assertIn("verify_tiers: harness,db\n", text)
        self.assertIn("verify_tiers raised to the tier floor: harness,db", text)
        self.ok("validate", "--all")
        self.assertIn("tier db is not run, not PASSED", self.ts("done-check", "T-1001")[1])

    def test_legacy_ticket_in_ready_and_claim(self):
        """No depends_on / claimed_* lines = no dependencies, unclaimed; reads leave the file alone."""
        rows = json.loads(self.ok("ready", "--json"))
        self.assertEqual([(r["id"], r["depends_on"], r["claimed_by"]) for r in rows], [("T-1001", [], "")])
        self.assertEqual(self.field("T-1001", "depends_on"), "")
        self.ok("validate", "--all")
        self.assertEqual(read(self.path("T-1001")), self.original)
        self.ok("claim", "T-1001")
        text = read(self.path("T-1001"))
        self.assertIn("\nmode: strict\n", text)
        self.assertIn("\nclaimed_by: T\n", text)
        self.assertNotIn("depends_on", text)
        self.ok("release", "T-1001")
        self.assertNotIn("claimed_", read(self.path("T-1001")))
        self.ok("validate", "--all")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class DefaultProfileTests(Base):
    PROFILE = None
    WORK = "docs/work"

    def test_default_work_dir_and_review_always_required(self):
        self.ready("T-1", scope="src")
        self.assertTrue(os.path.isfile(self.path("T-1")))
        self.assertEqual(self.field("T-1", "mode"), "lean")
        self.assertIn("no recorded code-reviewer review", self.ts("done-check", "T-1")[1])
        self.review("T-1")
        self.ok("done-check", "T-1")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class PrefixTests(Base):
    PROFILE = {"ticketPrefix": "MC", "paths": {"work": "work"}}
    WORK = "work"

    def test_prefix_from_profile(self):
        self.ok("create", "MC-5", "--title", "prefixed")
        self.assertTrue(os.path.isfile(self.path("MC-5")))
        self.assertEqual(self.ts("create", "T-5", "--title", "wrong prefix")[0], 2)
        self.assertTrue(re.match(r"^MC-\d{14}$", self.ok("next-id").strip()))
        self.assertIn("MC-5 active/intake", self.ok("list"))
        self.ok("validate", "--all")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class StatsEventTests(Base):
    """ticket_event lines in the stats log: allowlisted tokens only, never the ticket id or text."""

    def events(self, data):
        out = []
        stats_dir = os.path.join(data, "stats")
        for name in sorted(os.listdir(stats_dir)) if os.path.isdir(stats_dir) else []:
            if name.startswith("events-"):
                with open(os.path.join(stats_dir, name)) as fh:
                    out += [json.loads(line) for line in fh if line.strip()]
        return out

    def test_ticket_events(self):
        data = tempfile.mkdtemp(prefix="harness-ts-stats-")
        self.addCleanup(shutil.rmtree, data, True)
        env = {"CLAUDE_PLUGIN_DATA": data}
        self.ts("create", "T-70", "--title", "Secret plan", "--ac", "one", "--scope", "src", env=env)
        self.ts("append", "T-70", "evidence", "REPRODUCED: npm test -> 1 failing", env=env)
        self.ts("append", "T-70", "progress", "ASSUMPTIONS: none left (2 facts)", env=env)
        self.ts("append", "T-70", "progress", "plain progress", env=env)
        self.ts("set", "T-70", "mode=standard", env=env)
        self.ts("done-check", "T-70", env=env)
        self.ready("T-71")
        self.review("T-71")
        self.ts("set", "T-71", "status=done", env=env)
        self.assertEqual(self.ts("set", "T-71", "status=abandoned", env=env)[0], 1)   # done is final:
        # `reopened` is wired (status leaving done) but no transition leaves done today
        got = [(e["event"], e["mode"]) for e in self.events(data)]
        self.assertEqual(got, [("created", "lean"), ("reproduced", "lean"), ("grilled", "lean"),
                               ("mode", "standard"), ("done_check_fail", "standard"), ("done", "lean")])
        with open(os.path.join(data, "stats", os.listdir(os.path.join(data, "stats"))[0])) as fh:
            text = fh.read()
        for leak in ("T-70", "T-71", "Secret plan", "npm test"):
            self.assertNotIn(leak, text)

    def test_stats_switch_off_records_nothing(self):
        data = tempfile.mkdtemp(prefix="harness-ts-stats-")
        self.addCleanup(shutil.rmtree, data, True)
        self.write(".claude/switches.json", json.dumps({"stats": "off"}))
        self.ts("create", "T-72", "--title", "x", "--ac", "one", env={"CLAUDE_PLUGIN_DATA": data})
        self.assertEqual(self.events(data), [])


def _utc(seconds_ago=0):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - seconds_ago))


class LinkBase(Base):
    """Dependencies, claims and ready, on the modes profile (docs lean, src standard,
    db/migrations strict)."""
    PROFILE = MODES_PROFILE

    def mk(self, tid, *extra):
        self.ok("create", tid, "--title", "Ticket " + tid, "--ac", "one", *extra)

    def hand_set(self, tid, key, value):
        """Hand-edit one frontmatter line (add it when absent): states the CLI does not write itself,
        such as another developer's claim, an old claim or a dependency that is done."""
        p = self.path(tid, "archive" if not os.path.isfile(self.path(tid)) else "active")
        text = read(p)
        head, sep, body = text.partition("\n---\n")
        lines = [ln for ln in head.split("\n") if not ln.startswith(key + ":")]
        lines.append("%s: %s" % (key, value))
        with open(p, "w") as f:
            f.write("\n".join(lines) + sep + body)

    def ready_ids(self, *extra):
        return [r["id"] for r in json.loads(self.ok("ready", "--json", *extra))]

    def ready_row(self, tid, *extra):
        return {r["id"]: r for r in json.loads(self.ok("ready", "--json", *extra))}[tid]


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class DependencyTests(LinkBase):

    def test_depend_add_remove_and_file_shape(self):
        self.mk("T-1")
        self.mk("T-2")
        self.assertNotIn("depends_on", read(self.path("T-2")))  # absent until set
        self.ok("depend", "T-2", "--on", "T-1")
        self.assertIn("\ndepends_on: T-1\n", read(self.path("T-2")))
        self.assertEqual(self.field("T-2", "depends_on"), "T-1")
        rows = {r["id"]: r for r in json.loads(self.ok("list", "--json"))}
        self.assertEqual(rows["T-2"]["depends_on"], ["T-1"])
        self.assertEqual(self.ts("depend", "T-2", "--on", "T-1")[0], 1)  # already there
        self.ok("depend", "T-2", "--on", "T-1", "--remove")
        self.assertNotIn("depends_on", read(self.path("T-2")))
        self.assertIn("dependency removed: T-1", read(self.path("T-2")))
        self.assertEqual(self.ts("depend", "T-2", "--on", "T-1", "--remove")[0], 1)
        self.assertEqual(self.ts("depend", "T-2", "--on", "X-1")[0], 2)
        self.ok("validate", "--all")

    def test_cycles_are_refused(self):
        for tid in ("T-1", "T-2", "T-3"):
            self.mk(tid)
        self.ok("depend", "T-1", "--on", "T-2")
        self.ok("depend", "T-2", "--on", "T-3")
        before = read(self.path("T-3"))
        rc, _, err = self.ts("depend", "T-3", "--on", "T-1")
        self.assertEqual(rc, 1)
        self.assertIn("dependency cycle refused: T-3 → T-1 → T-2 → T-3", err)
        self.assertEqual(read(self.path("T-3")), before)
        rc, _, err = self.ts("depend", "T-3", "--on", "T-3")
        self.assertEqual(rc, 1)
        self.assertIn("itself", err)
        self.ok("depend", "T-3", "--on", "T-4,T-5")  # unknown ids warn but are kept
        self.assertEqual(self.field("T-3", "depends_on"), "T-4,T-5")

    def test_unknown_dependency_warns(self):
        self.mk("T-1")
        rc, out, err = self.ts("depend", "T-1", "--on", "T-99")
        self.assertEqual(rc, 0)
        self.assertIn("WARN T-1: no ticket T-99", err)
        out = self.ok("validate", "--all")
        self.assertIn("WARN T-1 depends on T-99", out)
        self.assertEqual(self.ready_ids(), [])

    def test_validate_flags_a_hand_made_cycle_and_bad_entries(self):
        for tid in ("T-1", "T-2", "T-3"):
            self.mk(tid)
        self.hand_set("T-1", "depends_on", "T-2")
        self.hand_set("T-2", "depends_on", "T-1")
        rc, out, _ = self.ts("validate", "--all")
        self.assertEqual(rc, 1)
        self.assertIn("ERROR dependency cycle: T-1 → T-2 → T-1", out)
        self.assertEqual(out.count("dependency cycle"), 1)
        self.hand_set("T-3", "depends_on", "T-3")
        self.assertIn("depends_on names the ticket itself", self.ts("validate", "T-3")[2])
        self.hand_set("T-3", "depends_on", "nope")
        self.assertEqual(self.ts("validate", "T-3")[0], 1)
        self.hand_set("T-3", "claimed_by", "Someone")
        self.hand_set("T-3", "depends_on", "T-1")
        self.assertIn("claimed_by and claimed_at", self.ts("validate", "T-3")[2])

    def test_depend_refused_on_a_closed_ticket(self):
        self.mk("T-1")
        self.mk("T-2")
        self.ok("set", "T-1", "status=abandoned")
        self.assertEqual(self.ts("depend", "T-1", "--on", "T-2")[0], 1)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ClaimTests(LinkBase):

    def test_claim_refresh_and_release(self):
        self.mk("T-1")
        self.assertNotIn("claimed_", read(self.path("T-1")))
        self.ok("claim", "T-1")
        self.assertEqual(self.field("T-1", "claimed_by"), "T")
        self.assertRegex(self.field("T-1", "claimed_at"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("claimed: T", self.ok("summary"))
        self.assertIn("claimed: T", self.ok("list"))
        self.assertEqual(json.loads(self.ok("list", "--json"))[0]["claimed_by"], "T")
        self.ok("claim", "T-1")
        self.assertIn("claim refreshed by T", read(self.path("T-1")))
        self.ok("release", "T-1")
        self.assertNotIn("\nclaimed_", read(self.path("T-1")))
        self.assertIn("claim by T released", read(self.path("T-1")))
        self.assertEqual(self.ts("release", "T-1")[0], 1)
        self.ok("validate", "--all")

    def test_another_developers_fresh_claim_needs_force_and_a_reason(self):
        self.mk("T-1")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc(3600))
        before = read(self.path("T-1"))
        rc, _, err = self.ts("claim", "T-1")
        self.assertEqual(rc, 1)
        self.assertIn("claimed by Other Dev", err)
        self.assertEqual(self.ts("claim", "T-1", "--force")[0], 1)  # no --reason
        self.assertEqual(read(self.path("T-1")), before)
        self.ok("claim", "T-1", "--force", "--reason", "they are on leave")
        text = read(self.path("T-1"))
        self.assertIn("claim taken over from Other Dev", text)
        self.assertIn("with --force: they are on leave", text)
        self.assertEqual(self.field("T-1", "claimed_by"), "T")

    def test_a_stale_claim_is_taken_over_without_force(self):
        self.mk("T-1")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc(25 * 3600))
        self.assertEqual(self.ts("claim", "T-1", "--stale-hours", "48")[0], 1)  # not stale at 48 h
        self.assertTrue(self.ready_row("T-1", "--all")["claim_stale"])
        self.ok("claim", "T-1")  # default window 24 h
        self.assertIn("stale claim by Other Dev", read(self.path("T-1")))
        self.assertEqual(self.field("T-1", "claimed_by"), "T")
        self.assertEqual(self.ts("claim", "T-1", "--stale-hours", "0")[0], 2)

    def test_release_of_another_developers_claim_needs_force(self):
        self.mk("T-1")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc())
        self.assertEqual(self.ts("release", "T-1")[0], 1)
        self.assertEqual(self.ts("release", "T-1", "--force")[0], 1)
        self.ok("release", "T-1", "--force", "--reason", "agreed in standup")
        self.assertIn("claim by Other Dev released by T with --force: agreed in standup", read(self.path("T-1")))

    def test_closing_releases_the_claim_and_closed_tickets_refuse_claims(self):
        self.mk("T-1")
        self.ok("claim", "T-1")
        self.ok("set", "T-1", "status=abandoned")
        self.assertNotIn("\nclaimed_", read(self.path("T-1")))
        self.assertIn("claim by T released (ticket abandoned)", read(self.path("T-1")))
        self.assertEqual(self.ts("claim", "T-1")[0], 1)

    def test_claim_uses_the_ticket_owner_switch(self):
        self.write(".claude/switches.local.json", json.dumps({"ticket_owner": "dev-one, one@example.com"}))
        self.mk("T-1")
        self.ok("claim", "T-1")
        self.assertEqual(self.field("T-1", "claimed_by"), "dev-one")

    def test_claim_warns_about_unfinished_dependencies(self):
        self.mk("T-1")
        self.mk("T-2")
        self.ok("depend", "T-2", "--on", "T-1")
        rc, _, err = self.ts("claim", "T-2")
        self.assertEqual(rc, 0)
        self.assertIn("depends on unfinished tickets: T-1 (active)", err)

    def test_claim_reason_is_checked(self):
        self.mk("T-1")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc())
        self.assertEqual(self.ts("claim", "T-1", "--force", "--reason", "see /private/tmp/notes")[0], 1)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ReadyTests(LinkBase):

    def test_ready_waits_for_dependencies(self):
        self.mk("T-1")
        self.mk("T-2")
        self.mk("T-3")
        self.ok("depend", "T-2", "--on", "T-1")
        self.ok("depend", "T-3", "--on", "T-2")
        self.assertEqual(self.ready_ids(), ["T-1"])
        self.hand_set("T-1", "status", "done")
        self.assertEqual(self.ready_ids(), ["T-2"])
        self.hand_set("T-2", "status", "abandoned")  # abandoned does not satisfy a dependency
        self.assertEqual(self.ready_ids(), [])
        self.assertIn("nothing ready", self.ok("ready"))

    def test_ready_sorts_by_risk_then_mode_then_age(self):
        self.mk("T-1", "--risk", "low", "--scope", "docs")
        self.mk("T-2", "--risk", "medium", "--scope", "docs")
        self.mk("T-3", "--risk", "medium", "--scope", "db/migrations")
        self.mk("T-4", "--risk", "high", "--scope", "docs")
        self.mk("T-5", "--risk", "medium", "--scope", "docs")
        self.hand_set("T-5", "created", "2026-01-01T00:00:00Z")
        rows = json.loads(self.ok("ready", "--json"))
        self.assertEqual([r["id"] for r in rows], ["T-4", "T-3", "T-5", "T-2", "T-1"])
        self.assertEqual(rows[1]["mode"], "strict")
        self.assertEqual(set(rows[0]), {"id", "title", "status", "phase", "risk", "mode", "owner", "created",
                                        "depends_on", "claimed_by", "claimed_at", "claim_stale", "next_action",
                                        "kind", "parent"})
        self.assertTrue(self.ok("ready").startswith("T-4 risk=high mode=lean active/intake"))

    def test_ready_skips_blocked_awaiting_and_closed(self):
        for tid in ("T-1", "T-2", "T-3", "T-4"):
            self.mk(tid)
        self.ok("append", "T-1", "blocker", "waiting on a vendor")
        self.ok("set", "T-1", "status=blocked")
        self.ok("set", "T-2", "status=awaiting-approval")
        self.ok("set", "T-3", "status=abandoned")
        self.assertEqual(self.ready_ids(), ["T-4"])

    def test_ready_and_claims(self):
        for tid in ("T-1", "T-2", "T-3"):
            self.mk(tid)
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc(60))
        self.hand_set("T-2", "claimed_by", "Other Dev")
        self.hand_set("T-2", "claimed_at", _utc(30 * 3600))
        self.ok("claim", "T-3")
        rows = {r["id"]: r for r in json.loads(self.ok("ready", "--json"))}
        self.assertEqual(sorted(rows), ["T-2", "T-3"])  # T-1: fresh claim of another developer
        self.assertTrue(rows["T-2"]["claim_stale"])
        self.assertFalse(rows["T-3"]["claim_stale"])
        self.assertIn("stale claimed: Other Dev", self.ok("ready"))
        self.assertEqual(sorted(self.ready_ids("--all")), ["T-2", "T-3"])

    def test_mine_and_all(self):
        self.mk("T-1")
        self.mk("T-2", "--owner", "Other Dev (other-dev)")
        self.mk("T-3", "--owner", "Other Dev (other-dev)")
        self.ok("claim", "T-3")
        self.assertEqual(self.ready_ids(), ["T-1", "T-3"])
        self.assertEqual(self.ready_ids("--mine"), ["T-1", "T-3"])
        self.assertEqual(self.ready_ids("--all"), ["T-1", "T-2", "T-3"])
        self.assertEqual(self.ts("ready", "--mine", "--all")[0], 2)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ClaimStaleProfileTests(LinkBase):
    """tickets.claimStaleHours from the profile sets the default stale window; --stale-hours wins."""

    def test_profile_claim_stale_hours(self):
        self.write(".claude/harness-profile.json", json.dumps(dict(MODES_PROFILE, tickets={"claimStaleHours": 2})))
        self.mk("T-1")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc(3 * 3600))
        self.assertTrue(self.ready_row("T-1", "--all")["claim_stale"])
        self.assertEqual(self.ts("claim", "T-1", "--stale-hours", "48")[0], 1)  # the flag wins
        self.ok("claim", "T-1")                                                   # 3 h > 2 h: stale
        self.assertEqual(self.field("T-1", "claimed_by"), "T")

    def test_a_bad_profile_value_falls_back_to_24_hours(self):
        self.write(".claude/harness-profile.json", json.dumps(dict(MODES_PROFILE, tickets={"claimStaleHours": "2"})))
        self.mk("T-1")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc(3 * 3600))
        self.assertEqual(self.ts("claim", "T-1")[0], 1)                          # 3 h < 24 h: fresh


SESSION_ENV = "CLAUDE_CODE_SESSION_ID"   # Claude Code sets it for Bash commands


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class SessionTicketTests(LinkBase):
    """create, and set with a phase, mark the ticket as this Claude Code session's ticket
    (stats.note_session_ticket) so the status line attributes the session's cost to it; nothing
    without a session id or with the stats switch off. The session id is set (or removed) per call,
    so a developer's own session does not change the result."""

    def setUp(self):
        super().setUp()
        self.data = tempfile.mkdtemp(prefix="harness-ts-sess-")
        self.addCleanup(shutil.rmtree, self.data, True)

    def run_ts(self, *args, session="sess-ts-1"):
        e = clean_env(TICKET_STATE_ROOT=self.root, CLAUDE_PLUGIN_DATA=self.data)
        e.pop(SESSION_ENV, None)
        if session:
            e[SESSION_ENV] = session
        rc, out, err = run_tool_inprocess(TOOL, args, e, self.root)
        self.assertEqual(rc, 0, "%s -> %s %s" % (args, out, err))

    def marked(self, session="sess-ts-1"):
        sys.path.insert(0, os.path.join(PLUGIN, "lib"))
        try:
            from harness_lib import stats
        finally:
            sys.path.pop(0)
        path = os.path.join(self.data, stats.SESSION_TICKET_FILE)
        if not os.path.isfile(path):
            return None
        with open(path) as fh:
            data = json.load(fh)
        self.assertNotIn(session, json.dumps(data))                  # the session id is hashed
        return (data.get(stats.short_hash(session)) or {}).get("ticket")

    def test_create_and_phase_mark_the_session_ticket(self):
        self.run_ts("create", "T-1", "--title", "One", "--ac", "a")
        self.assertEqual(self.marked(), "T-1")
        self.run_ts("create", "T-2", "--title", "Two", "--ac", "a")
        self.assertEqual(self.marked(), "T-2")
        self.run_ts("set", "T-1", "next_action=later")                 # no phase: no change
        self.assertEqual(self.marked(), "T-2")
        self.run_ts("set", "T-1", "phase=plan")
        self.assertEqual(self.marked(), "T-1")

    def test_no_session_id_or_stats_off_writes_nothing(self):
        self.run_ts("create", "T-1", "--title", "One", "--ac", "a", session=None)
        self.assertIsNone(self.marked())
        self.write(".claude/switches.local.json", json.dumps({"stats": "off"}))
        self.run_ts("create", "T-2", "--title", "Two", "--ac", "a")
        self.run_ts("set", "T-2", "phase=plan")
        self.assertIsNone(self.marked())


# ---------------------------------------------------------------- 0.3.1: CLI usability (#33 #46 #58 #59 #62 #63)

def set_profile(test, prof):
    test.write(os.path.join(".claude", "harness-profile.json"), json.dumps(prof))


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class UsageExampleTests(Base):
    """#33: an argument error prints one full, correct example line for that subcommand."""
    PROFILE = LEGACY_PROFILE

    def test_positional_review_args_print_the_review_example(self):
        self.readied()
        for args in (("review", "T-301", "code-reviewer", "no-blocking", "none"),   # positional (the report)
                     ("review", "T-301", "--verdict", "no-blocking", "--findings", "none"),  # no --reviewer
                     ("review", "T-301", "--reviewer", "me", "--verdict", "no-blocking", "--findings", "x")):
            rc, _, err = self.ts(*args, cli=True)
            self.assertEqual(rc, 2, args)
            ex = [ln for ln in err.splitlines() if ln.startswith("example: ")]
            self.assertEqual(len(ex), 1, err)
            for part in ("ticket-state review T-", "--reviewer code-reviewer", "--verdict no-blocking", "--findings"):
                self.assertIn(part, ex[0])

    def test_other_subcommands_name_their_own_example(self):
        self.created()
        rc, _, err = self.ts("check-ac", "T-101", "AC1", "extra", cli=True)
        self.assertEqual(rc, 2)
        self.assertIn("example: ticket-state check-ac T-", err)
        rc, _, err = self.ts("set", "T-101", "nokey")
        self.assertEqual(rc, 2)
        self.assertIn("example: ticket-state set T-", err)
        rc, _, err = self.ts("record-verify", "T-101")  # only verify --ticket records: no line to copy
        self.assertEqual(rc, 2)
        self.assertIn("example: verify --ticket T-12", err)
        rc, _, err = self.ts("check-ac", "T-101", "AC1")  # a precondition failure (exit 1) prints no example
        self.assertEqual(rc, 1)
        self.assertNotIn("example:", err)

    def test_the_example_uses_the_profile_prefix(self):
        set_profile(self, {"ticketPrefix": "MC", "paths": {"work": "w"}})
        rc, _, err = self.ts("review", "MC-1", "--verdict", "x")
        self.assertEqual(rc, 2)
        self.assertIn("example: ticket-state review MC-", err)

    def test_every_example_parses_and_every_command_has_one(self):
        code = ("import importlib.machinery, importlib.util, json, re, shlex, sys\n"
                "ld = importlib.machinery.SourceFileLoader('ts_mod', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(importlib.util.spec_from_loader('ts_mod', ld))\n"
                "ld.exec_module(m)\n"
                "bad = []\n"
                "for cmd, ex in m.EXAMPLES.items():\n"
                "    args = shlex.split(ex)\n"
                "    if args[:1] != ['ticket-state'] or args[1] != cmd:\n"
                "        bad.append([cmd, 'not a ticket-state line'])\n"
                "        continue\n"
                "    if re.search(r'(?<![A-Za-z0-9])T-\\d', m.example(cmd, 'MC')):\n"
                "        bad.append([cmd, 'T- left with prefix MC'])\n"
                "    try:\n"
                "        m.build_parser().parse_args(args[1:])\n"
                "    except m.TsError as e:\n"
                "        bad.append([cmd, e.msg])\n"
                "print(json.dumps({'bad': bad, 'missing': sorted(set(m.HANDLERS) - set(m.EXAMPLES) - set(m.NO_EXAMPLE))}))\n")
        p = subprocess.run([sys.executable, "-c", code, TOOL], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, env=clean_env())
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout), {"bad": [], "missing": []})


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class HelpTests(Base):
    """#58: --help names the accepted values of each argument."""
    PROFILE = LEGACY_PROFILE

    def help(self, *cmd):
        rc, out, err = self.ts(*cmd, "--help", env={"COLUMNS": "200"})
        self.assertEqual(rc, 0, err)
        return " ".join(out.split())

    def test_formats_are_in_the_help(self):
        self.assertIn("AC<k>", self.help("check-ac"))
        rv = self.help("review")
        for part in ("--round N", "integer", "no-blocking|blocking-open", "PASS|FAIL|PARTIAL", "tickets.reviewers",
                     "harness:", "case"):
            self.assertIn(part, rv)
        self.assertIn("example: ticket-state review", rv)
        ap = self.help("approve")
        self.assertIn("waive-<tier>", ap)
        self.assertIn("only with a waive-<tier>", ap)
        self.assertIn("--note", self.help("clear-blocker"))
        self.assertIn("--mine", self.help("validate"))
        self.assertIn("idStyle", self.help("next-id"))
        top = self.help()
        for cmd in ("next-id", "clear-blocker", "review", "validate", "AC<k>"):
            self.assertIn(cmd, top)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ReviewerNameTests(Base):
    """#63: plugin agent names and verdict case are folded to the stored (canonical) form."""
    PROFILE = MODES_PROFILE

    def test_plugin_prefixed_names_and_any_case_verdicts(self):
        self.ready("T-1", scope="src", tiers="harness=PASSED,app=PASSED")
        self.ok("review", "T-1", "--reviewer", "harness:code-reviewer", "--verdict", "No-Blocking", "--findings", "none")
        self.ok("review", "T-1", "--reviewer", "harness:verifier", "--verdict", "pass", "--findings", "none")
        text = read(self.path("T-1"))
        self.assertIn("by code-reviewer: verdict=no-blocking fingerprint=", text)
        self.assertIn("by verifier: verdict=PASS fingerprint=", text)
        self.assertNotIn("harness:", text)
        self.ok("done-check", "T-1")

    def test_unknown_names_and_words_are_still_refused(self):
        self.ready("T-1", scope="docs")
        for who, verdict in (("harness:nobody", "no-blocking"), ("nobody:", "no-blocking"),
                             ("code-reviewer", "lgtm"), ("verifier", "no-blocking"), ("code-reviewer", "PASS")):
            self.assertEqual(self.ts("review", "T-1", "--reviewer", who, "--verdict", verdict, "--findings", "x")[0], 2,
                             (who, verdict))
        self.assertNotIn("verdict=", read(self.path("T-1")))


REVIEWERS_PROFILE = dict(MODES_PROFILE, tickets={"reviewers": [
    "architecture-critic",                                   # no modes: required in every mode
    {"name": "perf-critic", "modes": ["strict"]},             # required in strict only
    {"name": "docs-critic", "modes": []},                     # accepted, never required
]})


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ProjectReviewerTests(Base):
    """#33: profile tickets.reviewers: accepted by review, counted by done-check where required."""
    PROFILE = REVIEWERS_PROFILE

    def test_a_listed_reviewer_is_required_like_the_built_in_ones(self):
        self.ready("T-1", scope="docs")  # lean
        self.review("T-1")
        out = self.ts("done-check", "T-1")[1]
        self.assertIn("no recorded architecture-critic review", out)
        self.assertIn("review T-1 --reviewer architecture-critic", out)
        self.assertNotIn("perf-critic", out)
        self.assertNotIn("docs-critic", out)
        self.review("T-1", who="architecture-critic", verdict="blocking-open")
        self.assertIn("latest architecture-critic review has blocking findings open", self.ts("done-check", "T-1")[1])
        self.ok("review", "T-1", "--reviewer", "harness:architecture-critic", "--round", "2", "--verdict", "NO-BLOCKING",
                "--findings", "none")
        self.assertIn("code-review round 2 by architecture-critic: verdict=no-blocking", read(self.path("T-1")))
        self.ok("done-check", "T-1")
        self.write("docs/b.md", "# b2\n")
        self.assertEqual(self.record("T-1", run_id="run-2", tree="yes")[0], 0)
        self.assertIn("architecture-critic review is of an older tree", self.ts("done-check", "T-1")[1])

    def test_modes_decide_where_a_reviewer_is_required(self):
        self.ready("T-2", scope="db/migrations", tiers="harness=PASSED,db=PASSED")  # strict
        for who, verdict in (("code-reviewer", "no-blocking"), ("verifier", "PASS"), ("security-reviewer", "no-blocking"),
                             ("architecture-critic", "no-blocking")):
            self.review("T-2", who=who, verdict=verdict)
        self.ok("approve", "T-2", "plan", "--user-quote", "go")
        out = self.ts("done-check", "T-2")[1]
        self.assertIn("no recorded perf-critic review", out)
        self.assertNotIn("docs-critic", out)
        self.review("T-2", who="perf-critic")
        self.review("T-2", who="docs-critic", verdict="blocking-open")  # accepted, never required
        self.ok("done-check", "T-2")

    def test_project_reviewers_take_the_reviewer_verdict_words(self):
        self.ready("T-3", scope="docs")
        self.assertEqual(self.ts("review", "T-3", "--reviewer", "architecture-critic", "--verdict", "PASS",
                                 "--findings", "x")[0], 2)
        fp = self.ok("fingerprint", "--scope", "T-3").strip()
        forged = "code-review round 1 by architecture-critic: verdict=no-blocking fingerprint=%s findings: none" % fp
        self.assertEqual(self.ts("append", "T-3", "evidence", forged)[0], 1)

    def test_grandfathered_tickets_do_not_need_them(self):
        set_profile(self, dict(REVIEWERS_PROFILE, modesFrom="2999-01-01"))
        self.ready("T-4", scope="docs")
        self.review("T-4")
        self.ok("done-check", "T-4")

    def test_malformed_entries_are_named_and_never_accepted(self):
        set_profile(self, dict(MODES_PROFILE, tickets={"reviewers": [
            "Bad Name", {"name": "verifier"}, {"name": "x", "modes": ["huge"]}, {"modes": ["lean"]}, "fine-critic"]}))
        self.ready("T-5", scope="docs")
        self.review("T-5")
        self.review("T-5", who="fine-critic")
        out = self.ts("done-check", "T-5")[1]
        for n in (1, 2, 3, 4):
            self.assertIn("tickets.reviewers entry %d is malformed" % n, out)
        self.assertNotIn("entry 5", out)
        self.assertEqual(self.ts("review", "T-5", "--reviewer", "Bad Name", "--verdict", "no-blocking",
                                 "--findings", "x")[0], 2)

    def test_without_the_key_a_project_name_is_refused(self):
        set_profile(self, MODES_PROFILE)
        self.ready("T-6", scope="docs")
        self.assertEqual(self.ts("review", "T-6", "--reviewer", "architecture-critic", "--verdict", "no-blocking",
                                 "--findings", "x")[0], 2)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class BlockerMessageTests(Base):
    """#46: `set blocker=` names the command that clears a blocker; --note stays optional."""
    PROFILE = LEGACY_PROFILE

    def test_set_blocker_names_clear_blocker(self):
        self.created()
        rc, _, err = self.ts("set", "T-101", "blocker=")
        self.assertEqual(rc, 1)
        self.assertIn("clear-blocker T-101 --note", err)
        self.assertIn("append T-101 blocker", err)
        self.ok("append", "T-101", "blocker", "a host tool is missing")
        self.ok("clear-blocker", "T-101")
        self.assertEqual(self.field("T-101", "blocker"), "none")
        self.assertIn("CLEARED: a host tool is missing", read(self.path("T-101")))


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class UtcTests(LinkBase):
    """#59: no naive utcnow(); timestamps stay `YYYY-MM-DDTHH:MM:SSZ` and claim ages still work."""

    def test_no_utcnow_left(self):
        for path in (os.path.join(PLUGIN, "bin", "ticket-state"), os.path.join(PLUGIN, "bin", "harness-eval"),
                     os.path.join(HERE, "test_stats.py")):          # 0.4.0: tests live in dev/tests
            self.assertNotIn("utcnow(", read(path), path)

    def test_no_deprecation_warning_and_the_format_holds(self):
        def run(*args):
            p = subprocess.run([sys.executable, "-W", "error::DeprecationWarning", TOOL, *args], cwd=self.root,
                               env=clean_env(TICKET_STATE_ROOT=self.root), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
            self.assertEqual(p.returncode, 0, (args, p.stderr))
            self.assertNotIn("Warning", p.stderr)
            return p.stdout
        run("create", "T-1", "--title", "x", "--ac", "a")
        run("claim", "T-1")
        run("ready", "--json")
        self.assertRegex(self.field("T-1", "created"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.hand_set("T-1", "claimed_by", "Other Dev")
        self.hand_set("T-1", "claimed_at", _utc(30 * 3600))
        self.assertTrue(self.ready_row("T-1", "--all")["claim_stale"])


SEQ_PROFILE = {"paths": {"work": "w"}, "tickets": {"idStyle": "sequential"}}


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class SequentialIdTests(Base):
    """#62: tickets.idStyle "sequential": next-id is <prefix>-<max+1> over this checkout and the other
    worktrees, free on every branch; the default stays the timestamp id."""
    PROFILE = SEQ_PROFILE
    WORK = "w"

    def nid(self):
        return self.ok("next-id").strip()

    def test_first_and_next(self):
        self.assertEqual(self.nid(), "T-1")
        self.ok("create", "T-7", "--title", "seven")
        self.assertEqual(self.nid(), "T-8")
        self.ok("create", "T-9", "--title", "nine")
        self.ok("set", "T-9", "status=abandoned")
        self.ok("archive", "T-9")
        self.assertEqual(self.nid(), "T-10")

    def test_zero_padding_is_kept_and_timestamp_ids_are_ignored(self):
        self.ok("create", "T-007", "--title", "padded")
        self.ok("create", "T-20261210120000", "--title", "an old timestamp id")
        self.assertEqual(self.nid(), "T-008")

    def test_other_worktrees_and_branches_count(self):
        self.ok("create", "T-3", "--title", "here")
        other = os.path.join(os.path.dirname(self.root), os.path.basename(self.root) + "-wt")
        git(self.root, "worktree", "add", "-q", "-b", "wtb", other)
        try:
            _write(other, "w/active/T-12.md", read(self.path("T-3")).replace("T-3", "T-12"))
            self.assertEqual(self.nid(), "T-13")
        finally:
            git(self.root, "worktree", "remove", "--force", other)
        self.assertEqual(self.nid(), "T-4")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "T-3")
        main = git(self.root, "rev-parse", "--abbrev-ref", "HEAD").strip()
        git(self.root, "checkout", "-q", "-b", "other")
        self.ok("create", "T-4", "--title", "on another branch")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "other")
        git(self.root, "checkout", "-q", main)
        self.assertEqual(self.nid(), "T-5")  # T-4 is taken on another branch

    def test_prefix_and_unknown_style(self):
        set_profile(self, dict(SEQ_PROFILE, ticketPrefix="MC"))
        self.assertEqual(self.nid(), "MC-1")
        set_profile(self, {"paths": {"work": "w"}, "tickets": {"idStyle": "seq"}})
        rc, out, err = self.ts("next-id")
        self.assertEqual(rc, 0)
        self.assertRegex(out.strip(), r"^T-\d{14}$")
        self.assertIn("tickets.idStyle", err)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ValidateMineTests(LinkBase):
    """validate --mine: only the tickets I own or have claimed (git user / ticket_owner); skipped in CI."""

    def break_risk(self, tid):
        p = self.path(tid)
        text = read(p)
        with open(p, "w") as f:
            f.write(text.replace("risk: medium", "risk: extreme"))

    def test_only_my_tickets_are_checked(self):
        self.mk("T-1")                                    # mine (owner T)
        self.mk("T-2", "--owner", "Other Dev")            # theirs
        self.mk("T-3", "--owner", "Other Dev")            # theirs, claimed by me
        self.ok("claim", "T-3")
        self.break_risk("T-2")
        rc, out, _ = self.ts("validate", "--mine")
        self.assertEqual(rc, 0, out)
        self.assertIn("validate: 2 ticket file(s), 0 problem(s)", out)
        self.assertEqual(self.ts("validate", "--all")[0], 1)
        self.break_risk("T-3")
        rc, out, _ = self.ts("validate", "--mine")
        self.assertEqual(rc, 1)
        self.assertIn("T-3", out)
        self.assertNotIn("T-2", out)

    def test_a_broken_file_of_mine_is_still_found(self):
        self.mk("T-1")
        self.mk("T-2", "--owner", "Other Dev")
        for tid in ("T-1", "T-2"):
            p = self.path(tid)
            text = read(p)
            with open(p, "w") as f:
                f.write(text.replace("\n---\n", "\n", 1))   # no closing ---: unparseable
        rc, out, _ = self.ts("validate", "--mine")
        self.assertEqual(rc, 1)
        self.assertIn("T-1.md", out)
        self.assertNotIn("T-2.md", out)

    def test_skipped_in_ci_and_not_combined(self):
        self.mk("T-1")
        self.break_risk("T-1")
        rc, out, _ = self.ts("validate", "--mine", env={"CI": "true"})
        self.assertEqual(rc, 0)
        self.assertIn("skipped in CI", out)
        self.assertEqual(self.ts("validate", "--mine")[0], 1)
        self.assertEqual(self.ts("validate", "--mine", "--all")[0], 2)
        self.assertEqual(self.ts("validate", "T-1", "--mine")[0], 2)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class MergedTests(Base):
    """A ticket whose verified content landed on a main branch passes done-check after later
    changes to the same files (squash or merge commit), and `merged --apply` closes it.
    Taken from PR #83, with a time budget, a lock-free listing and --others."""
    PROFILE = dict(LEGACY_PROFILE, mainBranches=["main"])
    # The gate's default merge budget is 4 s of wall time: on a loaded machine the proof can run out
    # of time and the ticket is (correctly) "not proven". Tests that expect a proof give it room, so
    # they never depend on machine load; test_out_of_time_is_not_proven_never_a_pass covers budget 0.
    ROOMY = {"HARNESS_MERGE_BUDGET": "600"}

    def setUp(self):
        super().setUp()
        git(self.root, "branch", "-M", "main")
        git(self.root, "checkout", "-q", "-b", "feat")
        self.minutes = 0

    def git_later(self, *args):
        """git with commit dates minutes after now, one minute apart. merged_proof takes the main
        branch's last commit at or before verify_at (one-second resolution) as "what main held at verify
        time"; a merge landed in the same second as the verify would count as already there, so the
        landing commits are dated after the verify, as a real merge is."""
        self.minutes += 1
        when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 60 * self.minutes))
        env = dict(os.environ, GIT_COMMITTER_DATE=when, GIT_AUTHOR_DATE=when)
        subprocess.run(["git", *args], cwd=self.root, check=True, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)

    def commit_src(self, text, msg, later=False):
        self.write("src/a.ts", text)
        git(self.root, "add", "src")
        (self.git_later if later else lambda *a: git(self.root, *a))("commit", "-q", "-m", msg)

    def verified(self, tid="T-501"):
        """tid verified and reviewed on feat with src/a.ts = 2 (committed)."""
        self.commit_src("export const a = 2;\n", "feature")
        self.ready(tid)
        self.review(tid)
        self.ok("done-check", tid)

    def land(self, squash=True):
        git(self.root, "checkout", "-q", "main")
        if squash:
            git(self.root, "merge", "-q", "--squash", "feat")
            self.git_later("commit", "-q", "-m", "squash merge")
        else:
            self.git_later("merge", "-q", "--no-ff", "-m", "merge feat", "feat")

    def landed_and_changed(self):
        self.verified()
        self.land()
        self.commit_src("export const a = 3;\n", "a later pull request", later=True)

    def test_squash_merged_then_changed_passes(self):
        self.verified()
        self.land(squash=True)
        self.commit_src("export const a = 3;\n", "a later pull request", later=True)
        rc, out, _ = self.ts("done-check", "T-501", env=self.ROOMY)
        self.assertEqual(rc, 0, out)
        self.assertIn("merged: the verified content is in main at", out)

    def test_merge_commit_passes(self):
        self.verified()
        self.land(squash=False)
        self.commit_src("export const a = 4;\n", "a later pull request", later=True)
        rc, out, _ = self.ts("done-check", "T-501", env=self.ROOMY)
        self.assertEqual(rc, 0, out)

    def test_not_merged_still_fails(self):
        self.verified()
        git(self.root, "checkout", "-q", "main")
        self.commit_src("export const a = 9;\n", "something else landed")
        rc, out, _ = self.ts("done-check", "T-501")
        self.assertEqual(rc, 1)
        self.assertIn("tree changed since the last verify", out)

    def test_merged_but_review_blocking_still_fails(self):
        self.verified()
        self.review("T-501", verdict="blocking-open", rnd="2")
        self.land()
        self.commit_src("export const a = 3;\n", "later", later=True)
        rc, out, _ = self.ts("done-check", "T-501")
        self.assertEqual(rc, 1)
        self.assertIn("blocking findings open", out)

    def test_merged_command_lists_and_applies(self):
        self.landed_and_changed()
        out = self.ok("merged")
        self.assertIn("T-501", out)
        self.assertEqual(self.field("T-501", "status"), "active")
        self.ok("merged", "--apply")
        self.assertEqual(self.field("T-501", "status"), "done")
        with open(self.path("T-501"), encoding="utf-8") as fh:
            self.assertIn("verified content landed in main", fh.read())
        self.assertNotIn("T-501", self.ok("merged"))

    def test_merged_json_empty_when_nothing_landed(self):
        self.verified()
        self.assertEqual(json.loads(self.ok("merged", "--json")), [])

    # fixes on top of PR 83 -----------------------------------------------------------------------
    def test_out_of_time_is_not_proven_never_a_pass(self):
        self.landed_and_changed()
        env = {"HARNESS_MERGE_BUDGET": "0"}
        rc, out, _ = self.ts("done-check", "T-501", env=env)
        self.assertEqual(rc, 1, out)
        self.assertIn("tree changed since the last verify", out)
        rc, out, err = self.ts("merged", env=env)
        self.assertEqual(rc, 0)
        self.assertNotIn("T-501 active", out)
        self.assertIn("not checked", err)
        self.assertIn("T-501", err)
        self.assertEqual(self.ts("done-check", "T-501", env=self.ROOMY)[0], 0)   # with time, it is proven

    def test_listing_takes_no_lock_apply_does(self):
        self.landed_and_changed()
        os.mkdir(os.path.join(self.root, self.WORK, ".lock"))        # another writer holds the lock
        rc, out, err = self.ts("merged")
        self.assertEqual(rc, 0, err)
        self.assertIn("T-501", out)
        rc, _, err = self.ts("merged", "--apply")
        self.assertNotEqual(rc, 0)
        self.assertIn("lock busy", err)
        self.assertEqual(self.field("T-501", "status"), "active")

    def test_all_apply_closes_only_my_tickets_unless_others(self):
        self.landed_and_changed()
        self.ok("set", "T-501", "owner=somebody.else")
        self.assertNotIn("T-501", self.ok("merged"))                 # not mine: not listed by default
        out = self.ok("merged", "--all", "--apply")
        self.assertIn("T-501", out)
        self.assertIn("--others", out)
        self.assertEqual(self.field("T-501", "status"), "active")
        self.assertEqual(self.ts("merged", "--others")[0], 2)        # needs --all and --apply
        self.ok("merged", "--all", "--apply", "--others")
        self.assertEqual(self.field("T-501", "status"), "done")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class CreatorsCacheTests(Base):
    """list --mine reads ticket creators from git once per HEAD (a cache in the git common dir)."""

    def cache(self):
        with open(os.path.join(self.root, ".git", "harness-ticket-creators.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def head(self):
        return git(self.root, "rev-parse", "HEAD").strip()

    def test_cache_written_and_reused(self):
        self.created()
        self.ok("set", "T-101", "owner=")   # no owner: ownership falls back to who committed the file
        git(self.root, "add", self.WORK)
        git(self.root, "commit", "-q", "-m", "ticket")
        first = self.ok("list", "--json", "--mine")
        entries = self.cache()["entries"]
        self.assertEqual(entries["%s:%s" % (self.head(), self.WORK)].get("T-101"), "t@example.com")
        self.assertEqual(self.ok("list", "--json", "--mine"), first)

    def test_each_head_has_its_own_entry(self):
        self.created()
        self.ok("set", "T-101", "owner=")
        git(self.root, "add", self.WORK)
        git(self.root, "commit", "-q", "-m", "ticket")
        first = self.head()
        self.ok("list", "--json", "--mine")
        self.write("src/a.ts", "export const a = 5;\n")
        git(self.root, "commit", "-q", "-am", "next")
        second = self.head()
        self.ok("list", "--json", "--mine")
        entries = self.cache()["entries"]
        self.assertIn("%s:%s" % (first, self.WORK), entries)         # the older HEAD is not overwritten
        self.assertIn("%s:%s" % (second, self.WORK), entries)
        # going back to the first HEAD hits its entry (a marker proves the cache, not git, answered)
        data = self.cache()
        data["entries"]["%s:%s" % (first, self.WORK)] = {"T-101": "marker@example.com"}
        with open(os.path.join(self.root, ".git", "harness-ticket-creators.json"), "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        git(self.root, "checkout", "-q", "--detach", first)
        self.ok("set", "T-101", "owner=")
        git(self.root, "config", "user.email", "marker@example.com")
        self.assertIn("T-101", self.ok("list", "--json", "--mine"))

    def test_cache_keeps_a_bounded_number_of_heads(self):
        self.created()
        self.ok("set", "T-101", "owner=")
        git(self.root, "add", self.WORK)
        git(self.root, "commit", "-q", "-m", "ticket")
        for i in range(10):
            self.write("src/a.ts", "export const a = %d;\n" % (10 + i))
            git(self.root, "commit", "-q", "-am", "c%d" % i)
            self.ok("list", "--json", "--mine")
        self.assertLessEqual(len(self.cache()["entries"]), 8)
        self.assertIn("%s:%s" % (self.head(), self.WORK), self.cache()["entries"])



@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ReviewVerdictAliasTests(Base):
    """The plugin reviewers' APPROVE / WARNING / BLOCK (any case) are accepted and stored as the gate's
    words, for the built-in reviewers and project reviewers; never for the verifier."""

    def test_aliases(self):
        self.readied()
        self.ok("review", "T-301", "--reviewer", "code-reviewer", "--verdict", "BLOCK", "--findings", "F1 x")
        self.assertIn("blocking findings open", self.ts("done-check", "T-301")[1])
        self.ok("review", "T-301", "--reviewer", "code-reviewer", "--round", "2", "--verdict", "WARNING",
                "--findings", "W1 minor")
        self.ok("done-check", "T-301")
        self.ok("review", "T-301", "--reviewer", "harness:code-reviewer", "--round", "3", "--verdict", "approve",
                "--findings", "none")
        with open(self.path("T-301"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("verdict=blocking-open", text)
        self.assertNotIn("verdict=BLOCK", text)
        self.assertNotIn("verdict=approve", text)
        self.assertEqual(self.ts("review", "T-301", "--reviewer", "verifier", "--verdict", "APPROVE",
                                 "--findings", "x")[0], 2)



@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ProjectReviewerAliasTests(Base):
    PROFILE = REVIEWERS_PROFILE

    def test_a_project_reviewer_block_is_blocking_open(self):
        self.ready("T-1", scope="docs")
        self.ok("review", "T-1", "--reviewer", "architecture-critic", "--verdict", "Block", "--findings", "F1 x")
        self.assertIn("by architecture-critic: verdict=blocking-open", read(self.path("T-1")))
        self.assertIn("architecture-critic review has blocking findings open", self.ts("done-check", "T-1")[1])


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class KindParentTests(LinkBase):
    """0.4.0: `create --kind spec|map|task` (default task) and `--parent <id>`; the frontmatter gets
    `kind:` only when it is not task and `parent:` only when set; the parent must exist; `list` and
    `ready` take `--parent` to filter the children."""

    def fm_keys(self, tid):
        head = read(self.path(tid)).split("\n---\n", 1)[0]
        return [ln.split(":", 1)[0] for ln in head.split("\n")[1:]]

    def test_create_writes_kind_and_parent_only_when_set(self):
        self.mk("T-1", "--kind", "spec")
        self.mk("T-2", "--parent", "T-1")
        self.mk("T-3", "--kind", "task")
        self.mk("T-4", "--kind", "map")
        self.assertIn("kind: spec", read(self.path("T-1")))
        self.assertNotIn("parent", self.fm_keys("T-1"))
        self.assertIn("parent: T-1", read(self.path("T-2")))
        self.assertNotIn("kind", self.fm_keys("T-2"))                    # task is the default: no line
        self.assertNotIn("kind", self.fm_keys("T-3"))
        self.assertIn("kind: map", read(self.path("T-4")))
        self.assertEqual(self.field("T-2", "kind"), "task")
        self.assertEqual(self.field("T-1", "kind"), "spec")
        self.assertEqual(self.field("T-2", "parent"), "T-1")
        self.ok("validate", "--all")

    def test_bad_kind_and_missing_parent_are_refused(self):
        rc, _, err = self.ts("create", "T-1", "--title", "x", "--kind", "epic")
        self.assertEqual(rc, 2, err)
        self.assertIn("--kind must be one of spec|map|task", err)
        rc, _, err = self.ts("create", "T-2", "--title", "x", "--parent", "T-99")
        self.assertEqual(rc, 1, err)
        self.assertIn("--parent T-99: no such ticket", err)
        self.assertFalse(os.path.exists(self.path("T-2")))
        self.assertEqual(self.ts("create", "T-3", "--title", "x", "--parent", "nope")[0], 2)

    def test_validate_names_a_hand_edited_kind_or_self_parent(self):
        self.mk("T-1")
        self.hand_set("T-1", "kind", "epic")
        self.assertIn("kind 'epic' not in spec|map|task", self.ts("validate", "T-1")[2])
        self.mk("T-2")
        self.hand_set("T-2", "parent", "T-2")
        self.assertIn("parent names the ticket itself", self.ts("validate", "T-2")[2])

    def test_list_and_ready_filter_by_parent(self):
        self.mk("T-1", "--kind", "spec")
        self.mk("T-2", "--parent", "T-1")
        self.mk("T-3", "--parent", "T-1")
        self.mk("T-4")
        self.ok("depend", "T-3", "--on", "T-2")
        rows = json.loads(self.ok("list", "--json", "--parent", "T-1"))
        self.assertEqual([r["id"] for r in rows], ["T-2", "T-3"])
        self.assertEqual({(r["kind"], r["parent"]) for r in rows}, {("task", "T-1")})
        self.assertEqual(self.ready_ids("--parent", "T-1"), ["T-2"])     # T-3 waits for T-2
        self.assertEqual(sorted(self.ready_ids()), ["T-1", "T-2", "T-4"])
        self.assertIn("T-2", self.ok("list", "--parent", "T-1"))
        self.assertNotIn("T-4", self.ok("list", "--parent", "T-1"))
        self.assertEqual(self.ts("ready", "--parent", "bad")[0], 2)

    def test_a_spec_or_map_is_done_when_its_children_are_closed(self):
        """A spec or map holds no code: its done gate is no open child, no blocker and the approvals it
        lists; no criteria, verify or review. A task keeps the full gate."""
        self.mk("T-1", "--kind", "map")
        self.mk("T-2", "--parent", "T-1")
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.strip().splitlines(), ["done-check T-1: FAIL: child T-2 is active (close or abandon it first)"])
        self.assertIn("child T-2 is active", self.ts("set", "T-1", "status=done")[2])
        self.ok("set", "T-2", "status=abandoned")
        self.ok("done-check", "T-1")
        self.ok("set", "T-1", "status=done")
        self.mk("T-3", "--kind", "spec")
        self.ok("append", "T-3", "plan", "Problem: the date filter drops the last day")
        self.ok("append", "T-3", "blocker", "waiting for the owner")
        self.assertIn("blocker is set", self.ts("done-check", "T-3")[1])
        self.ok("clear-blocker", "T-3")
        self.ok("set", "T-3", "status=done")
        self.mk("T-4")
        self.assertIn("no verify_fingerprint", self.ts("done-check", "T-4")[1])   # a task: full gate
        self.mk("T-5", "--kind", "spec", "--mode", "strict")
        self.assertIn("the plan has no APPROVED line", self.ts("done-check", "T-5")[1])
        self.ok("approve", "T-5", "plan", "--user-quote", "go")
        self.ok("done-check", "T-5")

    def test_a_spec_or_map_with_code_in_scope_keeps_the_full_gate(self):
        """kind alone never skips verify and review: a spec or map with scope_paths is judged like a task."""
        self.mk("T-1", "--kind", "spec", "--scope", "src")
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("verify_result is none", out)
        self.assertEqual(self.ts("set", "T-1", "status=done")[0], 1)
        self.mk("T-2", "--kind", "map")
        self.ok("set", "T-2", "scope_paths=db/migrations")                 # strict scope, set later
        out = self.ts("done-check", "T-2")[1]
        self.assertIn("no verify_fingerprint", out)
        self.assertIn("the plan has no APPROVED line", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class ScopeNarrowingTests(LinkBase):
    """A ticket that ever had scope_paths keeps the full task gate (verify, fingerprint, review), and
    narrowing or emptying scope_paths needs the owner's words like lowering risk."""

    def test_emptying_a_scoped_spec_then_done_is_refused(self):
        self.mk("T-1", "--kind", "spec", "--scope", "src")
        rc, _, err = self.ts("set", "T-1", "scope_paths=")
        self.assertEqual(rc, 1, err)
        self.assertIn("needs --user-quote", err)
        rc, _, err = self.ts("set", "T-1", "status=done")
        self.assertEqual(rc, 1, err)
        self.assertIn("verify_result is none", err)
        self.assertEqual(self.field("T-1", "scope_paths"), "src")
        self.assertEqual(self.field("T-1", "status"), "active")

    def test_a_quoted_emptying_keeps_the_full_gate(self):
        self.mk("T-1", "--kind", "spec", "--scope", "src")
        rc, _, err = self.ts("set", "T-1", "scope_paths=", "status=done", "--user-quote", "no code here")
        self.assertEqual(rc, 1, err)
        self.assertIn("verify_result is none", err)
        self.ok("set", "T-1", "scope_paths=", "--user-quote", "no code here")
        self.assertIn('SCOPE src → (empty): user said "no code here"', read(self.path("T-1")))
        self.ok("check-ac", "T-1", "AC1", "--evidence", "e1")
        self.assertEqual(self.record("T-1")[0], 0)
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("no recorded code-reviewer review", out)
        self.assertEqual(self.ts("set", "T-1", "status=done")[0], 1)

    def test_narrowing_needs_the_owners_words(self):
        self.mk("T-1", "--scope", "src,docs")
        for scope in ("src", "src/a.ts,docs", ""):
            with self.subTest(scope=scope):
                rc, _, err = self.ts("set", "T-1", "scope_paths=" + scope)
                self.assertEqual(rc, 1, err)
                self.assertIn("needs --user-quote", err)
                self.assertEqual(self.field("T-1", "scope_paths"), "src,docs")
        self.ok("set", "T-1", "scope_paths=src,docs,db")                     # widening needs no quote
        self.ok("set", "T-1", "scope_paths=.")                               # . covers every path
        self.ok("set", "T-1", "scope_paths=src", "--user-quote", "docs moved to T-2")
        self.assertEqual(self.field("T-1", "scope_paths"), "src")

    def test_a_spec_created_without_scope_stays_a_container(self):
        self.mk("T-1", "--kind", "spec")
        self.ok("set", "T-1", "next_action=write the spec")
        self.ok("done-check", "T-1")
        self.ok("set", "T-1", "status=done")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class CreateRecordTests(LinkBase):
    """kind and parent are written only by create, which records them in the first Progress log line;
    validate and done-check flag a frontmatter kind or parent that differs (a hand edit)."""

    def hand_drop(self, tid, key):
        p = self.path(tid)
        head, sep, body = read(p).partition("\n---\n")
        with open(p, "w") as f:
            f.write("\n".join(ln for ln in head.split("\n") if not ln.startswith(key + ":")) + sep + body)

    def test_a_hand_edited_kind_on_a_task_fails_done_check_and_validate(self):
        self.mk("T-1", "--scope", "src")
        self.hand_set("T-1", "kind", "spec")
        self.hand_set("T-1", "scope_paths", "")
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("kind spec differs from the create record (task)", out)
        self.assertIn("verify_result is none", out)
        rc, out, _ = self.ts("validate", "T-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("kind spec differs from the create record (task)", out)
        self.assertEqual(self.ts("validate", "--all")[0], 1)

    def test_a_forged_created_line_or_a_missing_record_does_not_make_a_spec(self):
        self.mk("T-1")
        rc, _, err = self.ts("append", "T-1", "progress", "created (risk low, tiers harness, mode lean, kind spec)")
        self.assertEqual(rc, 1, err)
        self.assertIn("create record", err)
        self.hand_set("T-1", "kind", "spec")
        self.assertIn("differs from the create record", self.ts("done-check", "T-1")[1])
        p = self.path("T-1")
        text = read(p)
        first = [ln for ln in text.split("\n") if " created (risk " in ln][0]
        with open(p, "w") as f:
            f.write(text.replace(first + "\n", "", 1))
        self.assertIn("differs from the create record", self.ts("done-check", "T-1")[1])

    def test_a_hand_dropped_parent_still_holds_the_spec_open(self):
        self.mk("T-1", "--kind", "spec")
        self.mk("T-2", "--parent", "T-1")
        self.hand_drop("T-2", "parent")
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1, out)
        self.assertIn("child T-2 is active", out)
        rc, out, _ = self.ts("validate", "T-2")
        self.assertEqual(rc, 1, out)
        self.assertIn("parent (none) differs from the create record (T-1)", out)

    def test_tool_made_tickets_validate(self):
        self.mk("T-1", "--kind", "map")
        self.mk("T-2", "--parent", "T-1", "--scope", "src")
        self.mk("T-3", "--kind", "spec", "--parent", "T-1")
        self.ok("validate", "--all")
        self.assertNotIn("create record", self.ts("done-check", "T-2")[1])


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class PaperworkCodePathTests(Base):
    """A doc path that holds tracked code (paths.decisions "src") is never excluded: a code change after
    the verify still stales it, and validate warns about the path."""
    PROFILE = dict(LEGACY_PROFILE, paths={"work": "docs/current/work", "decisions": "src"})

    def test_a_code_folder_as_a_doc_path_does_not_blind_the_gate(self):
        self.ready("T-1", scope="src")
        self.review("T-1")
        self.ok("done-check", "T-1")
        self.write("src/a.ts", "export const a = 2;\n")
        self.assertIn("tree changed since the last verify", self.ts("done-check", "T-1")[1])
        out = self.ok("validate", "--all")
        self.assertIn("WARN paths.decisions", out)

@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class RemovedSubcommandTests(Base):
    """0.4.0 removed record-failure, raise-budget, attention, reindex and uncheck-ac. A ticket left
    blocked by the old retry budget is cleared like any other blocker."""

    def test_removed_subcommands_are_usage_errors(self):
        self.created()
        for args in (("record-failure", "T-101", "--what", "a", "--why", "b"),
                     ("raise-budget", "T-101", "5", "--user-quote", "ok"), ("attention",), ("reindex",),
                     ("uncheck-ac", "T-101", "AC1", "--reason", "r")):
            with self.subTest(cmd=args[0]):
                rc, _, err = self.ts(*args)
                self.assertEqual(rc, 2, err)
                self.assertIn("invalid choice", err)
        rc, out, _ = self.ts("--help")
        for name in ("record-failure", "raise-budget", "attention", "reindex", "uncheck-ac"):
            self.assertNotIn(name, out)

    def test_an_old_retry_budget_blocker_clears_like_any_other(self):
        self.created()
        p = self.path("T-101")
        text = read(p).replace("status: active", "status: blocked").replace(
            "blocker: none", "blocker: retry budget exhausted (3/3) — escalate to the owner")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.ok("append", "T-101", "blocker", "waiting for the owner's call")
        self.ok("clear-blocker", "T-101", "--note", "owner decided")
        self.assertEqual(self.field("T-101", "status"), "active")
        self.assertEqual(self.field("T-101", "blocker"), "none")
        rc, _, err = self.ts("set", "T-101", "blocker=x")
        self.assertNotIn("raise-budget", err)


DOCS_PROFILE = dict(LEGACY_PROFILE, paths={"work": "docs/current/work", "decisions": "docs/decisions",
                                           "facts": "docs/facts.md", "glossary": "docs/GLOSSARY.md"})


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class PaperworkTests(Base):
    """0.4.0: done-check no longer fails on paperwork. The fingerprint (verify's, the review's and the
    gate's: one exclude list) leaves out the profile's paths.work, paths.decisions, paths.facts and
    paths.glossary, so a decision record, the facts file or the glossary written after the review keeps
    it valid; code in the scope still invalidates it. No HARVEST: line is needed."""
    PROFILE = DOCS_PROFILE

    def done(self):
        self.ready("T-1", scope="src,docs")
        self.review("T-1")
        self.ok("done-check", "T-1")

    def test_docs_written_after_the_review_keep_it_valid(self):
        self.done()
        self.write("docs/decisions/D-1-chosen.md", "# chosen\n")
        self.write("docs/facts.md", "facts\n")
        self.write("docs/GLOSSARY.md", "# terms\n")
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 0, out)
        self.ok("set", "T-1", "status=done")

    def test_code_written_after_the_review_still_fails(self):
        self.done()
        self.write("src/a.ts", "export const a = 2;\n")
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1)
        self.assertIn("tree changed since the last verify", out)
        self.write("src/a.ts", "export const a = 1;\n")
        self.write("docs/b.md", "# b changed\n")                         # in scope, not a profile doc path
        self.assertIn("tree changed since the last verify", self.ts("done-check", "T-1")[1])

    def test_no_harvest_line_is_needed(self):
        self.create("T-2", "--scope", "src")
        self.ok("check-ac", "T-2", "AC1", "--evidence", "e1")
        self.ok("check-ac", "T-2", "AC2", "--evidence", "e2")
        self.assertEqual(self.record("T-2")[0], 0)
        self.review("T-2")
        rc, out, err = self.ts("done-check", "T-2", cli=True)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("HARVEST", out + err)
        self.ok("set", "T-2", "status=done")


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class PaperworkUnsafePathTests(Base):
    """A doc path that would cover the whole tree ("." or one with ..) is never excluded."""
    PROFILE = dict(LEGACY_PROFILE, paths={"work": "docs/current/work", "decisions": ".", "facts": "../x.md"})

    def test_a_whole_tree_doc_path_does_not_blind_the_gate(self):
        self.ready("T-1", scope="src")
        self.review("T-1")
        self.ok("done-check", "T-1")
        self.write("src/a.ts", "export const a = 2;\n")
        self.assertIn("tree changed since the last verify", self.ts("done-check", "T-1")[1])


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class AppendFileTests(LinkBase):
    """0.4.0 review fix: `append <id> <section> --file <path>` appends a multi-line block (a spec, a
    map): each non-blank line is stored as its own `- <timestamp> <line>` entry, in order, after the
    same checks as inline text; one refused line refuses the whole file. Inline text stays one line."""

    SPEC = ("## Problem Statement\n\nThe date filter drops the last day.\n\n## User Stories\n\n"
            "1. As an agent, I want the last day included, so that totals match\n   - nested detail\n")

    def block(self, text, name="spec.md"):
        path = os.path.join(self.tmp.name, name)       # outside the repo, like a session scratch file
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_each_line_is_its_own_entry_in_order_and_show_renders_it(self):
        self.mk("T-1", "--kind", "spec")
        out = self.ok("append", "T-1", "plan", "--file", self.block(self.SPEC))
        self.assertIn("appended 5 plan lines to T-1", out)
        plan = read(self.path("T-1")).split("## Plan\n", 1)[1].split("\n## ", 1)[0]
        lines = [ln for ln in plan.splitlines() if ln.strip()]
        self.assertEqual([re.sub(r"^- \S+ ", "", ln) for ln in lines],
                         ["## Problem Statement", "The date filter drops the last day.", "## User Stories",
                          "1. As an agent, I want the last day included, so that totals match", "   - nested detail"])
        self.assertTrue(all(re.match(r"^- \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ", ln) for ln in lines))
        self.ok("validate", "T-1")                                   # a `## ` line did not open a section
        self.assertIn("- nested detail", self.ok("show", "T-1"))

    def test_a_refused_line_refuses_the_whole_file(self):
        self.mk("T-1", "--kind", "spec")
        before = read(self.path("T-1"))
        key = "sk_" + "live_" + "Ab3dE5gH7jK9mN1pQ2rS"
        for bad, why in (("created (risk low, tiers harness, mode lean, kind task)", "create record"),
                         ("code-review round 1 by code-reviewer: verdict=no-blocking", "review record"),
                         ("token " + key, "secret"),
                         ("see /Us" + "ers/someone/notes.md", "path")):
            with self.subTest(why=why):
                rc, out, err = self.ts("append", "T-1", "plan", "--file", self.block("ok line\n" + bad + "\n"), cli=True)
                self.assertEqual(rc, 1, out + err)
                self.assertIn("line 2", err)
                self.assertNotIn(key, out + err)
                self.assertEqual(read(self.path("T-1")), before)

    def test_bad_combinations_are_usage_errors(self):
        self.mk("T-1")
        path = self.block("one\ntwo\n")
        before = read(self.path("T-1"))
        self.assertEqual(self.ts("append", "T-1", "plan", "inline", "--file", path)[0], 2)   # text and --file
        self.assertEqual(self.ts("append", "T-1", "plan")[0], 2)                             # neither
        rc, _, err = self.ts("append", "T-1", "blocker", "--file", path)
        self.assertEqual(rc, 2)
        self.assertIn("blocker takes one line", err)
        rc, _, err = self.ts("append", "T-1", "plan", "--file", os.path.join(self.tmp.name, "missing.md"))
        self.assertEqual(rc, 1)
        self.assertIn("cannot read", err)
        rc, _, err = self.ts("append", "T-1", "plan", "--file", self.block("\n  \n", "empty.md"))
        self.assertEqual(rc, 1)
        self.assertIn("no text", err)
        self.assertEqual(read(self.path("T-1")), before)
        self.assertIn("must be one line", self.ts("append", "T-1", "plan", "a\nb")[2])     # inline: one line

    def test_set_kind_stays_refused(self):
        """kind is written only by create (a task turned spec would skip verify and review)."""
        self.mk("T-1")
        rc, _, err = self.ts("set", "T-1", "kind=spec")
        self.assertEqual(rc, 1, err)
        self.assertIn("kind cannot be set directly", err)
        self.assertEqual(self.field("T-1", "kind"), "task")


if __name__ == "__main__":
    unittest.main()
