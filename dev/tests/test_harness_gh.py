"""Tests for bin/harness-gh (issues 36 and 57): gh first, the GitHub REST API only after a
recognised sandbox error of that same call, never after a timeout or another failure; the token
never on a command line, in output or in a file; the body only from a file; the verify-head check.

A fake gh and a fake curl sit first on PATH and log every call to a capture folder (the fake curl
logs whether the Authorization header held the token, never the header). The urllib path is tested
in-process with urlopen patched.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_harness_gh.py' -v
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
sys.path.insert(0, os.path.join(PLUGIN, "lib"))

from harness_lib import ghrest  # noqa: E402

TOOL = os.path.join(PLUGIN, "bin", "harness-gh")
TOKEN = "faketoken_0123456789abcdefABCDEF"
CERT_ERR = "error connecting to api.github.com\ntls: failed to verify certificate: x509: OSStatus -26276"

FAKE_GH = r'''#!%(py)s
import json, os, sys, time
cap = os.environ["FAKE_CAP"]
stdin = sys.stdin.read()
with open(os.path.join(cap, "gh.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "stdin": stdin}) + "\n")
if sys.argv[1:3] == ["auth", "token"]:
    if os.environ.get("FAKE_GH_TOKEN"):
        print(os.environ["FAKE_GH_TOKEN"]); sys.exit(0)
    sys.stderr.write("failed to read token: A Module Directory Service error has occurred\n"); sys.exit(1)
if os.environ.get("FAKE_GH_SLEEP"):
    time.sleep(float(os.environ["FAKE_GH_SLEEP"]))
sys.stdout.write(os.environ.get("FAKE_GH_OUT", ""))
sys.stderr.write(os.environ.get("FAKE_GH_ERR", ""))
sys.exit(int(os.environ.get("FAKE_GH_RC", "0")))
'''

FAKE_CURL = r'''#!%(py)s
import json, os, sys
cap = os.environ["FAKE_CAP"]
token = os.environ.get("FAKE_EXPECT_TOKEN", "")
conf = {}
auth = False
for line in sys.stdin.read().splitlines():
    k, _, v = line.partition(" = ")
    v = v.strip().strip('"')
    if k == "header" and v.startswith("Authorization: Bearer "):
        auth = auth or (token != "" and v == "Authorization: Bearer " + token)
        continue
    if k in ("url", "request"):
        conf[k] = v
    if k == "data-raw":
        conf["data"] = json.loads(v.encode().decode("unicode_escape"))
with open(os.path.join(cap, "curl.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "auth": auth, **conf}) + "\n")
sys.stdout.write(os.environ.get("FAKE_CURL_BODY", "{}") + "\n" + os.environ.get("FAKE_CURL_STATUS", "201"))
'''


def write_exec(path, text):
    with open(path, "w") as fh:
        fh.write(text % {"py": sys.executable})
    os.chmod(path, 0o755)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="harness-gh-")
        self.repo = os.path.join(self.tmp, "repo")
        self.cap = os.path.join(self.tmp, "cap")
        self.fakebin = os.path.join(self.tmp, "bin")
        for d in (self.repo, self.cap, self.fakebin, os.path.join(self.tmp, "home"), os.path.join(self.tmp, "data")):
            os.makedirs(d)
        write_exec(os.path.join(self.fakebin, "gh"), FAKE_GH)
        write_exec(os.path.join(self.fakebin, "curl"), FAKE_CURL)
        self.git("init", "-q", "-b", "fix/T-7-thing")
        self.git("remote", "add", "origin", "https://github.com/example-org/example-app.git")
        self.write("src/app.py", "x = 1\n")
        self.commit("base")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        self.body = os.path.join(self.tmp, "body.md")
        with open(self.body, "w") as fh:
            fh.write("What and why\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.com"]
                              + list(args), capture_output=True, text=True, check=True).stdout.strip()

    def write(self, rel, text):
        p = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN", "CLAUDE_PROJECT_DIR")}
        env.update({"PATH": self.fakebin + os.pathsep + env.get("PATH", ""), "HOME": os.path.join(self.tmp, "home"),
                    "CLAUDE_PLUGIN_DATA": os.path.join(self.tmp, "data"), "FAKE_CAP": self.cap,
                    "FAKE_EXPECT_TOKEN": TOKEN, "GH_TOKEN": TOKEN})
        env.update(extra)
        return {k: v for k, v in env.items() if v is not None}

    def run_tool(self, *args, stdin=None, **env):
        return subprocess.run([sys.executable, TOOL] + list(args), cwd=self.repo, input=stdin or "",
                              capture_output=True, text=True, env=self.env(**env), timeout=60)

    def log(self, name):
        p = os.path.join(self.cap, name)
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def gh_calls(self):
        return [c for c in self.log("gh.jsonl") if c["argv"][:2] != ["auth", "token"]]

    def assert_token_nowhere(self, proc):
        self.assertNotIn(TOKEN, proc.stdout)
        self.assertNotIn(TOKEN, proc.stderr)
        for call in self.log("gh.jsonl") + self.log("curl.jsonl"):
            self.assertNotIn(TOKEN, " ".join(call["argv"]))
        for top in (self.tmp,):
            for dirpath, _, files in os.walk(top):
                if ".git" in dirpath.split(os.sep) and "objects" in dirpath:
                    continue
                for f in files:
                    with open(os.path.join(dirpath, f), "rb") as fh:
                        self.assertNotIn(TOKEN.encode(), fh.read(), os.path.join(dirpath, f))


class FallbackTests(Base):
    def create(self, **env):
        return self.run_tool("pr", "create", "--draft", "--title", "Fix T-7", "--body-file", self.body, **env)

    def test_gh_works_no_rest_call(self):
        proc = self.create(FAKE_GH_OUT="https://github.com/example-org/example-app/pull/5\n")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "https://github.com/example-org/example-app/pull/5")
        self.assertEqual(self.log("curl.jsonl"), [])
        call = self.gh_calls()[0]
        self.assertEqual(call["argv"][:2], ["pr", "create"])
        for pair in (["--repo", "example-org/example-app"], ["--base", "main"], ["--head", "fix/T-7-thing"],
                     ["--body-file", "-"]):
            self.assertIn(" ".join(pair), " ".join(call["argv"]))
        self.assertIn("--draft", call["argv"])
        self.assertEqual(call["stdin"], "What and why\n")
        self.assert_token_nowhere(proc)

    def test_sandbox_error_exactly_one_rest_call(self):
        proc = self.create(FAKE_GH_RC="1", FAKE_GH_ERR=CERT_ERR,
                           FAKE_CURL_BODY=json.dumps({"html_url": "https://github.com/example-org/example-app/pull/6"}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "https://github.com/example-org/example-app/pull/6")
        curl = self.log("curl.jsonl")
        self.assertEqual(len(curl), 1)
        self.assertEqual(len(self.gh_calls()), 1)
        self.assertEqual(curl[0]["url"], "https://api.github.com/repos/example-org/example-app/pulls")
        self.assertEqual(curl[0]["request"], "POST")
        self.assertTrue(curl[0]["auth"])
        self.assertEqual(curl[0]["data"], {"title": "Fix T-7", "head": "fix/T-7-thing", "base": "main",
                                           "body": "What and why\n", "draft": True})
        self.assertIn("-K", curl[0]["argv"])
        self.assertIn("REST API", proc.stderr)
        self.assert_token_nowhere(proc)

    def test_token_from_gh_auth_token_stays_hidden(self):
        proc = self.create(GH_TOKEN=None, FAKE_GH_TOKEN=TOKEN, FAKE_GH_RC="1", FAKE_GH_ERR=CERT_ERR,
                           FAKE_CURL_BODY=json.dumps({"html_url": "https://github.com/o/r/pull/1"}))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(self.log("curl.jsonl")), 1)
        self.assertTrue(self.log("curl.jsonl")[0]["auth"])
        self.assert_token_nowhere(proc)

    def test_no_rest_after_a_timeout(self):
        proc = self.create(FAKE_GH_SLEEP="5", HARNESS_GH_TIMEOUT="1", FAKE_GH_ERR=CERT_ERR, FAKE_GH_RC="1")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(self.log("curl.jsonl"), [])
        self.assertIn("no retry", proc.stderr)

    def test_no_rest_after_another_failure(self):
        proc = self.create(FAKE_GH_RC="1", FAKE_GH_ERR="GraphQL: a pull request already exists\n")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(self.log("curl.jsonl"), [])
        self.assertIn("already exists", proc.stderr)

    def test_no_token_no_rest_call_and_a_plain_line(self):
        proc = self.create(GH_TOKEN=None, FAKE_GH_RC="1", FAKE_GH_ERR=CERT_ERR)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(self.log("curl.jsonl"), [])
        self.assertIn("no token for the REST fallback", proc.stderr)

    def test_rest_error_message_and_no_retry(self):
        proc = self.create(FAKE_GH_RC="1", FAKE_GH_ERR=CERT_ERR, FAKE_CURL_STATUS="422",
                           FAKE_CURL_BODY=json.dumps({"message": "Validation Failed",
                                                      "errors": [{"message": "A pull request already exists"}]}))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(len(self.log("curl.jsonl")), 1)
        self.assertIn("HTTP 422 (Validation Failed A pull request already exists)", proc.stderr)
        self.assert_token_nowhere(proc)

    def test_pr_edit_view_issue_create_comment_through_rest(self):
        base = dict(FAKE_GH_RC="1", FAKE_GH_ERR=CERT_ERR)
        pr = {"html_url": "https://github.com/example-org/example-app/pull/9", "state": "closed",
              "merged_at": "2026-12-01T00:00:00Z", "draft": False, "head": {"ref": "fix/T-7-thing", "sha": "a" * 40}}
        cases = [
            (["pr", "edit", "9", "--title", "New", "--body-file", "-"], "PATCH", "/repos/example-org/example-app/pulls/9",
             {"title": "New", "body": "B"}),
            (["pr", "view", "9"], "GET", "/repos/example-org/example-app/pulls/9", None),
            (["issue", "create", "--title", "I", "--label", "bug", "--body-file", "-"], "POST",
             "/repos/example-org/example-app/issues", {"title": "I", "body": "B", "labels": ["bug"]}),
            (["issue", "comment", "3", "--body-file", "-"], "POST", "/repos/example-org/example-app/issues/3/comments",
             {"body": "B"}),
        ]
        for argv, method, path, data in cases:
            with self.subTest(argv=argv):
                open(os.path.join(self.cap, "curl.jsonl"), "w").close()
                proc = self.run_tool(*argv, stdin="B", FAKE_CURL_BODY=json.dumps(pr), FAKE_CURL_STATUS="200", **base)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                curl = self.log("curl.jsonl")
                self.assertEqual(len(curl), 1)
                self.assertEqual((curl[0]["request"], curl[0]["url"]), (method, "https://api.github.com" + path))
                self.assertEqual(curl[0].get("data"), data)
                self.assert_token_nowhere(proc)
        proc = self.run_tool("pr", "view", "9", FAKE_CURL_BODY=json.dumps(pr), FAKE_CURL_STATUS="200", **base)
        self.assertEqual(json.loads(proc.stdout), {"state": "MERGED", "url": pr["html_url"], "headRefName": "fix/T-7-thing",
                                                   "headRefOid": "a" * 40, "isDraft": False})

    def test_pr_view_same_shape_through_gh(self):
        gh_out = json.dumps({"url": "https://github.com/o/r/pull/9", "state": "OPEN", "headRefName": "b",
                             "headRefOid": "b" * 40, "isDraft": True})
        proc = self.run_tool("pr", "view", "9", FAKE_GH_OUT=gh_out)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["state"], "OPEN")
        self.assertEqual(list(json.loads(proc.stdout)), sorted(ghrest.PR_FIELDS))
        self.assertIn("state,url,headRefName,headRefOid,isDraft", self.gh_calls()[0]["argv"])


class UsageTests(Base):
    def test_refused_before_any_call(self):
        bad = [
            ["pr", "create", "--title", "x", "--body", "inline text"],
            ["pr", "create", "--title", "x"],
            ["pr", "create", "--title", "x", "--body-file", "-", "--repo", "o/.."],
            ["pr", "create", "--title", "x", "--body-file", "-", "--repo", "bad repo"],
            ["pr", "create", "--title", "x", "--body-file", "-", "--base", "a..b"],
            ["pr", "create", "--title", "x", "--body-file", "-", "--head", "-x"],
            ["pr", "edit", "abc", "--title", "x"],
            ["pr", "edit", "9"],
            ["pr", "merge", "9"],
            ["issue", "comment", "3", "--body", "x"],
            ["pr", "create", "--titl", "x", "--body-file", "-"],
        ]
        for argv in bad:
            with self.subTest(argv=argv):
                proc = self.run_tool(*argv, stdin="B")
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(self.gh_calls(), [])
                self.assertEqual(self.log("curl.jsonl"), [])

    def test_repo_from_a_non_github_origin_needs_repo(self):
        self.git("remote", "set-url", "origin", "https://git.example.com/o/r.git")
        proc = self.run_tool("issue", "comment", "3", "--body-file", "-", stdin="B")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--repo", proc.stderr)


class PlanTests(unittest.TestCase):
    def test_pr_plans(self):
        self.assertEqual(ghrest.plan(["pr", "create", "--repo", "o/r", "--base", "main", "--head", "f/x",
                                      "--title", "T", "--body-file", "-", "--draft"], "B"),
                         ("POST", "/repos/o/r/pulls", {"title": "T", "head": "f/x", "base": "main", "body": "B",
                                                        "draft": True}, "url"))
        self.assertEqual(ghrest.plan(["pr", "edit", "4", "--repo", "o/r", "--title", "T"]),
                         ("PATCH", "/repos/o/r/pulls/4", {"title": "T"}, "url"))
        self.assertEqual(ghrest.plan(["pr", "view", "4", "--repo", "o/r", "--json", "state,url"])[:2],
                         ("GET", "/repos/o/r/pulls/4"))

    def test_unsupported_pr_and_bad_names(self):
        for args in (["pr", "create", "--repo", "o/r"],
                     ["pr", "create", "--repo", "o/r", "--base", "m", "--head", "h", "--title", "T", "--body", "B"],
                     ["pr", "create", "--repo", "o/r", "--base", "m", "--head", "h", "--title", "T",
                      "--body-file", "/etc/hosts"],
                     ["pr", "edit", "4", "--repo", "o/r"], ["pr", "edit", "4", "--repo", "o/r", "--draft", "--title", "T"],
                     ["pr", "view", "4", "--repo", "o/r", "--json", "body"], ["pr", "merge", "4", "--repo", "o/r"],
                     ["issue", "comment", "7", "--repo", "o/..", "--body", "x"],
                     ["issue", "comment", "7", "--repo", "o/r.git", "--body", "x"],
                     ["issue", "comment", "7", "--repo", "o/r", "--draft", "--body", "x"]):
            self.assertIsNone(ghrest.plan(args, "B"), args)


class UrllibTests(unittest.TestCase):
    def test_urllib_path_one_call_token_in_header_only(self):
        seen = []

        class Resp(io.BytesIO):
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(req, timeout=None):
            seen.append(req)
            return Resp(json.dumps({"html_url": "https://github.com/o/r/pull/2"}).encode())

        real_which = shutil.which
        with mock.patch.dict(os.environ, {"GH_TOKEN": TOKEN}), \
                mock.patch.object(ghrest.shutil, "which", lambda n: None if n == "curl" else real_which(n)), \
                mock.patch("urllib.request.urlopen", urlopen):
            rc, out, err = ghrest.call(["pr", "create", "--repo", "o/r", "--base", "main", "--head", "f",
                                        "--title", "T", "--body-file", "-"], lambda argv: (1, "", ""),
                                       stdin_text="B")
        self.assertEqual((rc, out, err), (0, "https://github.com/o/r/pull/2", ""))
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].full_url, "https://api.github.com/repos/o/r/pulls")
        self.assertEqual(seen[0].get_method(), "POST")
        self.assertEqual(seen[0].get_header("Authorization"), "Bearer " + TOKEN)
        self.assertNotIn(TOKEN, seen[0].data.decode())


class VerifyHeadTests(Base):
    """Issue 57: the committed ticket record's verify head against the PR head."""

    def record(self, verify_head, result="PASSED", sub="active"):
        self.write("docs/work/%s/T-7.md" % sub, "---\nid: T-7\nstatus: active\nverify_result: %s\nverify_head: %s\n---\n"
                   % (result, verify_head))

    def create(self, *extra):
        return self.run_tool("pr", "create", "--title", "x", "--body-file", self.body, *extra,
                             FAKE_GH_OUT="https://github.com/o/r/pull/1\n")

    def test_only_the_ticket_record_changed_no_warning(self):
        verified = self.git("rev-parse", "HEAD")
        self.record(verified)
        self.commit("ticket record")
        proc = self.create()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("warning", proc.stderr)
        self.assertIn("only ticket records changed", proc.stderr)

    def test_a_decision_record_after_verify_no_warning(self):
        """0.4.0: the same paperwork excludes as ticket-state's fingerprint (paths.decisions, facts,
        glossary); an unsafe value (a glob) is ignored, so code under it still warns."""
        self.write(".claude/harness-profile.json", json.dumps(
            {"paths": {"decisions": "docs/decisions", "glossary": "GLOSSARY.md", "facts": "src/*"}}))
        verified = self.commit("profile")
        self.record(verified)
        self.write("docs/decisions/0001-x.md", "# x\n")
        self.write("GLOSSARY.md", "# terms\n")
        self.commit("ticket record and decision")
        proc = self.create()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("stale", proc.stderr)
        self.assertIn("only ticket records changed", proc.stderr)
        # the refused glob is named (review fix T3: a refused exclude is a warning line)
        self.assertIn("warning: T-7: paths.facts 'src/*' could cover more than a doc folder", proc.stderr)
        self.write("src/app.py", "x = 2\n")
        self.commit("code")
        proc = self.create()
        self.assertIn("warning: T-7: the verify head %s" % verified[:10], proc.stderr)
        self.assertIn("src/app.py", proc.stderr)

    def test_a_paperwork_path_holding_code_is_refused_with_a_warning(self):
        """0.4.0 review fix T3: `paths.decisions: src` would hide code from the stale-evidence check;
        the exclude is refused (fail closed) and the refusal is a warning line."""
        self.write(".claude/harness-profile.json", json.dumps({"paths": {"decisions": "src"}}))
        self.write("src/app.py", "x = 1\n")
        verified = self.commit("profile and code")
        self.record(verified)
        self.write("src/app.py", "x = 2\n")
        self.commit("code after verify")
        proc = self.create()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("warning: T-7: paths.decisions 'src' holds tracked code", proc.stderr)
        self.assertIn("src/app.py", proc.stderr)

    def test_code_changed_after_verify_warns(self):
        verified = self.git("rev-parse", "HEAD")
        self.record(verified)
        self.write("src/app.py", "x = 2\n")
        self.commit("code after verify")
        proc = self.create()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("warning: T-7: the verify head %s" % verified[:10], proc.stderr)
        self.assertIn("src/app.py", proc.stderr)
        self.assertIn("verify --ticket T-7", proc.stderr)
        self.assertEqual(len(self.gh_calls()), 1)

    def test_no_verify_recorded_warns(self):
        self.record("")
        self.commit("ticket record")
        proc = self.create()
        self.assertIn("warning: T-7:", proc.stderr)
        self.assertIn("no verify run recorded", proc.stderr)

    def test_failed_result_warns_even_on_the_same_head(self):
        self.record("0" * 40, result="FAILED")
        head = self.commit("ticket")
        self.record(head, result="FAILED")
        self.git("add", "-A")
        self.git("commit", "-q", "--amend", "--no-edit")
        proc = self.create()
        self.assertIn("says verify FAILED", proc.stderr)

    def test_rebased_verify_head_warns(self):
        self.record("1" * 40)
        self.commit("ticket")
        proc = self.create()
        self.assertIn("not in the history", proc.stderr)

    def test_same_head_is_ok_and_explicit_ticket_wins(self):
        self.git("checkout", "-q", "-b", "feature-x")
        head = self.git("rev-parse", "HEAD")
        self.record(head)   # working tree only: the branch holds no committed record
        proc = self.create("--ticket", "T-7")
        self.assertIn("working tree", proc.stderr)
        self.assertIn("T-7: verify head %s in docs/work/active/T-7.md (working tree" % head[:10], proc.stderr)
        self.assertIn("is the PR head", proc.stderr)

    def verified_uncommitted(self):
        """verify's own flow: the code edit is uncommitted when verify runs (verify_head = the
        commit before it, verify_fingerprint = the tree's scoped fingerprint), then code and
        record are committed together."""
        ts = [sys.executable, os.path.join(PLUGIN, "bin", "ticket-state")]
        env = self.env()
        subprocess.run(ts + ["create", "T-7", "--title", "Thing", "--scope", "src"], cwd=self.repo, env=env,
                       capture_output=True, text=True, check=True)
        self.commit("ticket")
        before = self.git("rev-parse", "HEAD")
        self.write("src/app.py", "x = 2\n")
        fp = subprocess.run(ts + ["fingerprint", "--scope", "T-7"], cwd=self.repo, env=env, capture_output=True,
                            text=True, check=True).stdout.strip()
        p = os.path.join(self.repo, "docs/work/active/T-7.md")
        with open(p) as fh:
            text = fh.read()
        for key, value in (("verify_head", before), ("verify_fingerprint", fp), ("verify_result", "PASSED")):
            text = "\n".join(key + ": " + value if line.split(":")[0] == key else line for line in text.split("\n"))
        with open(p, "w") as fh:
            fh.write(text)
        self.commit("code and record")
        return before

    def test_verified_on_the_uncommitted_tree_then_committed_is_ok(self):
        self.verified_uncommitted()
        proc = self.create()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("warning", proc.stderr)
        self.assertIn("verify ran on the uncommitted tree that is now the PR head", proc.stderr)

    def test_an_edit_after_the_uncommitted_verify_warns(self):
        before = self.verified_uncommitted()
        self.write("src/app.py", "x = 3\n")
        self.commit("edit after verify")
        proc = self.create()
        self.assertIn("warning: T-7: the verify head %s" % before[:10], proc.stderr)
        self.assertIn("src/app.py", proc.stderr)

    def test_an_uncommitted_edit_after_verify_warns(self):
        before = self.verified_uncommitted()
        self.write("src/app.py", "x = 4\n")
        proc = self.create()
        self.assertIn("warning: T-7: the verify head %s" % before[:10], proc.stderr)

    def test_no_ticket_skips_with_a_note(self):
        self.git("checkout", "-q", "-b", "chore-docs")
        proc = self.create()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("verify-head check skipped", proc.stderr)
        self.assertNotIn("warning", proc.stderr)


if __name__ == "__main__":
    unittest.main()
