"""Tests for lib/harness_lib/sandbox.py and ghrest.py: Claude Code's sandbox on macOS (issues 26, 29).

gh output that shows the sandbox (keychain, x509 OSStatus -26276) is recognised; a denied write
names the folder; the REST fallback maps the harness's gh calls; the denyWrite list never holds a
bare `./.claude` and covers the hooks' self_protect list; worktree_blockers finds every entry that
covers .claude/worktrees.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_sandbox.py' -v
"""
import ast
import errno
import json
import os
import re
import sys
import tempfile
import unittest
from fnmatch import fnmatch

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
sys.path.insert(0, os.path.join(PLUGIN, "lib"))

from harness_lib import ghrest, sandbox  # noqa: E402

CERT_ERR = "error connecting to api.github.com\ntls: failed to verify certificate: x509: OSStatus -26276"
TOKEN_INVALID = "X Failed to log in to github.com account dev (default)\n- The token in default is invalid."
KEYCHAIN_ERRS = ("A Module Directory Service error has occurred.",
                 "failed to read token: A Module Directory Service error has occurred")


class KindTests(unittest.TestCase):
    def test_certificate_and_keychain_errors(self):
        self.assertEqual(sandbox.kind("", CERT_ERR), sandbox.CERT)
        for err in KEYCHAIN_ERRS:
            self.assertEqual(sandbox.kind(err), sandbox.KEYCHAIN, err)
        self.assertEqual(sandbox.kind(KEYCHAIN_ERRS[0], CERT_ERR), sandbox.CERT)   # the cert check outlasts the keychain

    def test_token_invalid_is_the_sandbox_only_when_gh_cannot_read_its_token(self):
        # review of issue 26: gh says "token ... is invalid" for a real dead token too
        calls = []

        def run(rc):
            def f(argv):
                calls.append(argv)
                return rc, "gho_" + "x" * 36 if rc == 0 else "", ""
            return f
        self.assertIsNone(sandbox.kind(TOKEN_INVALID))                         # no check possible: not the sandbox
        self.assertIsNone(sandbox.kind(TOKEN_INVALID, run=run(0)))             # gh reads its token: a real 401
        self.assertEqual(sandbox.kind(TOKEN_INVALID, run=run(1)), sandbox.KEYCHAIN)
        self.assertIsNone(sandbox.kind(TOKEN_INVALID, run=run(None)))          # timed out: unknown
        self.assertEqual(calls[0], ["gh", "auth", "token", "--hostname", "github.com"])
        self.assertIsNone(sandbox.kind("failed to read from keychain"))

    def test_other_errors_are_not_the_sandbox(self):
        for err in ("You are not logged into any GitHub hosts. To log in, run: gh auth login",
                    "HTTP 401: Bad credentials", "The token in keyring is invalid.", TOKEN_INVALID, "", None):
            self.assertIsNone(sandbox.kind(err), err)
            self.assertIsNone(sandbox.explain(err))

    def test_message_names_the_fallback_not_a_relogin(self):
        for k in (sandbox.CERT, sandbox.KEYCHAIN):
            m = sandbox.message(k)
            for part in ('"gh *"', "sandbox.excludedCommands", "gh auth login --insecure-storage", "gh auth token",
                         "never on a command", "do not log in again", "curl -K -",
                         "calls gh itself stays sandboxed", "`gh auth status` typed directly"):
                self.assertIn(part, m)
            self.assertNotIn("$(gh auth token)", m)   # review: no token on a command line

    def test_setup_doc_never_puts_the_token_on_a_command_line(self):
        with open(os.path.join(PLUGIN, "docs", "SETUP.md"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("$(gh auth token)", text)
        self.assertIn("| curl -sS -K - https://api.github.com/", text)


class WriteDeniedTests(unittest.TestCase):
    def test_names_the_data_folder(self):
        with tempfile.TemporaryDirectory() as d:
            exc = PermissionError(errno.EACCES, "Permission denied", os.path.join(d, "stats", "x.json.tmp"))
            text = sandbox.write_denied_text("tool", exc, d)
            self.assertIn("cannot write to the plugin data folder %s" % d, text)
            self.assertIn("sandbox.filesystem.allowWrite", text)

    def test_read_only_file_system_and_other_folders(self):
        exc = OSError(errno.EROFS, "Read-only file system", "/tmp/elsewhere/f")
        self.assertIn("cannot write to /tmp/elsewhere", sandbox.write_denied_text("tool", exc, "/tmp/data"))

    def test_other_errors_keep_the_old_message(self):
        self.assertIsNone(sandbox.write_denied_text("tool", ValueError("x")))
        self.assertIsNone(sandbox.write_denied_text("tool", FileNotFoundError(errno.ENOENT, "gone", "/x")))


def hook_protected_lists():
    out = []
    for rel in ("hooks/guard-files.py", "hooks/_guard_bash.py"):
        with open(os.path.join(PLUGIN, rel), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "PROTECTED" for t in node.targets):
                out.append(ast.literal_eval(node.value))
    return out


class DenyWriteListTests(unittest.TestCase):
    def test_never_a_bare_dot_claude(self):
        for facts in (None, "", ".claude/harness-facts.md", "docs/facts.md", ".claude/worktrees/x.md", "../x"):
            entries = sandbox.deny_write_list(facts)
            self.assertNotIn("./.claude", entries)
            self.assertNotIn(".claude", entries)
            self.assertEqual(sandbox.worktree_blockers(entries, "/tmp/r", "/tmp/home"), [], facts)

    def test_covers_the_hooks_self_protect_list_and_the_issue_list(self):
        entries = sandbox.deny_write_list()
        lists = hook_protected_lists()
        self.assertEqual(len(lists), 2)
        for globs in lists:
            for glob in globs:
                if glob.startswith(".git/config"):
                    continue     # left out on purpose: a sandbox deny would block git's own writes (push -u)
                covered = [e for e in entries if fnmatch(e[2:], glob) or glob.startswith(e[2:] + "/")]
                self.assertTrue(covered, glob)
        for part in ("settings.json", "settings.local.json", "switches.json", "switches.local.json", "skills",
                     "rules", "agents", "hooks", "harness-profile.json", "harness-facts.md", "consent.json"):
            self.assertIn("./.claude/" + part, entries)
        self.assertIn("./.mcp.json", entries)
        # 0.4.0: `git *` runs unsandboxed, so a hook or config a sandboxed command wrote would run outside
        self.assertEqual([e for e in entries if e.startswith("./.git")], ["./.git/hooks", "./.git/config"])

    def test_facts_path_follows_the_profile(self):
        self.assertIn("./.claude/team-facts.md", sandbox.deny_write_list(".claude/team-facts.md"))
        self.assertFalse([e for e in sandbox.deny_write_list("docs/facts.md") if "facts" in e])

    def test_setup_doc_says_to_reload_before_the_settings_step(self):
        # Issue 14: the reload comes right after install, before `harness-setup --write`
        with open(os.path.join(PLUGIN, "docs", "SETUP.md"), encoding="utf-8") as fh:
            text = fh.read()
        reload_at = text.find("Developer: Reload Window")
        self.assertGreater(reload_at, 0)
        self.assertLess(reload_at, text.find('bin/harness-setup" --write'))
        with open(os.path.join(PLUGIN, "skills", "setup", "SKILL.md"), encoding="utf-8") as fh:
            skill = fh.read()
        self.assertLess(skill.find("Developer: Reload Window"), skill.find("Hand over only the NEEDS YOU lines"))

    def test_setup_doc_shows_the_same_list(self):
        with open(os.path.join(PLUGIN, "docs", "SETUP.md"), encoding="utf-8") as fh:
            text = fh.read()
        block = re.search(r'"denyWrite": (\[[^\]]*\])', text)
        self.assertIsNotNone(block, "docs/SETUP.md has no denyWrite example")
        self.assertEqual(json.loads(block.group(1)), sandbox.deny_write_list())


class GitOwnFilesTests(unittest.TestCase):
    """Issue 81: the recommended sandbox settings must not block git's own files."""
    ROOT, HOME = "/tmp/proj", "/tmp/home"

    def excluded(self, command):
        rec = sandbox.recommended()["excludedCommands"]
        for spec in rec:
            pre = spec[:-2].strip() if spec.endswith(" *") else spec
            if command == pre or command.startswith(pre + " "):
                return True
        return False

    def covered_by_deny(self, path):
        path = os.path.realpath(path)
        for entry in sandbox.recommended()["filesystem"]["denyWrite"]:
            p = sandbox._resolve(entry, self.ROOT, self.HOME)
            if p and (path == p or path.startswith(p + os.sep)):
                return entry
        return None

    def test_git_config_lock_is_not_denied_and_config_writing_git_runs_unsandboxed(self):
        # 30 failures: git config branch.*, checkout -b with tracking, push -u
        # 0.4.0: .git/config and .git/hooks ARE denied to sandboxed commands (git runs outside the sandbox
        # and writes them itself, so its own writes still work); the lock file and refs stay writable
        self.assertTrue(self.covered_by_deny("/tmp/proj/.git/config"))
        self.assertTrue(self.covered_by_deny("/tmp/proj/.git/hooks/pre-commit"))
        for path in ("/tmp/proj/.git/config.lock", "/tmp/proj/.git/refs/heads/x"):
            self.assertIsNone(self.covered_by_deny(path), path)
        for cmd in ("git config branch.x.remote origin", "git checkout -b feat/x --track origin/main",
                    "git switch -c feat/x", "git push -u origin feat/x", "git -C ../wt commit -m x"):
            self.assertTrue(self.excluded(cmd), cmd)

    def test_worktree_index_lock_commit_runs_unsandboxed(self):
        # 6 failures: <repo>/.git/worktrees/<id>/index.lock is outside the worktree's write area
        self.assertIsNone(self.covered_by_deny("/tmp/proj/.git/worktrees/wt1/index.lock"))
        for cmd in ("git add -A", "git commit -m x", "git worktree add ../w -b x", "git worktree remove ../w"):
            self.assertTrue(self.excluded(cmd), cmd)

    def test_branch_switch_may_unlink_claude_files_because_git_is_excluded(self):
        # about 60 failures: a branch that changes .claude/** files; the controls stay denied for
        # sandboxed commands, so the git command that rewrites them must run outside the sandbox
        self.assertTrue(self.covered_by_deny("/tmp/proj/.claude/skills/x/SKILL.md"))
        self.assertTrue(self.covered_by_deny("/tmp/proj/.claude/settings.json"))
        for cmd in ("git switch main", "git checkout feat/x", "git checkout -- .claude/settings.json",
                    "git restore --source=HEAD~1 .claude", "git reset --hard origin/x"):
            self.assertTrue(self.excluded(cmd), cmd)
        self.assertFalse(self.excluded("gitk"))
        self.assertFalse(self.excluded("npm test"))

    def test_recommended_defaults_and_the_doc_example(self):
        rec = sandbox.recommended()
        self.assertIs(rec["autoAllowBashIfSandboxed"], True)
        self.assertIs(rec["allowUnsandboxedCommands"], True)
        self.assertEqual(rec["filesystem"]["denyWrite"], sandbox.deny_write_list())
        with open(os.path.join(PLUGIN, "docs", "SETUP.md"), encoding="utf-8") as fh:
            text = fh.read()
        block = re.search(r'<!-- sandbox-recommended -->\s*```json\n(.*?)\n```', text, re.S)
        self.assertIsNotNone(block, "docs/SETUP.md has no recommended sandbox example")
        self.assertEqual(json.loads(block.group(1)), {"sandbox": rec})


class WorktreeBlockerTests(unittest.TestCase):
    def test_parents_and_the_folder_itself(self):
        root, home = "/tmp/proj", "/tmp"
        for e in ("./.claude", ".claude", ".claude/", "./.claude/**", ".", "./", "/tmp/proj", "//tmp/proj",
                  "~", "~/", "/", ".claude/worktrees", ".claude/worktrees/a"):
            self.assertEqual(sandbox.worktree_blockers([e], root, home), [e], e)

    def test_narrow_entries_and_junk(self):
        root, home = "/tmp/proj", "/tmp/home"
        entries = ["./.claude/skills", ".claude/settings.json", "./src", "~/.ssh", "/etc", "", 3, None]
        self.assertEqual(sandbox.worktree_blockers(entries, root, home), [])
        self.assertEqual(sandbox.worktree_blockers("./.claude", root, home), [])


class RestPlanTests(unittest.TestCase):
    def test_issue_list_is_a_search(self):
        method, path, data, shape = ghrest.plan(["issue", "list", "--repo", "o/r", "--label", "harness-bug",
                                                 "--state", "all", "--search", "abc123", "--json", "number",
                                                 "--limit", "20"])
        self.assertEqual((method, data, shape), ("GET", None, "numbers"))
        self.assertTrue(path.startswith("/search/issues?q=repo%3Ao%2Fr+is%3Aissue+label%3A%22harness-bug%22+abc123"))
        self.assertIn("per_page=20", path)

    def test_comment_and_create(self):
        self.assertEqual(ghrest.plan(["issue", "comment", "7", "--repo", "o/r", "--body-file", "-"], "hi"),
                         ("POST", "/repos/o/r/issues/7/comments", {"body": "hi"}, "url"))
        self.assertEqual(ghrest.plan(["issue", "comment", "7", "--repo", "o/r", "--body", "+1"]),
                         ("POST", "/repos/o/r/issues/7/comments", {"body": "+1"}, "url"))
        self.assertEqual(ghrest.plan(["issue", "create", "--repo", "o/r", "--label", "a", "--label", "kind:x",
                                      "--title", "T", "--body-file", "-"], "B"),
                         ("POST", "/repos/o/r/issues", {"title": "T", "body": "B", "labels": ["a", "kind:x"]}, "url"))

    def test_api_get(self):
        self.assertEqual(ghrest.plan(["api", "repos/o/r/issues/7/comments?per_page=100&page=1"]),
                         ("GET", "/repos/o/r/issues/7/comments?per_page=100&page=1", None, "raw"))

    def test_unsupported_calls_have_no_fallback(self):
        for args in (["api", "-X", "PATCH", "user/repository_invitations/1"], ["api", "repos/../x"],
                     ["pr", "create", "--repo", "o/r"], ["issue", "list", "--repo", "bad repo"],
                     ["issue", "create", "--repo", "o/r", "--title", "T", "--body-file", "/etc/passwd"],
                     ["issue", "list", "--repo", "o/r", "--web"], ["auth", "status"], []):
            self.assertIsNone(ghrest.plan(args), args)

    def test_no_token_no_call(self):
        saved = {k: os.environ.pop(k, None) for k in ("GH_TOKEN", "GITHUB_TOKEN")}
        try:
            self.assertIsNone(ghrest.call(["issue", "comment", "7", "--repo", "o/r", "--body", "x"],
                                          lambda argv: (1, "", "keychain")))
        finally:
            os.environ.update({k: v for k, v in saved.items() if v is not None})


if __name__ == "__main__":
    unittest.main()
