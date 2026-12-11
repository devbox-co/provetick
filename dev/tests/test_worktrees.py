"""Tests for bin/harness-worktrees (list and prune) and lib/harness_lib/worktrees.py.

Each test builds, in a temp folder, a bare `origin` repository, a clone of it (the main checkout)
and linked worktrees in every state the prune rule judges: merged and clean, pushed and clean,
dirty, not pushed, outside the allowed folders, locked. Pushed and merged are real git states
(a local bare origin), so nothing touches the network. HOME, CLAUDE_CONFIG_DIR and the git config
point into the temp folder.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_worktrees.py' -v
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
TOOL = os.path.join(PLUGIN, "bin", "harness-worktrees")
HAVE_GIT = shutil.which("git") is not None
SESSION = "11111111-2222-3333-4444-555555555555"
CLEARED = ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_CONFIG_DIR",
           "HARNESS_SWITCHES", "GIT_DIR", "GIT_WORK_TREE", "XDG_CONFIG_HOME")


@unittest.skipUnless(HAVE_GIT, "git is needed")
class WorktreesBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.home = os.path.join(self.base, "home")
        self.config = os.path.join(self.base, "claude-config")
        os.makedirs(self.home)
        os.makedirs(self.config)
        gitconfig = os.path.join(self.base, "gitconfig")
        with open(gitconfig, "w") as fh:
            fh.write("[init]\n\tdefaultBranch = main\n[user]\n\tname = t\n\temail = t@example.invalid\n"
                     "[commit]\n\tgpgsign = false\n")
        self.env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        self.env.update(HOME=self.home, GIT_CONFIG_GLOBAL=gitconfig, GIT_CONFIG_NOSYSTEM="1",
                        GIT_TERMINAL_PROMPT="0", CLAUDE_CONFIG_DIR=self.config, PYTHONDONTWRITEBYTECODE="1")
        self.origin = os.path.join(self.base, "origin.git")
        self.git(self.base, "init", "-q", "--bare", self.origin)
        self.main = os.path.join(self.base, "proj")
        self.git(self.base, "clone", "-q", self.origin, self.main)
        self.write(self.main, "README.md", "x\n")
        self.write(self.main, ".gitignore", ".claude/worktrees/\n")
        self.git(self.main, "add", "-A")
        self.git(self.main, "commit", "-qm", "init")
        self.git(self.main, "push", "-q", "origin", "main")
        self.git(self.main, "remote", "set-head", "origin", "main")

    # helpers ------------------------------------------------------------------------------
    def git(self, cwd, *args):
        p = subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True, env=self.env)
        self.assertEqual(p.returncode, 0, (args, p.stderr))
        return p.stdout

    def write(self, base, rel, text):
        p = os.path.join(base, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
        return p

    def add(self, path, branch, commit=False, push=False, merge=False):
        """A linked worktree at path on a new branch from main; optionally one commit, pushed, or
        merged into main (and main pushed)."""
        self.git(self.main, "worktree", "add", "-q", "-b", branch, path, "main")
        if commit or push or merge:
            self.write(path, branch.replace("/", "-") + ".txt", branch + "\n")
            self.git(path, "add", "-A")
            self.git(path, "commit", "-qm", branch)
        if push:
            self.git(path, "push", "-q", "origin", branch)
        if merge:
            self.git(self.main, "merge", "-q", "--no-ff", "-m", "merge " + branch, branch)
            if self.git(self.main, "remote").strip():
                self.git(self.main, "push", "-q", "origin", "main")
        return path

    def wt(self, *parts):
        return os.path.join(self.main, ".claude", "worktrees", *parts)

    def run_tool(self, *args, cwd=None, env=None, stdin=None):
        p = subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True,
                           cwd=cwd or self.main, env=dict(self.env, **(env or {})),
                           stdin=subprocess.DEVNULL if stdin is None else None,
                           input=stdin, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def listing(self, cwd=None, env=None):
        rc, out, err = self.run_tool("list", "--json", cwd=cwd, env=env)
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        return data, {os.path.realpath(w["path"]): w for w in data["worktrees"]}

    def scenario(self):
        """Every state at once; returns the paths."""
        s = {
            "merged": self.add(self.wt("agent-a1b2c3"), "feat/merged", merge=True),
            "dirty": self.add(self.wt("dirty"), "feat/dirty", merge=True),
            "local": self.add(self.wt("local"), "feat/local", commit=True),
            "pushed": self.add(os.path.join(self.base, "proj-wt", "pushed"), "feat/pushed", push=True),
            "lookalike": self.add(os.path.join(self.base, "proj-wt-old", "x"), "feat/lookalike", merge=True),
            "elsewhere": self.add(os.path.join(self.base, "elsewhere", "y"), "feat/elsewhere", merge=True),
        }
        self.write(s["dirty"], "notes.txt", "work in progress\n")
        return s


class ListTests(WorktreesBase):
    def test_list_reports_every_worktree_with_its_state(self):
        s = self.scenario()
        data, by = self.listing()
        self.assertEqual(data["default"], "origin/main")
        self.assertTrue(data["complete"])
        self.assertEqual(len(data["worktrees"]), 7)
        main = by[os.path.realpath(self.main)]
        self.assertTrue(main["main"])
        self.assertFalse(main["removable"])
        self.assertEqual(by[s["merged"]]["state"], "merged")
        self.assertEqual(by[s["merged"]]["branch"], "feat/merged")
        self.assertEqual(by[s["merged"]]["uncommitted"], 0)
        self.assertEqual(by[s["dirty"]]["uncommitted"], 1)
        self.assertEqual(by[s["local"]]["state"], "local")
        self.assertEqual(by[s["pushed"]]["state"], "pushed")
        removable = sorted(p for p, w in by.items() if w["removable"])
        self.assertEqual(removable, sorted([s["merged"], s["pushed"]]))
        self.assertIn("uncommitted", by[s["dirty"]]["reason"])
        self.assertIn("not pushed", by[s["local"]]["reason"])
        for k in ("lookalike", "elsewhere"):
            self.assertIn("outside", by[s[k]]["reason"], k)

    def test_text_list_names_branch_state_and_count(self):
        s = self.scenario()
        rc, out, _ = self.run_tool("list")
        self.assertEqual(rc, 0)
        self.assertIn("feat/pushed", out)
        self.assertIn("1 uncommitted", out)
        self.assertIn("main checkout", out)
        self.assertIn("2 can be removed", out)
        self.assertIn("harness-worktrees prune", out)

    def test_created_by_this_session_from_the_subagent_transcript(self):
        s = self.scenario()
        sub = os.path.join(self.config, "projects", "-tmp-proj", SESSION, "subagents")
        os.makedirs(sub)
        self.write(sub, "agent-a1b2c3.jsonl", "")
        _, by = self.listing(env={"CLAUDE_CODE_SESSION_ID": SESSION})
        self.assertEqual(by[s["merged"]]["created_by"], "this session")
        self.assertEqual(by[s["pushed"]]["created_by"], "other")
        _, by = self.listing(env={"CLAUDE_CODE_SESSION_ID": "another-session"})
        self.assertEqual(by[s["merged"]]["created_by"], "other")

    def test_locked_worktree_is_kept(self):
        p = self.add(self.wt("locked"), "feat/locked", merge=True)
        self.git(self.main, "worktree", "lock", p)
        _, by = self.listing()
        self.assertFalse(by[p]["removable"])
        self.assertIn("locked", by[p]["reason"])

    def test_no_remote_judges_merged_against_the_local_main_branch(self):
        self.git(self.main, "remote", "remove", "origin")
        p = self.add(self.wt("m"), "feat/m", merge=True)
        q = self.add(self.wt("q"), "feat/q", commit=True)
        data, by = self.listing()
        self.assertEqual(data["default"], "main")
        self.assertTrue(by[p]["removable"])
        self.assertFalse(by[q]["removable"])

    def test_works_from_inside_a_linked_worktree(self):
        s = self.scenario()
        data, by = self.listing(cwd=s["local"])
        self.assertEqual(os.path.realpath(data["main_checkout"]), os.path.realpath(self.main))
        self.assertEqual(len(by), 7)

    def test_not_a_git_repo_is_usage_error(self):
        empty = os.path.join(self.base, "empty")
        os.makedirs(empty)
        rc, _, err = self.run_tool("list", cwd=empty, env={"GIT_CEILING_DIRECTORIES": self.base})
        self.assertEqual(rc, 2)
        self.assertIn("not a git", err)


class PruneTests(WorktreesBase):
    def test_prune_yes_removes_only_merged_or_pushed_clean_worktrees_in_the_allowed_folders(self):
        s = self.scenario()
        rc, out, err = self.run_tool("prune", "--yes")
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.exists(s["merged"]))
        self.assertFalse(os.path.exists(s["pushed"]))
        for k in ("dirty", "local", "lookalike", "elsewhere"):
            self.assertTrue(os.path.isdir(s[k]), k)
        self.assertTrue(os.path.isdir(self.main))
        self.assertIn("removed", out)
        self.assertIn("kept", out)
        self.assertIn("uncommitted", out)
        # branches are never deleted
        branches = self.git(self.main, "branch", "--format=%(refname:short)").split()
        self.assertIn("feat/merged", branches)
        self.assertIn("feat/pushed", branches)
        _, by = self.listing()
        self.assertEqual(len(by), 5)

    def test_prune_without_yes_and_no_terminal_removes_nothing(self):
        s = self.scenario()
        rc, out, _ = self.run_tool("prune")
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isdir(s["merged"]))
        self.assertTrue(os.path.isdir(s["pushed"]))
        self.assertIn("--yes", out)

    def test_prune_answer_no_removes_nothing(self):
        s = self.scenario()
        rc, out, _ = self.run_tool("prune", "--confirm-stdin", stdin="n\n")
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isdir(s["merged"]))
        rc, out, _ = self.run_tool("prune", "--confirm-stdin", stdin="y\n")
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(s["merged"]))

    def test_prune_keeps_the_worktree_you_are_in(self):
        p = self.add(self.wt("here"), "feat/here", merge=True)
        rc, out, _ = self.run_tool("prune", "--yes", cwd=p)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isdir(p))
        self.assertIn("you are in it", out)

    def test_prune_never_removes_the_main_checkout_even_when_run_there(self):
        rc, out, _ = self.run_tool("prune", "--yes")
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isdir(os.path.join(self.main, ".git")))
        self.assertIn("nothing to remove", out)

    def test_ignored_files_do_not_make_a_worktree_dirty_but_untracked_do(self):
        p = self.add(self.wt("ign"), "feat/ign", merge=True)
        self.write(p, ".claude/worktrees/keep", "x")      # ignored by .gitignore
        _, by = self.listing()
        self.assertEqual(by[p]["uncommitted"], 0)
        self.write(p, "new.txt", "x")
        _, by = self.listing()
        self.assertEqual(by[p]["uncommitted"], 1)
        self.assertFalse(by[p]["removable"])


if __name__ == "__main__":
    unittest.main()
