"""harness-init writes a profile that is right for the whole team (C-27).

- `project` is the repo's name (the origin remote's repo, else the main checkout's folder), also in
  a linked worktree; never the worktree's folder.
- The trusted-repo line in setup.autoMode.environment carries no absolute path (harness-setup puts
  the folder in front for each developer).
- The env file is detected: `.env.local` or `.env` on disk (this checkout, else the main checkout),
  then an example file, then the README / AGENTS.md / CLAUDE.md / CONTRIBUTING.md text.
- An AGENTS.md-only repo gets a one-line CLAUDE.md that imports it.
- The harness tier gets `docs-lint brain --check required-files` / `--check ids` only when they pass on
  the repo as it will be after the write, so `verify --harness` passes on the first run in a repo
  without the docs layout.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_init_team.py' -v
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
HAVE_GIT = shutil.which("git") is not None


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
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.home = os.path.join(self.base, "home")
        os.makedirs(self.home)
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("CLAUDE_PROJECT_DIR", "HARNESS_TEMPLATES", "HARNESS_PROFILE_OVERLAY",
                                 "BRAIN_LINT_EXTRA", "GIT_DIR", "GIT_WORK_TREE")}
        self.env.update({"HOME": self.home, "CLAUDE_PLUGIN_DATA": os.path.join(self.base, "data"),
                         "HARNESS_SWITCHES": "defaults", "GIT_CONFIG_NOSYSTEM": "1",
                         "GIT_TERMINAL_PROMPT": "0", "PYTHONDONTWRITEBYTECODE": "1",
                         "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                         "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})
        self.empty_templates = os.path.join(self.base, "no-templates")
        os.makedirs(self.empty_templates)

    def repo(self, name="example-app"):
        root = os.path.join(self.base, name)
        os.makedirs(root)
        self.git(root, "init", "-q", "-b", "main")
        write(root, "README.md", "# example\n")
        self.commit(root)
        return root

    def git(self, root, *args):
        p = subprocess.run(["git", "-C", root, "-c", "commit.gpgsign=false"] + list(args), env=self.env,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def commit(self, root):
        self.git(root, "add", "-A")
        self.git(root, "commit", "-q", "--allow-empty", "-m", "c")

    def worktree(self, root, name="wt-feature-x"):
        wt = os.path.join(self.base, "worktrees", name)
        self.git(root, "worktree", "add", "-q", "-b", "feat/" + name, wt)
        return wt

    def run_tool(self, tool, root, *args, env=None):
        e = dict(self.env, **(env or {}))
        p = subprocess.run([sys.executable, os.path.join(BIN, tool)] + list(args), cwd=root, env=e,
                           capture_output=True, text=True, timeout=180)
        return p.returncode, p.stdout, p.stderr

    def init(self, root, *args):
        rc, out, err = self.run_tool("harness-init", root, "--root", root, *args)
        self.assertEqual(rc, 0, out + err)
        return out

    def profile_text(self, root):
        return read(root, ".claude/harness-profile.json")

    def planned(self, out):
        return json.loads(out[out.index("Planned .claude/harness-profile.json:"):].split("\n", 1)[1])


class NameAndPathTests(Base):
    def test_linked_worktree_writes_the_repo_name_and_no_absolute_path(self):
        root = self.repo("example-app")
        wt = self.worktree(root)
        self.init(wt, "--write", "--templates", self.empty_templates)
        text = self.profile_text(wt)
        data = json.loads(text)
        self.assertEqual(data["project"], "example-app")
        self.assertEqual(data["setup"]["autoMode"]["environment"], ["Trusted repo and its worktrees."])
        self.assertNotIn(self.base, text)
        self.assertNotIn("wt-feature-x", text)

    def test_the_origin_remote_names_the_project_and_the_trusted_line(self):
        root = self.repo("checkout-folder")
        self.git(root, "remote", "add", "origin", "https://user:tok@example.com/o/example-service.git")
        wt = self.worktree(root)
        for where in (root, wt):
            out = self.init(where, "--templates", self.empty_templates)
            data = self.planned(out)
            self.assertEqual(data["project"], "example-service")
            self.assertEqual(data["setup"]["autoMode"]["environment"],
                             ["Trusted repo (https://example.com/o/example-service.git) and its worktrees."])
            self.assertNotIn(self.base, json.dumps(data))
            self.assertNotIn("tok", json.dumps(data))

    def test_scp_style_origin(self):
        root = self.repo("checkout-folder")
        self.git(root, "remote", "add", "origin", "git@example.com:o/example-mobile.git")
        data = self.planned(self.init(root, "--templates", self.empty_templates))
        self.assertEqual(data["project"], "example-mobile")

    def test_a_plain_folder_without_git_keeps_the_folder_name(self):
        root = os.path.join(self.base, "plain-folder")
        os.makedirs(root)
        data = self.planned(self.init(root, "--templates", self.empty_templates))
        self.assertEqual(data["project"], "plain-folder")
        self.assertEqual(data["setup"]["autoMode"]["environment"], ["Trusted repo and its worktrees."])


class EnvFileTests(Base):
    def env_of(self, root, *args):
        data = self.planned(self.init(root, "--templates", self.empty_templates, *args))
        return data["envFiles"]["local"]

    def test_default_stays_env_local(self):
        self.assertEqual(self.env_of(self.repo()), ".env.local")

    def test_an_existing_env_local_wins(self):
        root = self.repo()
        write(root, ".env", "A=1\n")
        write(root, ".env.local", "A=2\n")
        self.assertEqual(self.env_of(root), ".env.local")

    def test_an_existing_env_file(self):
        root = self.repo()
        write(root, ".env", "A=secret-value-never-printed\n")
        out = self.init(root, "--write", "--templates", self.empty_templates)
        self.assertNotIn("secret-value-never-printed", out)
        self.assertEqual(json.loads(self.profile_text(root))["envFiles"]["local"], ".env")
        self.assertEqual(read(root, ".worktreeinclude"), ".env\n")
        self.assertIn(".env", read(root, ".claude/harness-facts.md"))
        self.assertNotIn(".env.local", read(root, ".claude/harness-facts.md"))

    def test_the_main_checkouts_env_file_is_seen_from_a_worktree(self):
        root = self.repo()
        write(root, ".gitignore", ".env\n")
        self.commit(root)
        write(root, ".env", "A=1\n")
        wt = self.worktree(root)
        self.assertFalse(os.path.exists(os.path.join(wt, ".env")))
        self.assertEqual(self.env_of(wt), ".env")

    def test_an_example_file_names_it(self):
        root = self.repo()
        write(root, ".env.example", "A=\n")
        self.assertEqual(self.env_of(root), ".env")
        root2 = self.repo("other")
        write(root2, ".env.local.example", "A=\n")
        self.assertEqual(self.env_of(root2), ".env.local")

    def test_the_readme_names_it(self):
        root = self.repo()
        write(root, "README.md", "# example\n\nCopy the sample: `cp .env.sample .env`, then fill it.\n")
        self.assertEqual(self.env_of(root), ".env")
        root2 = self.repo("other")
        write(root2, "README.md", "Put your keys in `.env.local`.\n")
        self.assertEqual(self.env_of(root2), ".env.local")
        root3 = self.repo("both")
        write(root3, "README.md", "Use .env for shared and .env.local for yours.\n")
        self.assertEqual(self.env_of(root3), ".env.local")

    def test_a_gitignore_line_alone_is_not_evidence(self):
        root = self.repo()
        write(root, ".gitignore", ".env\n.env*.local\n")
        self.assertEqual(self.env_of(root), ".env.local")

    def test_a_kept_profile_names_the_worktreeinclude_line(self):
        root = self.repo()
        write(root, ".claude/harness-profile.json", json.dumps({"envFiles": {"local": ".env"}}))
        self.init(root, "--write", "--templates", self.empty_templates)
        self.assertEqual(read(root, ".worktreeinclude"), ".env\n")


class AgentsMdTests(Base):
    def templates(self):
        tdir = os.path.join(self.base, "tpl")
        write(tdir, "CLAUDE.md", "# CLAUDE.md\n\n## Working agreement\n")
        write(tdir, "docs/INDEX.md", "index\n")
        return tdir

    def test_an_agents_md_only_repo_gets_a_one_line_import(self):
        root = self.repo()
        write(root, "AGENTS.md", "# Agents\n\nrules\n")
        out = self.init(root, "--write", "--templates", self.templates())
        self.assertEqual(read(root, "CLAUDE.md"), "@AGENTS.md\n")
        self.assertIn("AGENTS.md", out)
        self.assertEqual(read(root, "AGENTS.md"), "# Agents\n\nrules\n")
        self.assertEqual(read(root, "docs/INDEX.md"), "index\n")

    def test_the_plugin_template_is_not_used_for_an_agents_md_repo(self):
        root = self.repo()
        write(root, "AGENTS.md", "# Agents\n")
        self.init(root, "--write")
        self.assertEqual(read(root, "CLAUDE.md"), "@AGENTS.md\n")

    def test_without_agents_md_the_template_is_written(self):
        root = self.repo()
        self.init(root, "--write", "--templates", self.templates())
        self.assertIn("Working agreement", read(root, "CLAUDE.md"))

    def test_an_existing_claude_md_is_kept(self):
        root = self.repo()
        write(root, "AGENTS.md", "# Agents\n")
        write(root, "CLAUDE.md", "mine\n")
        self.init(root, "--write", "--templates", self.templates())
        self.assertEqual(read(root, "CLAUDE.md"), "mine\n")


class HarnessTierTests(Base):
    """`verify --harness` passes on the first run, with or without the docs layout."""

    def brain_cmds(self, root):
        tiers = json.loads(self.profile_text(root))["verify"]["tiers"]["harness"]
        return [s["cmd"] for s in tiers if s["name"] == "docs-lint"]

    def verify_harness(self, root):
        self.commit(root)
        rc, out, err = self.run_tool("verify", root, "--harness", env={"CLAUDE_PROJECT_DIR": root})
        self.assertEqual(rc, 0, out + err)
        self.assertIn("TIER harness: PASSED", out)
        return out

    def test_a_repo_without_the_docs_layout_passes_on_the_first_run(self):
        root = self.repo()
        write(root, "docs/guide.md", "# Guide\n\nHow to build.\n")
        self.commit(root)
        out = self.init(root, "--write", "--no-templates")
        self.assertEqual(self.brain_cmds(root), [["docs-lint", "brain", "--check", "ids"]])
        self.assertIn("required-files", out)
        self.assertFalse(os.path.exists(os.path.join(root, "docs", "PROJECT_STATE.md")))
        self.verify_harness(root)

    def test_a_legacy_decision_name_leaves_ids_out_with_a_note(self):
        root = self.repo()
        write(root, "docs/guide.md", "# Guide\n")
        write(root, "docs/decisions/D-0001-pick-a-db.md", "# D-0001\n")
        self.commit(root)
        out = self.init(root, "--write", "--templates", self.empty_templates)
        self.assertEqual(self.brain_cmds(root), [])
        self.assertIn("brain.baselineFile", out)
        self.verify_harness(root)

    def test_a_kept_project_state_without_the_handoff_leaves_required_files_out(self):
        root = self.repo()
        write(root, "docs/PROJECT_STATE.md", "# Facts\n\nnothing here\n")
        self.commit(root)
        self.init(root, "--write")
        self.assertEqual(read(root, "docs/PROJECT_STATE.md"), "# Facts\n\nnothing here\n")
        self.assertEqual(self.brain_cmds(root), [["docs-lint", "brain", "--check", "ids"]])
        self.verify_harness(root)

    def test_the_full_template_layout_keeps_required_files(self):
        root = self.repo()
        os.makedirs(os.path.join(root, "docs"))
        self.init(root, "--write")
        self.assertEqual(self.brain_cmds(root),
                         [["docs-lint", "brain", "--check", "required-files", "--check", "ids"]])
        out = self.verify_harness(root)
        self.assertIn("[PASSED] harness/docs-lint", out)

    def test_a_force_rerun_over_the_full_layout_keeps_required_files(self):
        root = self.repo()
        os.makedirs(os.path.join(root, "docs"))
        self.init(root, "--write")
        self.commit(root)
        self.init(root, "--write", "--force")
        self.assertEqual(self.brain_cmds(root),
                         [["docs-lint", "brain", "--check", "required-files", "--check", "ids"]])


if __name__ == "__main__":
    unittest.main()
