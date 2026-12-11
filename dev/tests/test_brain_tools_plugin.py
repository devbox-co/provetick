"""Tests for bin/docs-lint (subcommands ids, brain, docs, location, instructions), the old-name shims,
lib/harness_lib/brain.py and templates/.

Run:  cd plugins/harness && python3 -m unittest tests.test_brain_tools_plugin -v
Each test builds a temp git repo from templates/ (as harness-init would: files copied, the
.gitignore lines added, a profile written) and runs the tools as subprocesses with
CLAUDE_PROJECT_DIR pointing at that repo, a temp HOME and CLAUDE_PLUGIN_DATA, so nothing reads or
writes the real project or home folder.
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

PROFILE = {"project": "example-app", "mainBranches": ["main"],
           "paths": {"lessons": "docs/brain/lessons", "systemTruth": "docs/PROJECT_STATE.md"}}

# A legacy layout: everything one level deeper (docs/current), mapped through the profile.
LEGACY_PROFILE = {
    "project": "example-app", "mainBranches": ["main"],
    "paths": {"docsRoot": "docs/current", "lessons": "docs/current/brain/lessons", "lessonsIndex": "",
              "systemTruth": "docs/current/PROJECT_STATE.md", "work": "docs/current/work",
              "decisions": "docs/decisions"},
    "brain": {"legacyMaxLesson": 2, "header": {"keys": {"Status": "WARN", "Owner": "ERROR"}}},
}


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as fh:
        return fh.read()


def bullet_lesson(lid, status="OPEN", date="2026-12-01"):
    return ("# %s — a lesson\n\n- **ID:** %s\n- **Date:** %s\n- **Area:** docs\n- **What happened:** x\n"
            "- **Incorrect assumption or failure:** x\n- **Impact:** x\n- **How it was detected:** x\n"
            "- **Correct behaviour:** x\n- **Permanent prevention:** x\n- **Related Brain documents:** x\n"
            "- **Status:** %s\n- **Classification:** UNTRIAGED\n" % (lid, lid, date, status))


SUBCOMMAND = {"brain-ids": "ids", "brain-lint": "brain", "docs-check": "docs",
              "md-location-check": "location", "instructions-check": "instructions"}


@unittest.skipUnless(HAVE_GIT, "git is required")
class Base(unittest.TestCase):
    profile = PROFILE

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = os.path.realpath(self.tmp.name)
        self.root = os.path.join(base, "repo")
        self.home = os.path.join(base, "home")
        os.makedirs(self.home)
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("CLAUDE_PROJECT_DIR", "HARNESS_PROFILE_OVERLAY", "BRAIN_LINT_EXTRA")}
        self.env.update({"CLAUDE_PROJECT_DIR": self.root, "HOME": self.home,
                         "CLAUDE_PLUGIN_DATA": os.path.join(base, "data"), "HARNESS_SWITCHES": "defaults",
                         "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                         "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"})
        self.build()

    def tearDown(self):
        self.tmp.cleanup()

    def build(self):
        shutil.copytree(TEMPLATES, self.root)
        write(self.root, ".gitignore", ".harness/\n.claude/switches.local.json\n")  # harness-init adds these
        write(self.root, ".claude/harness-profile.json", json.dumps(self.profile, indent=2))
        self.git("init", "-q", "-b", "main")
        self.commit("init")

    def git(self, *args):
        p = subprocess.run(["git", "-C", self.root] + list(args), env=self.env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", msg)

    def run_tool(self, tool, *args, env=None):
        """`tool` is "docs-lint <subcommand>" (the entry point since 0.4.0)."""
        name, sub = tool.split()
        p = subprocess.run([sys.executable, os.path.join(BIN, name), sub] + list(args),
                           cwd=self.root,
                           env=env or self.env, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout, p.stderr

    def lint(self, *args):
        return self.run_tool("docs-lint brain", "--today", TODAY, "--json", *args)

    def lint_json(self, *args):
        rc, out, err = self.lint(*args)
        self.assertIn(rc, (0, 1), err)
        return rc, json.loads(out)

    def errors_of(self, data, check):
        return [f for f in data["findings"] if f["check"] == check and f["severity"] == "ERROR"]


class CleanTemplateRepoTests(Base):
    def test_every_tool_passes_on_a_fresh_template_repo(self):
        for tool, args in (("docs-lint brain", ["--today", TODAY]), ("docs-lint ids", ["check"]),
                           ("docs-lint ids", ["index", "--check"]), ("docs-lint docs", []),
                           ("docs-lint location", ["--include-untracked"]), ("docs-lint instructions", [])):
            rc, out, err = self.run_tool(tool, *args)
            self.assertEqual(rc, 0, "%s %s: %s %s" % (tool, args, out[-2000:], err[-500:]))

    def test_template_lessons_index_is_what_brain_ids_generates(self):
        before = read(self.root, "docs/brain/LESSONS.md")
        rc, out, _ = self.run_tool("docs-lint ids", "index")
        self.assertEqual(rc, 0)
        self.assertIn("already current", out)
        self.assertEqual(read(self.root, "docs/brain/LESSONS.md"), before)
        self.assertIn("do not edit", before)

    def test_template_claude_md_is_within_the_starter_size(self):
        text = read(self.root, "CLAUDE.md")
        self.assertLessEqual(len(text.splitlines()), 60)
        self.assertLessEqual(len(text.encode("utf-8")), 4096)

    def test_root_flag_wins_over_claude_project_dir(self):
        env = dict(self.env, CLAUDE_PROJECT_DIR=os.path.join(self.home))
        rc, out, err = self.run_tool("docs-lint brain", "--root", self.root, "--today", TODAY, env=env)
        self.assertEqual(rc, 0, out + err)

    def test_a_dated_last_verified_goes_stale_as_a_warning_only(self):
        p = "docs/INDEX.md"
        write(self.root, p, read(self.root, p).replace("Last verified: YYYY-MM-DD", "Last verified: 2026-01-01"))
        rc, data = self.lint_json()
        self.assertEqual(rc, 0)
        self.assertTrue(any(f["check"] == "stale" and f["file"] == p for f in data["findings"]))


class SeededProblemTests(Base):
    def test_broken_link_fails_brain_lint_and_docs_check(self):
        write(self.root, "docs/architecture/api.md",
              "# API\n\n> Status: DRAFT\n> Owner: someone\n\nSee [the plan](missing-plan.md).\n")
        self.commit("broken link")
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertEqual([(f["file"], f["line"]) for f in self.errors_of(data, "links")],
                         [("docs/architecture/api.md", 6)])
        rc, out, _ = self.run_tool("docs-lint docs")
        self.assertEqual(rc, 1)
        self.assertIn("docs/architecture/api.md:6: missing-file: missing-plan.md", out)

    def test_docs_check_baseline_from_profile_and_from_file(self):
        write(self.root, "docs/a.md", "[x](nope.md)\n[y](INDEX.md#no-such-heading)\n")
        self.commit("two broken")
        rc, out, _ = self.run_tool("docs-lint docs")
        self.assertEqual(rc, 1)
        self.assertIn("TOTAL: 2 broken (files 1, anchors 1)", out)
        prof = dict(PROFILE, docs={"brokenLinkBaseline": 2})
        write(self.root, ".claude/harness-profile.json", json.dumps(prof))
        rc, out, _ = self.run_tool("docs-lint docs", "--summary")
        self.assertEqual(rc, 0, out)
        self.assertIn("baseline 2 (profile docs.brokenLinkBaseline)", out)
        write(self.root, ".claude/harness-profile.json", json.dumps(dict(PROFILE, docs={"baselineFile": "docs-baseline.txt"})))
        write(self.root, "docs-baseline.txt", "1\n")
        rc, out, _ = self.run_tool("docs-lint docs", "--summary")
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.run_tool("docs-lint docs", "--baseline", "5")[0], 0)

    def test_bad_lesson_id_fails_ids(self):
        write(self.root, "docs/brain/lessons/L-20261340-bad-date.md", bullet_lesson("L-20261340-bad-date"))
        write(self.root, "docs/brain/lessons/lesson-without-id.md", bullet_lesson("L-x"))
        write(self.root, "docs/brain/lessons/L-001-legacy.md", bullet_lesson("L-001"))
        self.run_tool("docs-lint ids", "index")
        rc, data = self.lint_json("--check", "ids")
        self.assertEqual(rc, 1)
        msgs = " | ".join(f["message"] for f in self.errors_of(data, "ids"))
        self.assertIn("does not hold a real date", msgs)
        self.assertIn("file name must be L-YYYYMMDD-<slug>.md", msgs)
        self.assertIn("outside the legacy range", msgs)
        self.assertEqual(self.run_tool("docs-lint ids", "check")[0], 1)

    def test_decision_and_changelog_names_and_hand_kept_counts(self):
        write(self.root, "docs/decisions/0007-old-style.md", "# x\n")
        write(self.root, "docs/brain/changelog/2026-13-01-bad.md", "# x\n")
        write(self.root, "docs/playbooks/deploy.md", "# Deploy\n\n> Status: DRAFT\n> Owner: x\n\nOPEN 3 of 9 lessons.\n")
        rc, data = self.lint_json("--check", "ids")
        files = sorted(f["file"] for f in self.errors_of(data, "ids"))
        self.assertEqual(files, ["docs/brain/changelog/2026-13-01-bad.md", "docs/decisions/0007-old-style.md",
                                 "docs/playbooks/deploy.md"])

    def test_more_than_25_open_lessons_fails_inbox_cap(self):
        for i in range(26):
            write(self.root, "docs/brain/lessons/L-20261201-case-%02d.md" % i, bullet_lesson("L-20261201-case-%02d" % i))
        self.run_tool("docs-lint ids", "index")
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertEqual(len(self.errors_of(data, "inbox-cap")), 1)
        self.assertIn("26 OPEN lessons, cap 25", self.errors_of(data, "inbox-cap")[0]["message"])
        os.remove(os.path.join(self.root, "docs/brain/lessons/L-20261201-case-00.md"))
        self.run_tool("docs-lint ids", "index")
        self.assertEqual(self.lint_json()[0], 0)

    def test_new_md_in_the_wrong_place_fails_md_location_check(self):
        self.git("checkout", "-q", "-b", "feat/x")
        write(self.root, "notes/scratch-thoughts.md", "# x\n")
        write(self.root, "docs/architecture/ok.md", "# ok\n")
        self.commit("add docs")
        rc, out, _ = self.run_tool("docs-lint location", "--since", "main")
        self.assertEqual(rc, 1)
        self.assertIn("notes/scratch-thoughts.md:", out)
        self.assertNotIn("docs/architecture/ok.md:", out)
        self.assertIn("2 added .md file(s) since main, 1 outside", out)
        rc, out, _ = self.run_tool("docs-lint location")  # default REF = the main branch
        self.assertEqual(rc, 1, out)
        write(self.root, "elsewhere/untracked.md", "# x\n")
        self.assertIn("elsewhere/untracked.md", self.run_tool("docs-lint location", "--include-untracked")[1])

    def test_md_location_check_is_not_available_without_the_config(self):
        os.remove(os.path.join(self.root, ".claude/doc-locations.json"))
        rc, out, _ = self.run_tool("docs-lint location", "--since", "main")
        self.assertEqual(rc, 3)
        self.assertIn("NOT AVAILABLE", out)

    def test_claude_md_over_budget_fails_instructions_check(self):
        write(self.root, "CLAUDE.md", read(self.root, "CLAUDE.md") + "- filler line\n" * 200)
        rc, out, _ = self.run_tool("docs-lint instructions", "--only", "budget")
        self.assertEqual(rc, 1)
        self.assertIn("CLAUDE.md:1: budget: CLAUDE.md is", out)
        self.assertIn("over the 200-line budget", out)
        prof = dict(PROFILE, budgets={"claudeMdLines": 400, "claudeMdBytes": 9000})
        write(self.root, ".claude/harness-profile.json", json.dumps(prof))
        self.assertEqual(self.run_tool("docs-lint instructions", "--only", "budget")[0], 0)

    def test_skill_and_rule_budgets_and_frontmatter(self):
        write(self.root, ".claude/skills/deploy/SKILL.md",
              "---\nname: deploy\ndescription: %s\n---\n\n# Deploy\n" % ("x" * 1600))
        write(self.root, ".claude/rules/big.md", "line\n" * 201)
        write(self.root, ".claude/agents/scout.md", "---\nname: other\n---\nbody\n")
        rc, out, _ = self.run_tool("docs-lint instructions")
        self.assertEqual(rc, 1)
        self.assertIn(".claude/skills/deploy/SKILL.md:1: budget: description + when_to_use is 1600", out)
        self.assertIn(".claude/rules/big.md:1: budget: rule is 201 lines", out)
        self.assertIn("frontmatter key 'description' is missing", out)
        self.assertIn("name 'other' does not match 'scout'", out)

    def test_instructions_paths_links_and_home_paths(self):
        home_path = "/" + "Users/someone/x"
        write(self.root, ".claude/rules/a.md", "See `docs/nope.md` and [x](../missing.md) and %s.\n" % home_path)
        rc, out, _ = self.run_tool("docs-lint instructions")
        self.assertEqual(rc, 1)
        for rule in ("paths: backticked path does not exist: docs/nope.md", "links: broken link target",
                     "abs-path"):
            self.assertIn(rule, out)

    def test_missing_handoff_line_fails_required_files(self):
        p = "docs/PROJECT_STATE.md"
        write(self.root, p, read(self.root, p).replace("NEXT EXACT ACTION:", "NEXT EXACT ACTION"))
        rc, data = self.lint_json("--check", "required-files")
        self.assertEqual(rc, 1)
        self.assertIn("no `NEXT EXACT ACTION:` line", self.errors_of(data, "required-files")[0]["message"])
        os.remove(os.path.join(self.root, "docs/INDEX.md"))
        rc, data = self.lint_json("--check", "required-files")
        self.assertIn("docs/INDEX.md", [f["file"] for f in self.errors_of(data, "required-files")])

    def test_overclaim_warns_without_evidence_and_not_with_it(self):
        write(self.root, "docs/architecture/a.md", "# A\n\n> Status: DRAFT\n> Owner: x\n\n"
              "The login bug is fixed.\n\n\n\n\nThe export is deployed (`verify --app`, exit 0).\n\n\n\n\n"
              "It is not verified that the cache is safe.\n")
        rc, data = self.lint_json("--check", "overclaim")
        self.assertEqual(rc, 0)
        lines = [f["line"] for f in data["findings"] if f["check"] == "overclaim"]
        self.assertEqual(lines, [6])

    def test_append_only_changelog_file(self):
        prof = dict(PROFILE, paths=dict(PROFILE["paths"], changelog="docs/brain/CHANGELOG.md"))
        write(self.root, ".claude/harness-profile.json", json.dumps(prof))
        write(self.root, "docs/brain/CHANGELOG.md", "# Changelog\n\n## 2026-12-01: first\n")
        self.commit("changelog")
        rc, out, _ = self.run_tool("docs-lint ids", "new", "changelog", "second", "--today", TODAY)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.lint_json("--check", "append-only")[0], 0)
        write(self.root, "docs/brain/CHANGELOG.md", "# Changelog (edited)\n")
        rc, data = self.lint_json("--check", "append-only")
        self.assertEqual(rc, 1)

    def test_suppression_comment_hides_a_finding_and_is_counted(self):
        write(self.root, "docs/a.md", "<!-- brain-lint: ignore links -->\n[x](gone.md)\n")
        rc, data = self.lint_json("--check", "links")
        self.assertEqual(rc, 0)
        self.assertEqual(data["suppressed"], {"links": 1})


class LessonsAndIndexTests(Base):
    def test_new_lesson_regenerates_the_index_and_lint_stays_clean(self):
        rc, out, err = self.run_tool("docs-lint ids", "new", "lesson", "cache-keys-need-the-tenant", "--today", TODAY)
        self.assertEqual(rc, 0, err)
        self.assertIn("created docs/brain/lessons/L-20261204-cache-keys-need-the-tenant.md", out)
        self.assertIn("regenerated docs/brain/LESSONS.md", out)
        idx = read(self.root, "docs/brain/LESSONS.md")
        self.assertIn("| [L-20261204-cache-keys-need-the-tenant](lessons/L-20261204-cache-keys-need-the-tenant.md) |", idx)
        self.assertIn("Lessons: 1. Open (untriaged): 1", idx)
        self.assertEqual(self.lint_json()[0], 0)

    def test_similar_lessons_are_listed_and_a_taken_id_is_refused(self):
        self.run_tool("docs-lint ids", "new", "lesson", "cache-keys-need-the-tenant", "--today", "2026-12-01")
        rc, out, _ = self.run_tool("docs-lint ids", "new", "lesson", "tenant-cache-keys-again", "--today", TODAY)
        self.assertEqual(rc, 0)
        self.assertIn("Similar existing lessons", out)
        self.assertIn("L-20261201-cache-keys-need-the-tenant", out)
        rc, _, err = self.run_tool("docs-lint ids", "new", "lesson", "tenant-cache-keys-again", "--today", TODAY)
        self.assertEqual(rc, 1)
        self.assertIn("already exists", err)

    def test_an_id_taken_on_another_branch_is_refused(self):
        self.git("checkout", "-q", "-b", "other")
        self.run_tool("docs-lint ids", "new", "decision", "use-queues", "--today", TODAY)
        self.commit("decision on other")
        self.git("checkout", "-q", "main")
        rc, _, err = self.run_tool("docs-lint ids", "new", "decision", "use-queues", "--today", TODAY)
        self.assertEqual(rc, 1)
        self.assertIn("another branch's history", err)

    def test_a_hand_edited_index_fails_lint_and_index_check(self):
        self.run_tool("docs-lint ids", "new", "lesson", "one", "--today", TODAY)
        p = "docs/brain/LESSONS.md"
        write(self.root, p, read(self.root, p).replace("| OPEN |", "| PROMOTED |"))
        rc, data = self.lint_json("--check", "index")
        self.assertEqual(rc, 1)
        self.assertIn("docs-lint ids index", self.errors_of(data, "index")[0]["message"])
        self.assertEqual(self.run_tool("docs-lint ids", "index", "--check")[0], 1)
        self.assertEqual(self.run_tool("docs-lint ids", "index")[0], 0)
        self.assertEqual(self.run_tool("docs-lint ids", "index", "--check")[0], 0)

    def test_a_short_decision_record_is_accepted(self):
        """ADR-FORMAT: a record can be a single paragraph; only Status, Date, Decided by, Context and
        Decision are mandatory. The ids and brain checks raise no ERROR for one."""
        write(self.root, "docs/decisions/20261204-pick-a-queue.md",
              "# Pick a queue\n\n> Status: accepted\n> Date: 2026-12-04\n> Decided by: owner\n\n"
              "## Context\n\nJobs pile up at peak.\n\n## Decision\n\nUse one queue per tenant, because "
              "a shared queue lets one tenant starve the rest.\n")
        self.commit("short decision")
        rc, out, err = self.run_tool("docs-lint ids", "check")
        self.assertEqual(rc, 0, out + err)
        rc, data = self.lint_json()
        errs = [f for f in data["findings"] if f["severity"] == "ERROR" and "decisions/" in (f.get("file") or "")]
        self.assertEqual(errs, [])
        rc, out, _ = self.run_tool("docs-lint ids", "list", "--json")
        self.assertEqual(json.loads(out)["decisions"]["rows"][0]["status"], "accepted")

    def test_list_counts_open_lessons_and_decisions(self):
        write(self.root, "docs/brain/lessons/L-20261201-a.md", bullet_lesson("L-20261201-a", "PROMOTED to x"))
        write(self.root, "docs/brain/lessons/L-20261202-b.md", bullet_lesson("L-20261202-b"))
        self.run_tool("docs-lint ids", "new", "decision", "pick-a-queue", "--today", TODAY)
        rc, out, _ = self.run_tool("docs-lint ids", "list", "--json")
        data = json.loads(out)
        self.assertEqual((data["lessons"]["total"], data["lessons"]["open"]), (2, 1))
        self.assertEqual(data["decisions"]["rows"][0]["status"], "proposed")
        rc, out, _ = self.run_tool("docs-lint ids", "list", "lessons", "--open")
        self.assertIn("L-20261202-b", out)
        self.assertNotIn("L-20261201-a |", out)

    def test_a_lesson_recorded_by_harness_learn_passes_lint(self):
        body = os.path.join(self.home, "body.md")
        write(self.home, "body.md", "**What happened.** A cache key missed the tenant.\n")
        p = subprocess.run([sys.executable, os.path.join(BIN, "harness-learn"), "add", "--scope", "project",
                            "--title", "Cache keys need the tenant", "--body-file", body, "--date", TODAY],
                           cwd=self.root, env=self.env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.run_tool("docs-lint ids", "index")[0], 0)
        rc, data = self.lint_json()
        self.assertEqual(rc, 0, [f for f in data["findings"] if f["severity"] == "ERROR"])
        rc, out, _ = self.run_tool("docs-lint ids", "list", "--json")
        row = json.loads(out)["lessons"]["rows"][0]
        self.assertEqual((row["id"], row["status"]), ("L-20261204-cache-keys-need-the-tenant", "OPEN"))


class ExtraChecksTests(Base):
    def set_extras(self, extras):
        write(self.root, ".claude/harness-profile.json", json.dumps(dict(PROFILE, brain={"extraChecks": extras})))

    def test_extra_checks_are_run_and_their_exit_codes_merged(self):
        write(self.root, "scripts/ok.py", "print('project rule: fine')\n")
        write(self.root, "scripts/bad.py", "import sys\nprint('project rule: 1 problem')\nsys.exit(1)\n")
        self.set_extras([["python3", "scripts/ok.py"]])
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY)
        self.assertEqual(rc, 0, out)
        self.assertIn("== extra: python3 scripts/ok.py  (exit 0)", out)
        self.assertIn("project rule: fine", out)
        self.set_extras([["python3", "scripts/ok.py"], ["python3", "scripts/bad.py"]])
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY)
        self.assertEqual(rc, 1)
        self.assertIn("EXTRA: 2 check(s), 1 failed", out)
        rc, data = self.lint_json()
        self.assertEqual([x["exit"] for x in data["extra"]], [0, 1])
        self.assertEqual(self.run_tool("docs-lint brain", "--today", TODAY, "--no-extra")[0], 0)
        self.assertEqual(self.run_tool("docs-lint brain", "--today", TODAY, "--check", "links")[0], 0)

    def test_a_missing_command_or_bad_entry_fails_and_recursion_is_stopped(self):
        self.set_extras([["no-such-command-xyz"]])
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY)
        self.assertEqual(rc, 1)
        self.assertIn("command not found", out)
        self.set_extras(["not-a-list"])
        self.assertEqual(self.run_tool("docs-lint brain", "--today", TODAY)[0], 1)
        self.set_extras([[sys.executable, os.path.join(BIN, "docs-lint"), "brain", "--today", TODAY]])
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY)
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("== extra:"), 1)


class LegacyLayoutMappingTests(Base):
    """The same tools on a docs/current layout, mapped only through the profile."""
    profile = LEGACY_PROFILE

    def build(self):
        os.makedirs(self.root)
        t = TEMPLATES
        shutil.copytree(os.path.join(t, "docs"), os.path.join(self.root, "docs", "current"))
        shutil.copytree(os.path.join(t, ".claude"), os.path.join(self.root, ".claude"))
        shutil.copy(os.path.join(t, "CLAUDE.md"), os.path.join(self.root, "CLAUDE.md"))
        claude = read(self.root, "CLAUDE.md").replace("docs/", "docs/current/")
        write(self.root, "CLAUDE.md", claude)
        write(self.root, "docs/current/brain/LESSONS.md", "# Lessons\n\n> Status: ACTIVE\n> Owner: x\n\n"
              "Kept by hand here (paths.lessonsIndex is off); `docs-lint ids list` is the source.\n")
        write(self.root, "docs/current/brain/lessons/L-002-legacy-name-kept.md", bullet_lesson("L-002", "RETIRED"))
        write(self.root, "docs/decisions/20261201-pick-a-queue.md", "# x\n")
        write(self.root, ".claude/harness-profile.json", json.dumps(self.profile, indent=2))
        self.git("init", "-q", "-b", "main")
        self.commit("init")

    def test_mapped_layout_is_clean(self):
        rc, data = self.lint_json()
        self.assertEqual(rc, 0, [f for f in data["findings"] if f["severity"] == "ERROR"])
        self.assertEqual(self.run_tool("docs-lint docs")[0], 0)
        self.assertEqual(self.run_tool("docs-lint instructions")[0], 0)

    def test_mapped_paths_are_used_for_new_ids_and_checks(self):
        rc, out, _ = self.run_tool("docs-lint ids", "new", "lesson", "mapped", "--today", TODAY)
        self.assertEqual(rc, 0)
        self.assertIn("docs/current/brain/lessons/L-20261204-mapped.md", out)
        self.assertNotIn("regenerated", out)  # paths.lessonsIndex "" = no index
        write(self.root, "docs/current/brain/lessons/L-003-too-new.md", bullet_lesson("L-003"))
        write(self.root, "docs/current/playbooks/x.md", "# X\n\n> Status: DRAFT\n")
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        errs = {(f["check"], f["file"]) for f in data["findings"] if f["severity"] == "ERROR"}
        self.assertIn(("ids", "docs/current/brain/lessons/L-003-too-new.md"), errs)
        self.assertIn(("header", "docs/current/playbooks/x.md"), errs)
        self.assertNotIn("index", {c for c, _ in errs})

    def test_profile_overlay_env_maps_a_repo_without_editing_its_profile(self):
        write(self.root, ".claude/harness-profile.json", json.dumps({"project": "example-app"}))
        rc, _ = self.lint_json("--check", "required-files")
        self.assertEqual(rc, 1)  # default layout: docs/PROJECT_STATE.md is missing
        overlay = write(self.home, "overlay.json", json.dumps(LEGACY_PROFILE))
        env = dict(self.env, HARNESS_PROFILE_OVERLAY=overlay)
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY, "--check", "required-files", env=env)
        self.assertEqual(rc, 0, out)


class OptInChecksTests(Base):
    """Decision 3: bare-refs, routing, <name>-contract and banned-words, each off unless the profile
    turns it on (brain.bareRefs, brain.routing, brain.contracts, brain.bannedWords)."""
    CORE = ["required-files", "header", "links", "anchors", "status-consistency", "stale", "overclaim",
            "append-only", "ids", "index", "inbox-cap"]

    def set_brain(self, **brain_keys):
        write(self.root, ".claude/harness-profile.json", json.dumps(dict(PROFILE, brain=brain_keys)))

    def of(self, data, check):
        return [(f["severity"], f["file"], f["line"], f["message"]) for f in data["findings"] if f["check"] == check]

    def test_no_profile_key_means_no_new_check_and_the_same_output(self):
        write(self.root, "docs/architecture/orphan.md", "# Orphan\n\n> Status: DRAFT\n> Owner: x\n\nSee `GONE.md`.\n")
        write(self.root, "CLAUDE.md", read(self.root, "CLAUDE.md") + "\nAsk oldvendor.\n")
        rc, data = self.lint_json()
        self.assertEqual(rc, 0)
        self.assertEqual(list(data["counts"]), self.CORE)
        self.assertEqual({f["check"] for f in data["findings"]} - set(self.CORE), set())
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY)
        self.assertEqual(rc, 0)
        self.assertEqual([ln.split(":")[0] for ln in out.splitlines() if ln.startswith("== ")],
                         ["== " + c for c in self.CORE])

    def test_bare_refs(self):
        write(self.root, "docs/architecture/a.md", "# A\n\n> Status: DRAFT\n> Owner: x\n\n"
              "Read `INDEX.md`, `README.md`, `CLAUDE.md` and `GONE.md`.\n")
        write(self.root, "docs/architecture/b.md", "# B\n\n> Status: DRAFT\n> Owner: x\n\nSee `KNOWLEDGE_ROUTING.md`"
              " and `NOWHERE.md`.\n<!-- brain-lint: ignore bare-refs -->\nAlso `HIDDEN.md`.\n")
        write(self.root, "docs/playbooks/c.md", "# C\n\n> Status: DRAFT\n> Owner: x\n\n`README.md` is here; "
              "`PROJECT_STATE.md` is unique.\n")
        rc, out, err = self.run_tool("docs-lint brain", "--today", TODAY, "--json", "--check", "bare-refs")
        self.assertEqual(rc, 0, err)  # --check runs an opt-in check even when it is off
        got = self.of(json.loads(out), "bare-refs")
        self.assertEqual([(s, f, ln) for s, f, ln, _ in got],
                         [("WARN", "docs/architecture/a.md", 6), ("WARN", "docs/architecture/b.md", 6)])
        self.assertIn("`GONE.md`", got[0][3])
        self.assertEqual(json.loads(out)["suppressed"], {"bare-refs": 1})
        self.set_brain(bareRefs={"enabled": True, "severity": "ERROR"})
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertEqual(list(data["counts"]), self.CORE + ["bare-refs"])
        self.assertEqual(len(self.errors_of(data, "bare-refs")), 2)
        self.set_brain(bareRefs={"enabled": True, "severity": "ERROR", "skip": ["docs/architecture/b.md"]})
        rc, data = self.lint_json()
        self.assertEqual([f["file"] for f in self.errors_of(data, "bare-refs")], ["docs/architecture/a.md"])

    def test_routing_orphans_and_unreachable_docs(self):
        write(self.root, "docs/architecture/orphan.md", "# O\n\n> Status: DRAFT\n> Owner: x\n")
        write(self.root, "docs/architecture/side.md", "# S\n\n> Status: DRAFT\n> Owner: x\n")
        write(self.root, "docs/playbooks/deploy.md", "# D\n\n> Status: DRAFT\n> Owner: x\n\n[side](../architecture/side.md)\n")
        write(self.root, "docs/playbooks/README.md", read(self.root, "docs/playbooks/README.md")
              + "\n[deploy](deploy.md)\n")
        self.set_brain(routing={"enabled": True})
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        got = {(s, f) for s, f, _, _ in self.of(data, "routing")}
        self.assertIn(("ERROR", "docs/architecture/orphan.md"), got)
        self.assertIn(("WARN", "docs/architecture/side.md"), got)
        self.assertNotIn("docs/playbooks/deploy.md", {f for _, f in got})  # via the folder README
        self.assertNotIn("docs/brain/LESSONS.md", {f for _, f in got})
        self.set_brain(routing={"enabled": True, "orphan": "WARN", "skip": ["docs/architecture/side.md"]})
        rc, data = self.lint_json()
        self.assertEqual(rc, 0)
        self.assertEqual({f for _, f, _, _ in self.of(data, "routing")} & {"docs/architecture/side.md"}, set())

    def test_contracts(self):
        write(self.root, "docs/templates/SKILL_TEMPLATE.md", "# Skill template\n\n```markdown\n> Status:\n```\n\n"
              "```markdown\n# Purpose\n\n# Steps\n\n# Done when\n```\n")
        write(self.root, "docs/skills/good.md", "# Purpose\n\n> Status: ACTIVE\n> Owner: x\n\n# Steps\n\n# Done when\n")
        write(self.root, "docs/skills/order.md", "> Status: ACTIVE\n> Owner: x\n\n# Steps\n\n# Purpose\n\n# Done when\n"
              + "x\n" * 30)
        write(self.root, "docs/skills/pointer.md", "> Status: POINTER to the plugin\n")
        write(self.root, "docs/playbooks/deploy.md", "# Deploy\n\n> Status: ACTIVE\n> Owner: x\n\n## 1. Purpose\n\n"
              "## Procedure\n\nRun `scripts/tools/deploy.py` then scripts/tools/gone.py.\n")
        write(self.root, "scripts/tools/deploy.py", "print(1)\n")
        contracts = [
            {"name": "skill", "files": ["docs/skills/**"], "headingsFrom": "docs/templates/SKILL_TEMPLATE.md",
             "levels": [1], "ordered": True, "headerKeys": ["Status", "Owner"], "skipStatus": ["pointer"],
             "maxLines": 20},
            {"name": "playbook", "files": ["docs/playbooks/**"], "exclude": ["**/README.md"], "match": "prefix",
             "headings": ["Purpose", "Steps", "Verification"], "recommended": ["Rollback"],
             "aliases": {"Steps": ["Procedure"]}, "mustExist": [r"scripts/tools/[\w.-]*\w"]},
        ]
        self.set_brain(contracts=contracts)
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertEqual(list(data["counts"]), self.CORE + ["skill-contract", "playbook-contract"])
        skill = self.of(data, "skill-contract")
        self.assertEqual(sorted((s, f) for s, f, _, _ in skill),
                         [("ERROR", "docs/skills/order.md"), ("ERROR", "docs/skills/pointer.md"),
                          ("WARN", "docs/skills/order.md")])
        self.assertIn("header has no `> Owner:` line", [m for _, f, _, m in skill if f == "docs/skills/pointer.md"][0])
        pb = {(s, m) for s, f, _, m in self.of(data, "playbook-contract") if f == "docs/playbooks/deploy.md"}
        self.assertEqual({s for s, _ in pb}, {"ERROR", "WARN"})
        msgs = " | ".join(sorted(m for _, m in pb))
        for want in ("missing heading `Verification`", "uses `Procedure`", "missing recommended heading `Rollback`",
                     "`scripts/tools/gone.py` does not exist"):
            self.assertIn(want, msgs)
        self.assertNotIn("Purpose", msgs)
        self.assertNotIn("deploy.py", msgs)
        self.assertNotIn("README.md", {f for _, f, _, _ in self.of(data, "playbook-contract")})
        rc, out, _ = self.run_tool("docs-lint brain", "--today", TODAY, "--check", "playbook-contract")
        self.assertEqual(rc, 1)
        self.assertNotIn("== skill-contract", out)
        rc, _, err = self.run_tool("docs-lint brain", "--today", TODAY, "--check", "nope-contract")
        self.assertEqual(rc, 2)
        self.assertIn("nope-contract", err)
        self.set_brain(contracts=[{"name": "Bad Name"}, {"name": "x", "mustExist": ["("]}])
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        self.assertTrue(self.errors_of(data, "contracts"))
        self.assertTrue(self.errors_of(data, "x-contract"))

    def test_banned_words(self):
        write(self.root, "CLAUDE.md", read(self.root, "CLAUDE.md") + "\nDeploys go through OldVendor's runner.\n"
              "Our oldvendors are fine (oldvendor era).\n")
        write(self.root, ".claude/rules/deploy.md", "# Deploy\n\nAsk the robot to apply it.\n")
        write(self.root, ".claude/rules/legacy.md", "LEGACY - NOT AUTHORITATIVE\n\noldvendor applies it.\n")
        write(self.root, ".claude/worktrees/copy/CLAUDE.md", "oldvendor\n")
        write(self.root, "docs/architecture/note.md", "# N\n\n> Status: DRAFT\n> Owner: x\n\noldvendor history.\n")
        self.set_brain(bannedWords={"words": ["oldvendor"], "patterns": [r"(?i)\bask\s+the\s+robot\b"],
                                    "allowMarker": "(oldvendor era)", "fileAllowPattern": r"LEGACY - NOT AUTHORITATIVE"})
        rc, data = self.lint_json()
        self.assertEqual(rc, 1)
        got = [(s, f, ln) for s, f, ln, _ in self.of(data, "banned-words")]
        n = read(self.root, "CLAUDE.md").split("\n").index("Deploys go through OldVendor's runner.") + 1
        self.assertEqual(got, [("ERROR", "CLAUDE.md", n), ("ERROR", ".claude/rules/deploy.md", 3)])
        self.set_brain(bannedWords={"words": ["oldvendor"], "files": ["docs/**"], "severity": "WARN"})
        rc, data = self.lint_json()
        self.assertEqual(rc, 0)
        self.assertEqual([(s, f) for s, f, _, _ in self.of(data, "banned-words")],
                         [("WARN", "docs/architecture/note.md")])

    def test_baseline_with_an_opt_in_check_does_not_grow(self):
        write(self.root, "docs/architecture/a.md", "# A\n\n> Status: DRAFT\n> Owner: x\n\nSee `GONE.md`.\n")
        self.set_brain(bareRefs={"enabled": True, "severity": "ERROR"}, baselineFile="docs/brain-lint-baseline.json")
        for _ in range(2):
            rc, out, err = self.run_tool("docs-lint brain", "--today", TODAY, "--update-baseline")
            self.assertEqual(rc, 0, err)
        base = json.loads(read(self.root, "docs/brain-lint-baseline.json"))
        self.assertEqual([(e["check"], e["count"]) for e in base["findings"]], [("bare-refs", 1)])
        rc, data = self.lint_json()
        self.assertEqual((rc, data["baseline"]["known"], data["baseline"]["new"]), (0, 1, 0))


class SettingsTests(unittest.TestCase):
    def test_defaults_follow_the_standard_layout_and_docs_root_moves_everything(self):
        sys.path.insert(0, os.path.join(PLUGIN, "lib"))
        from harness_lib import brain
        with tempfile.TemporaryDirectory() as d:
            p = brain.settings(d)["paths"]
            self.assertEqual((p["systemTruth"], p["index"], p["lessons"], p["lessonsIndex"], p["evidence"]),
                             ("docs/PROJECT_STATE.md", "docs/INDEX.md", "docs/brain/lessons",
                              "docs/brain/LESSONS.md", "docs/work/evidence"))
            write(d, ".claude/harness-profile.json", json.dumps({"paths": {"docsRoot": "kb"}}))
            from harness_lib import profile
            profile._CACHE.clear()
            p = brain.settings(d)["paths"]
            self.assertEqual((p["brain"], p["lessons"], p["work"], p["playbooks"]),
                             ("kb/brain", "kb/brain/lessons", "kb/work", "kb/playbooks"))


class DeprecatedShimTests(Base):
    """The five old commands stay one release: one deprecation line on stderr, then docs-lint."""

    def shim(self, tool, *args):
        p = subprocess.run([os.path.join(BIN, tool)] + list(args), cwd=self.root, env=self.env,
                           capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout, p.stderr

    def test_each_shim_warns_once_and_matches_docs_lint(self):
        for tool, sub in SUBCOMMAND.items():
            args = {"brain-lint": ["--today", TODAY], "brain-ids": ["check"],
                    "md-location-check": ["--include-untracked"]}.get(tool, [])
            rc, out, err = self.shim(tool, *args)
            new = self.run_tool("docs-lint " + sub, *args)
            with self.subTest(tool=tool):
                self.assertEqual((rc, out), (new[0], new[1]))
                self.assertEqual(err.strip().splitlines(), [
                    "%s is deprecated: use 'docs-lint %s' (this shim goes away in 0.5.0)" % (tool, sub)])
                with open(os.path.join(BIN, tool)) as fh:
                    self.assertLessEqual(len(fh.read().strip().splitlines()), 5)

    def test_shim_keeps_the_exit_code(self):
        rc, _, err = self.shim("brain-ids", "check", "--bogus")
        self.assertEqual(rc, 2)
        self.assertIn("deprecated", err)

    def test_docs_lint_usage_errors(self):
        p = subprocess.run([os.path.join(BIN, "docs-lint")], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        p = subprocess.run([os.path.join(BIN, "docs-lint"), "nope"], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unknown subcommand", p.stderr)


if __name__ == "__main__":
    unittest.main()
