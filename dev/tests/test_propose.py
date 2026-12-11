"""#75: harness-propose, an owner-approved path for changes to the harness's own controls.

An agent proposes (the target is never touched); the person applies in a real terminal after the
diff, with the target still byte-identical to what the proposal was made against, and a backup.
The proposal file is untrusted (the agent can rewrite it), so apply re-checks everything.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_propose.py' -v
"""

import contextlib
import errno
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
CLI = os.path.join(PLUGIN, "bin", "harness-propose")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
from harness_lib import proposals as P  # noqa: E402

SETTINGS = ".claude/" + "settings.json"
CLEARED = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PROJECT_DIR", "GIT_DIR", "GIT_WORK_TREE")


def _load_cli():
    loader = importlib.machinery.SourceFileLoader("harness_propose_cli", CLI)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class FakeTTY:
    """Stands in for /dev/tty: records what apply shows and answers with answer(shown code)."""

    def __init__(self, answer):
        self.answer, self.shown, self.asked = answer, "", 0

    def write(self, text):
        self.shown += text

    def flush(self):
        pass

    def readline(self):
        self.asked += 1
        return self.answer(re.search(r": ([A-Z0-9]{4})\n> $", self.shown).group(1))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def typed(code):
    return code + "\n"


@contextlib.contextmanager
def terminal(tty, session=None):
    """A real-looking terminal outside Claude Code (these tests run inside one)."""
    with mock.patch.object(P, "_stdin_is_tty", return_value=True), \
            mock.patch.object(P, "session_reason", return_value=session), \
            mock.patch.object(P, "_open_tty", return_value=(tty, tty)):
        yield


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.root = os.path.join(self.base, "repo")
        os.makedirs(os.path.join(self.root, ".claude"))
        self.git("init", "-q")
        self.target = os.path.join(self.root, ".claude", "settings.json")
        self.old = b'{\n  "permissions": {"allow": []}\n}\n'
        with open(self.target, "wb") as fh:
            fh.write(self.old)
        os.chmod(self.target, 0o640)
        self.new = '{\n  "permissions": {"allow": ["Bash(npm test)"]}\n}\n'
        self.qdir = P.queue_dir(self.root)
        self.lines = []

    def git(self, *args, cwd=None):
        env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        env.update(GIT_CEILING_DIRECTORIES=self.base, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
        subprocess.run(["git"] + list(args), cwd=cwd or self.root, env=env, check=True, capture_output=True)

    def read(self):
        with open(self.target, "rb") as fh:
            return fh.read()

    def propose(self, rel=SETTINGS, text=None, reason="allow the test command"):
        return P.propose(self.root, rel, self.new if text is None else text, reason)

    def apply(self, pid, answer=typed):
        self.tty = FakeTTY(answer)
        with terminal(self.tty):
            return P.apply_in_terminal(self.root, pid, self.lines.append)


class ProposeTests(Base):
    def test_propose_never_touches_the_target_and_queues_privately(self):
        item = self.propose()
        self.assertEqual(self.read(), self.old)
        path = os.path.join(self.qdir, item["id"] + ".json")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(os.path.join(self.qdir, ".gitignore")) as fh:
            self.assertEqual(fh.read(), "*\n")
        with open(path) as fh:
            saved = json.load(fh)
        self.assertEqual(saved["target"], SETTINGS)
        self.assertEqual(saved["new_text"], self.new)
        self.assertEqual(saved["base_sha256"], P.sha256(self.old))
        self.assertIn('+  "permissions": {"allow": ["Bash(npm test)"]}', item["diff"])

    def test_propose_refuses_files_outside_the_allow_list(self):
        for rel in (".claude/hooks/pre.sh", ".mcp.json", "../x/.claude/settings.json", ".claude/../.claude/settings.json",
                    "src/app.py", ".claude/consent.json", ".git/config"):
            with self.assertRaises(P.Refused, msg=rel):
                self.propose(rel, text="x\n")
        for rel in (".claude/settings.local.json", ".claude/switches.json", ".claude/switches.local.json",
                    ".claude/harness-profile.json", ".claude/skills/deploy/SKILL.md"):
            self.assertTrue(P.target_kind(rel), rel)

    def test_propose_refuses_bad_json_no_change_and_a_multi_line_reason(self):
        with self.assertRaises(P.Refused):
            self.propose(text="{not json")
        with self.assertRaises(P.Refused):
            self.propose(text=self.old.decode())
        with self.assertRaises(P.Refused):
            self.propose(reason="line one\nline two")
        self.assertEqual(P.pending(self.qdir), [])

    def test_propose_refuses_a_symlinked_target(self):
        outside = os.path.join(self.base, "elsewhere.json")
        with open(outside, "w") as fh:
            fh.write("{}\n")
        link = os.path.join(self.root, ".claude", "settings.local.json")
        os.symlink(outside, link)
        with self.assertRaises(P.Refused):
            self.propose(".claude/settings.local.json")

    def test_a_worktree_proposal_lands_in_the_main_checkout_queue(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "init")
        wt = os.path.join(self.base, "repo-wt", "a")
        self.git("worktree", "add", "-q", wt, "-b", "feat/a")
        item = P.propose(wt, SETTINGS, self.new, "from a worktree")
        self.assertTrue(os.path.isfile(os.path.join(self.root, P.QUEUE, item["id"] + ".json")))
        self.assertEqual(P.queue_dir(wt), P.queue_dir(self.root))

    def test_a_sandbox_denied_main_queue_falls_back_to_the_worktree_and_is_found_from_main(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "init")
        wt = os.path.join(self.base, "repo-wt", "b")
        self.git("worktree", "add", "-q", wt, "-b", "feat/b")
        held = os.path.join(self.root, ".harness")
        os.makedirs(held)
        os.chmod(held, 0o500)                       # what the sandbox does to the main checkout
        self.addCleanup(os.chmod, held, 0o700)
        if os.access(held, os.W_OK):
            self.skipTest("running as a user that ignores folder permissions")
        item = P.propose(wt, SETTINGS, self.new, "from a sandboxed worktree")
        self.assertEqual(item["queue"], os.path.join(os.path.realpath(wt), P.QUEUE))
        qdir, found = P.locate(self.root, item["id"])         # the person runs apply from main
        self.assertEqual((qdir, found["id"]), (item["queue"], item["id"]))
        self.assertIn(item["id"], [i["id"] for i in P.pending_all(self.root)])
        os.chmod(os.path.join(wt), 0o500)
        self.addCleanup(os.chmod, wt, 0o755)
        os.chmod(item["queue"], 0o500)
        self.addCleanup(os.chmod, item["queue"], 0o700)
        with self.assertRaises(P.Refused) as cm:                # neither queue writable: a plain line
            P.propose(wt, SETTINGS, self.new, "again")
        self.assertIn("sandbox", str(cm.exception))


class ApplyTests(Base):
    def test_apply_writes_exactly_the_shown_text_keeps_mode_and_a_backup(self):
        item = self.propose()
        path, backup = self.apply(item["id"])
        self.assertEqual(self.read(), self.new.encode())
        self.assertEqual(stat.S_IMODE(os.stat(self.target).st_mode), 0o640)
        with open(backup, "rb") as fh:
            self.assertEqual(fh.read(), self.old)
        self.assertEqual(path, self.target)
        self.assertFalse(os.path.exists(os.path.join(self.qdir, item["id"] + ".json")))
        self.assertTrue(os.path.isfile(os.path.join(self.qdir, P.APPLIED, item["id"] + ".json")))
        self.assertIn("Target: %s" % self.target, self.lines)

    def test_apply_refuses_when_the_target_changed_since_the_proposal(self):
        item = self.propose()
        changed = self.old.replace(b"[]", b'["Bash(ls)"]')
        with open(self.target, "wb") as fh:
            fh.write(changed)
        with self.assertRaises(P.Refused) as cm:
            self.apply(item["id"])
        self.assertIn("byte-identical", str(cm.exception))
        self.assertEqual(self.tty.asked, 0)
        self.assertEqual(self.read(), changed)
        self.assertEqual(P.state(self.root, P.load(self.qdir, item["id"]))[0], "stale")

    def test_apply_refuses_when_the_file_changes_while_the_person_reads(self):
        item = self.propose()

        def sneaky(code):
            with open(self.target, "ab") as fh:
                fh.write(b" ")
            return typed(code)
        with self.assertRaises(P.Refused):
            self.apply(item["id"], answer=sneaky)
        self.assertEqual(self.read(), self.old + b" ")

    def test_not_confirmed_changes_nothing(self):
        item = self.propose()
        with self.assertRaises(P.Refused):
            self.apply(item["id"], answer=lambda code: "nope\n")
        self.assertEqual(self.read(), self.old)
        self.assertEqual(len(P.pending(self.qdir)), 1)

    def test_a_tampered_proposal_is_checked_again(self):
        item = self.propose()
        path = os.path.join(self.qdir, item["id"] + ".json")
        hooks = os.path.join(self.root, ".claude", "hooks")
        os.makedirs(hooks)
        for target, text in ((".claude/hooks/run.sh", "echo hi\n"), ("../outside.json", "{}\n"),
                             (SETTINGS, "{broken"), (os.path.join(self.base, "abs.json"), "{}\n")):
            with open(path) as fh:
                data = json.load(fh)
            data.update(target=target, new_text=text)
            with open(path, "w") as fh:
                json.dump(data, fh)
            with self.assertRaises(P.Refused, msg=target):
                self.apply(item["id"])
        self.assertEqual(os.listdir(hooks), [])
        self.assertFalse(os.path.exists(os.path.join(self.base, "outside.json")))
        self.assertEqual(self.read(), self.old)

    def test_the_diff_shows_terminal_escapes_and_invisible_characters(self):
        text = "# deploy\n\x1b[2K\x1b[1Ahidden line\nzero\u200bwidth\n"
        item = self.propose(".claude/skills/deploy/SKILL.md", text=text)
        shown = "\n".join(item["diff"])
        self.assertNotIn("\x1b", shown)
        self.assertIn("<U+001B>", shown)
        self.assertIn("<U+200B>", shown)

    def test_a_new_skill_file_is_created_and_has_no_backup(self):
        rel = ".claude/skills/release/SKILL.md"
        item = self.propose(rel, text="# release\n")
        path, backup = self.apply(item["id"])
        self.assertEqual(backup, "")
        with open(path) as fh:
            self.assertEqual(fh.read(), "# release\n")

    def test_the_writer_needs_the_one_shot_token_from_the_typed_code(self):
        self.assertFalse(hasattr(P, "apply"), "no importable plain function may write the target")
        item = self.propose()
        done = os.path.join(self.qdir, P.APPLIED)
        review = P._review(self.root, self.qdir, item["id"], self.lines.append)
        for forged in (None, P._Approval(), object()):
            with self.assertRaises(P.Refused, msg=repr(forged)):
                P._commit(review, forged)
        self.assertFalse(os.path.exists(done))
        self.assertEqual(self.read(), self.old)
        other = P._review(self.root, self.qdir, self.propose(text='{"x": 1}\n')["id"], self.lines.append)
        with terminal(FakeTTY(typed)):
            token = P._ask_code(review)
        with self.assertRaises(P.Refused):                      # bound to the review it was typed for
            P._commit(other, token)
        self.assertFalse(os.path.exists(done))
        with terminal(FakeTTY(typed)):
            token = P._ask_code(review)
        P._commit(review, token)
        self.assertEqual(self.read(), self.new.encode())
        with self.assertRaises(P.Refused):                      # consumed once
            P._commit(review, token)

    def test_apply_in_terminal_refuses_inside_a_claude_code_session(self):
        item = self.propose()
        tty = FakeTTY(typed)
        with mock.patch.object(P, "_stdin_is_tty", return_value=True), \
                mock.patch.object(P, "_open_tty", return_value=(tty, tty)), \
                mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with self.assertRaises(P.Refused) as cm:
                P.apply_in_terminal(self.root, item["id"], self.lines.append)
        self.assertIn("outside Claude Code", str(cm.exception))
        self.assertEqual(tty.asked, 0)
        self.assertEqual(self.read(), self.old)

    def test_a_failed_backup_write_leaves_no_backup_and_the_target_untouched(self):
        item = self.propose()
        real, calls = os.fsync, []

        def fail_the_backup(fd):                    # the new text's tmp, the record's tmp, the backup
            calls.append(fd)
            if len(calls) == 3:
                raise OSError(errno.EIO, "disk error")
            return real(fd)
        with mock.patch("os.fsync", side_effect=fail_the_backup):
            with self.assertRaises(OSError):
                self.apply(item["id"])
        self.assertEqual(len(calls), 3)
        self.assertEqual(self.read(), self.old)
        self.assertEqual(os.listdir(os.path.join(self.qdir, P.APPLIED)), [])
        self.assertEqual(sorted(os.listdir(os.path.dirname(self.target))), ["settings.json"])

    def test_a_planted_symlink_at_the_backup_or_tmp_path_is_refused_not_followed(self):
        victim = os.path.join(self.base, "victim.txt")
        for planted in ("bak", "tmp"):
            with open(victim, "wb") as fh:
                fh.write(b"keep me\n")
            item = self.propose(reason="plant " + planted)
            if planted == "bak":
                os.makedirs(os.path.join(self.qdir, P.APPLIED), exist_ok=True)
                link = os.path.join(self.qdir, P.APPLIED, item["id"] + ".bak")
            else:
                link = "%s.harness-propose.%d.tmp" % (self.target, os.getpid())
            os.symlink(victim, link)
            with self.assertRaises(P.Refused, msg=planted):
                self.apply(item["id"])
            with open(victim, "rb") as fh:
                self.assertEqual(fh.read(), b"keep me\n", planted)
            self.assertEqual(self.read(), self.old, planted)
            os.remove(link)
            P.drop(self.qdir, item["id"])

    def test_a_planted_record_tmp_is_refused_before_the_target_changes(self):
        item = self.propose()
        done = os.path.join(self.qdir, P.APPLIED)
        os.makedirs(done)
        victim = os.path.join(self.base, "victim.txt")
        with open(victim, "wb") as fh:
            fh.write(b"keep me\n")
        os.symlink(victim, "%s.%d.tmp" % (os.path.join(done, item["id"] + ".json"), os.getpid()))
        with self.assertRaises(P.Refused):
            self.apply(item["id"])
        self.assertEqual(self.read(), self.old)
        self.assertFalse(os.path.lexists(os.path.join(done, item["id"] + ".bak")))
        with open(victim, "rb") as fh:
            self.assertEqual(fh.read(), b"keep me\n")
        self.assertEqual(len(P.pending(self.qdir)), 1)

    def test_risky_settings_keys_and_skill_frontmatter_are_warned_above_the_diff(self):
        def warned(rel, text):
            self.lines = []
            self.apply(self.propose(rel, text=text)["id"])
            first_diff = next(i for i, l in enumerate(self.lines) if l.startswith("--- "))
            warnings = [(i, l) for i, l in enumerate(self.lines) if l.startswith("WARNING:")]
            self.assertTrue(all(i < first_diff for i, _ in warnings), self.lines)
            return " ".join(l for _, l in warnings)
        self.assertIn("permissions.allow", warned(SETTINGS, self.new))
        self.assertEqual(warned(SETTINGS, '{"permissions": {"allow": ["Bash(npm test)"]}, "model": "x"}\n'), "")
        local = warned(".claude/settings.local.json", '{"hooks": {}, "env": {"A": "1"}}\n')
        self.assertIn("hooks", local)
        self.assertIn("env", local)
        skill = warned(".claude/skills/deploy/SKILL.md", "---\nname: deploy\nallowed-tools: Bash\n---\n# deploy\n")
        self.assertIn("allowed-tools", skill)
        self.assertEqual(warned(".claude/skills/deploy/SKILL.md",
                                "---\nname: deploy\nallowed-tools: Bash\n---\n# deploy, now\n"), "")


class DiffTests(unittest.TestCase):
    OLD = "a\nb\nc\nd\n"

    def test_a_unified_diff_applies_with_exact_context(self):
        patch = "--- a/f\n+++ b/f\n@@ -2,2 +2,3 @@\n b\n-c\n+C\n+c2\n d\n"
        self.assertEqual(P.apply_unified(self.OLD, patch), "a\nb\nC\nc2\nd\n")

    def test_a_diff_that_does_not_match_is_refused(self):
        with self.assertRaises(P.Refused):
            P.apply_unified(self.OLD, "@@ -2,2 +2,2 @@\n x\n-c\n+C\n")
        with self.assertRaises(P.Refused):
            P.apply_unified(self.OLD, "not a diff\n")

    def test_a_new_file_diff(self):
        self.assertEqual(P.apply_unified(None, "--- /dev/null\n+++ b/f\n@@ -0,0 +1,2 @@\n+x\n+y\n"), "x\ny\n")


class CliTests(Base):
    def run_cli(self, *args, stdin=""):
        env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        env.update(GIT_CEILING_DIRECTORIES=self.base, PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, CLI] + list(args), cwd=self.root, env=env, input=stdin,
                              capture_output=True, text=True, timeout=60)

    def test_propose_then_apply_without_a_terminal_is_refused(self):
        p = self.run_cli("propose", SETTINGS, "--new", "-", "--reason", "allow npm test", stdin=self.new)
        self.assertEqual(p.returncode, 0, p.stderr)
        pid = P.pending(self.qdir)[0]["id"]
        self.assertIn("harness-propose apply %s" % pid, p.stdout)
        a = self.run_cli("apply", pid, stdin="yes\n")
        self.assertEqual(a.returncode, 1)
        self.assertIn("real terminal", a.stderr)
        self.assertEqual(self.read(), self.old)

    def test_there_is_no_yes_flag(self):
        item = self.propose()
        a = self.run_cli("apply", item["id"], "--yes")
        self.assertEqual(a.returncode, 2)
        self.assertEqual(self.read(), self.old)

    def test_list_show_and_drop(self):
        item = self.propose()
        out = self.run_cli("list").stdout
        self.assertIn(item["id"], out)
        self.assertIn("ready", out)
        self.assertIn('+  "permissions"', self.run_cli("show", item["id"]).stdout)
        self.assertEqual(self.run_cli("drop", item["id"]).returncode, 0)
        self.assertEqual(P.pending(self.qdir), [])
        self.assertEqual(self.read(), self.old)

    def test_a_claude_code_session_is_recognised(self):
        cli = _load_cli()
        self.assertTrue(cli.session_reason({"CLAUDECODE": "1"}, lambda: []))
        self.assertTrue(cli.session_reason({}, lambda: ["/usr/local/bin/claude --resume"]))
        self.assertTrue(cli.session_reason({}, lambda: ["node /x/node_modules/@anthropic-ai/claude-code/cli.js"]))
        self.assertIsNone(cli.session_reason({}, lambda: ["-zsh", "/Applications/Terminal.app/x"]))

    def test_a_native_install_is_recognised_by_a_claude_path_segment(self):
        cli = _load_cli()
        for cmd in ("/tmp/u/.local/share/claude/versions/2.1.340 --resume",
                    "/opt/x/anthropic.claude-code-2.1.340-darwin-x64/resources/native-binary/claude --verbose",
                    ("/opt/Some App.app/Contents/claude/versions/2.1.340", "/opt/Some App.app/Contents/claude/versions/2.1.340 -p"),
                    "claude"):
            self.assertTrue(cli.session_reason({}, lambda: [cmd]), cmd)
        for cmd in ("/tmp/u/claude-notes/bin/tool --x", "/opt/anthropic.claude-code-2.1.340-darwin-x64/bin/helper",
                    "/bin/zsh -c cat /tmp/u/claude/notes.md", ("/opt/Code Helper (Plugin)", "/opt/Code Helper (Plugin) --x")):
            self.assertIsNone(cli.session_reason({}, lambda: [cmd]), cmd)

    def test_an_os_error_is_one_line_naming_the_action(self):
        item = self.propose()
        os.chmod(self.qdir, 0o500)
        self.addCleanup(os.chmod, self.qdir, 0o700)
        if os.access(self.qdir, os.W_OK):
            self.skipTest("running as a user that ignores folder permissions")
        p = self.run_cli("drop", item["id"])
        self.assertEqual(p.returncode, 1)
        self.assertNotIn("Traceback", p.stderr)
        self.assertEqual(len(p.stderr.strip().splitlines()), 1, p.stderr)
        self.assertIn("drop", p.stderr)

    def test_a_crlf_file_keeps_its_line_endings(self):
        with open(self.target, "wb") as fh:
            fh.write(b'{\r\n  "a": 1\r\n}\r\n')
        new = b'{\r\n  "a": 2\r\n}\r\n'
        src = os.path.join(self.base, "new.json")
        with open(src, "wb") as fh:
            fh.write(new)
        env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        env.update(GIT_CEILING_DIRECTORIES=self.base, PYTHONDONTWRITEBYTECODE="1")
        for how in ("file", "stdin"):
            args = ["--new", src] if how == "file" else ["--new", "-"]
            p = subprocess.run([sys.executable, CLI, "propose", SETTINGS] + args + ["--reason", "crlf " + how],
                               cwd=self.root, env=env, input=b"" if how == "file" else new,
                               capture_output=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
        items = P.pending(self.qdir)
        self.assertEqual([i["new_text"].encode() for i in items], [new, new])
        self.apply(items[0]["id"])
        self.assertEqual(self.read(), new)


class DocsTests(unittest.TestCase):
    """The flow is written where leads and the team read it (#75, #84 points 2 and 4)."""

    def read(self, rel):
        with open(os.path.join(PLUGIN, rel), encoding="utf-8") as fh:
            return fh.read()

    def test_the_ticket_skill_sends_control_changes_through_harness_propose(self):
        skill = self.read("skills/ticket/SKILL.md")      # 0.4.0: the router's Limits line
        self.assertIn("references/deliver.md#harness-controls", skill)
        self.assertIn("`harness-propose` proposal", skill)
        self.assertIn("never run `apply` yourself", skill)
        deliver = self.read("skills/ticket/references/deliver.md")
        self.assertIn("## Harness controls", deliver)
        self.assertIn("harness-propose propose <file> --new", deliver)
        self.assertIn("deliver.md#harness-controls", self.read("skills/ticket/references/state.md"))

    def test_the_light_path_says_when_it_applies_and_what_it_still_needs(self):
        self.assertIn("[light path](references/light-path.md)", self.read("skills/ticket/SKILL.md"))
        skill = self.read("skills/ticket/references/light-path.md")   # 0.4.0: the router links it
        start = skill.index("**Light path")
        end = skill.find("\n\n", start)
        para = skill[start:end if end >= 0 else None]
        for words in ("one line", "lean", "fails before the fix", "stated reason", "without `--ticket`",
                      "draft PR", "agents", "full loop"):
            self.assertIn(words, para)

    def test_safety_opens_with_the_seatbelt_and_documents_the_flow(self):
        doc = self.read("docs/SAFETY.md")
        first = doc.index("## ")
        self.assertTrue(doc[first:].startswith("## A seatbelt, not a lock"))
        self.assertIn("branch protection", doc)
        self.assertIn("harness-propose apply <id>", doc)
        self.assertIn("auto_post_feedback", doc)


if __name__ == "__main__":
    unittest.main()
