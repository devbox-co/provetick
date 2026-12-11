"""#84 point 5: after an update, the session banner shows the new version's top CHANGELOG lines,
at most 3 lines, once per version; a fresh install shows nothing.

The hook runs from a temp copy of the plugin (hooks, lib, manifest) with its own version and
CHANGELOG.md, so the test does not depend on the real changelog's text.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_changelog_notice.py' -v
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
CLEARED = ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "HARNESS_INSTALLED_PLUGINS",
           "HARNESS_SWITCHES", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PLUGIN_DATA")
CHANGELOG = """# Changelog

## 9.9.9
Short summary. Second sentence here (with a note). Third sentence.
Fourth sentence on a wrapped line.
Fixes #1 #2.

Added
- a bullet that is not shown

## 9.9.8
Older text.
"""


class ChangelogNoticeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.plugin = os.path.join(self.base, "plugin")
        for part in ("hooks", "lib"):
            shutil.copytree(os.path.join(PLUGIN, part), os.path.join(self.plugin, part),
                            ignore=shutil.ignore_patterns("__pycache__"))
        os.makedirs(os.path.join(self.plugin, ".claude-plugin"))
        self.set_version("9.9.9")
        with open(os.path.join(self.plugin, "CHANGELOG.md"), "w") as fh:
            fh.write(CHANGELOG)
        self.root = os.path.join(self.base, "proj")
        self.data = os.path.join(self.base, "data")
        self.home = os.path.join(self.base, "home")
        for d in (self.root, self.data, self.home):
            os.makedirs(d)
        self.env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        self.env.update(HOME=self.home, CLAUDE_PLUGIN_DATA=self.data, CLAUDE_PROJECT_DIR=self.root,
                        HARNESS_INSTALLED_PLUGINS=os.path.join(self.base, "none.json"),
                        HARNESS_SWITCHES="defaults", PYTHONDONTWRITEBYTECODE="1",
                        GIT_CEILING_DIRECTORIES=self.base)

    def set_version(self, version):
        with open(os.path.join(self.plugin, ".claude-plugin", "plugin.json"), "w") as fh:
            json.dump({"name": "harness", "version": version}, fh)

    def session_start(self, session="s-1"):
        p = subprocess.run([sys.executable, os.path.join(self.plugin, "hooks", "session-start.py")],
                           capture_output=True, text=True, cwd=self.root, env=self.env, timeout=60,
                           input=json.dumps({"hook_event_name": "SessionStart", "source": "startup",
                                             "session_id": session, "cwd": self.root}))
        self.assertEqual(p.returncode, 0, p.stderr)
        return [ln for ln in p.stdout.splitlines() if ln.startswith("harness updated to") or
                ln.startswith("  ")]

    def test_a_fresh_install_shows_nothing_and_remembers_the_version(self):
        self.assertEqual(self.session_start(), [])
        with open(os.path.join(self.data, "changelog-notice.json")) as fh:
            self.assertEqual(json.load(fh)["shown"], ["9.9.9"])
        self.assertEqual(self.session_start(), [])

    def test_the_first_session_after_an_update_shows_at_most_three_lines_once(self):
        self.set_version("9.9.8")
        self.assertEqual(self.session_start("s-old"), [])      # 9.9.8 ran here (noted per session)
        self.set_version("9.9.9")
        lines = self.session_start("s-new")
        self.assertEqual(len(lines), 3, lines)
        self.assertEqual(lines[0], "harness updated to 9.9.9: Short summary.")
        self.assertEqual(lines[1], "  Second sentence here (with a note).")
        self.assertTrue(lines[2].startswith("  Third sentence."), lines)
        self.assertIn("CHANGELOG.md", lines[2])                 # a fourth sentence exists
        self.assertNotIn("Fixes", " ".join(lines))
        self.assertEqual(self.session_start("s-new"), [])      # once per version
        self.assertEqual(self.session_start("s-other"), [])

    def test_an_upgrade_after_an_earlier_notice_and_a_missing_section(self):
        with open(os.path.join(self.data, "changelog-notice.json"), "w") as fh:
            json.dump({"shown": ["9.9.7"]}, fh)
        self.assertEqual(len(self.session_start()), 3)
        self.set_version("9.9.10")                               # no section in the CHANGELOG
        self.assertEqual(self.session_start("s-2"), [])
        self.set_version("9.9.8")                                # an older copy: never shown
        self.assertEqual(self.session_start("s-3"), [])


if __name__ == "__main__":
    unittest.main()
