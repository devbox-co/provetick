"""Issue 60: a running session keeps the plugin version it started with. When a newer version is
installed for this project, the session-start banner and the status line say to restart.

session-start runs from the copy the session loaded, so it knows the running version and notes it
(hashed session id) in the plugin data folder; the status line runs through the shim (the newest
installed copy), so it reads that note. "Installed" is this project's installed_plugins.json
record (here, else the main checkout's, else user scope), never another project's.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_version_notice.py' -v
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
SESSION_START = os.path.join(PLUGIN, "hooks", "session-start.py")
STATUSLINE = os.path.join(PLUGIN, "bin", "harness-statusline")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
from harness_lib import pluginversion  # noqa: E402

with open(os.path.join(PLUGIN, ".claude-plugin", "plugin.json"), encoding="utf-8") as _fh:
    VERSION = json.load(_fh)["version"]
SESSION = "abcdef12-3456-7890-abcd-ef1234567890"
CLEARED = ("CLAUDE_PROJECT_DIR", "CLAUDE_PLUGIN_ROOT", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "HARNESS_INSTALLED_PLUGINS",
           "HARNESS_SWITCHES", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PLUGIN_DATA")


class NoticeBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.root = os.path.join(self.base, "proj")
        self.other = os.path.join(self.base, "other")
        self.data = os.path.join(self.base, "data")
        self.home = os.path.join(self.base, "home")
        for d in (self.root, self.other, self.data, self.home):
            os.makedirs(d)
        self.registry = os.path.join(self.base, "installed_plugins.json")
        self.env = {k: v for k, v in os.environ.items() if k not in CLEARED}
        self.env.update(HOME=self.home, CLAUDE_PLUGIN_DATA=self.data, CLAUDE_PROJECT_DIR=self.root,
                        HARNESS_INSTALLED_PLUGINS=self.registry, HARNESS_SWITCHES="defaults",
                        PYTHONDONTWRITEBYTECODE="1", GIT_CEILING_DIRECTORIES=self.base)

    def records(self, *recs):
        with open(self.registry, "w") as fh:
            json.dump({"version": 2, "plugins": {"harness@test-market": list(recs)}}, fh)

    def session_start(self, source="startup", session=SESSION):
        p = subprocess.run([sys.executable, SESSION_START], capture_output=True, text=True, cwd=self.root,
                           env=self.env, timeout=60,
                           input=json.dumps({"hook_event_name": "SessionStart", "source": source,
                                             "session_id": session, "cwd": self.root}))
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def statusline(self, session=SESSION):
        payload = {"session_id": session, "model": {"display_name": "M"},
                   "workspace": {"current_dir": self.root, "project_dir": self.root}}
        p = subprocess.run([sys.executable, STATUSLINE], capture_output=True, text=True, cwd=self.root,
                           env=self.env, timeout=60, input=json.dumps(payload))
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout


class SessionStartTests(NoticeBase):
    def test_newer_install_for_this_project_is_named_in_the_banner(self):
        self.records({"scope": "project", "projectPath": self.root, "version": "99.4.0"})
        out = self.session_start()
        self.assertIn("99.4.0", out)
        self.assertIn(VERSION, out)
        self.assertIn("restart Claude Code", out)
        self.assertIn("Reload Window", out)

    def test_same_version_says_nothing(self):
        self.records({"scope": "project", "projectPath": self.root, "version": VERSION})
        self.assertNotIn("Reload Window", self.session_start())

    def test_another_projects_newer_install_says_nothing(self):
        self.records({"scope": "project", "projectPath": self.root, "version": VERSION},
                     {"scope": "project", "projectPath": self.other, "version": "99.4.0"})
        self.assertNotIn("99.4.0", self.session_start())

    def test_the_session_version_is_noted_hashed(self):
        self.records({"scope": "project", "projectPath": self.root, "version": VERSION})
        self.session_start()
        path = os.path.join(self.data, pluginversion.SESSION_FILE)
        with open(path) as fh:
            text = fh.read()
        self.assertNotIn(SESSION, text)
        self.assertEqual(pluginversion.session_version(SESSION, self.data), VERSION)


class StatusLineTests(NoticeBase):
    def test_status_line_names_the_restart_when_the_session_runs_an_older_copy(self):
        self.records({"scope": "project", "projectPath": self.root, "version": VERSION})
        self.session_start()
        self.assertNotIn("Reload Window", self.statusline())
        self.records({"scope": "project", "projectPath": self.root, "version": "99.4.0"})   # update lands
        line = self.statusline()
        self.assertIn("99.4.0", line)
        self.assertIn("Reload Window", line)
        self.assertEqual(len(line.strip().splitlines()), 1)

    def test_unknown_session_says_nothing(self):
        self.records({"scope": "project", "projectPath": self.root, "version": "99.4.0"})
        self.session_start(session="another-session")
        self.assertNotIn("Reload Window", self.statusline())

    def test_user_scope_record_counts_when_the_project_has_none(self):
        self.records({"scope": "user", "version": "99.5.0"},
                     {"scope": "project", "projectPath": self.other, "version": "99.6.0"})
        self.session_start()
        line = self.statusline()
        self.assertIn("99.5.0", line)
        self.assertNotIn("99.6.0", line)


class LibTests(NoticeBase):
    def test_project_record_prefers_here_then_main_checkout_then_user(self):
        main = os.path.join(self.base, "main")
        os.makedirs(main)
        recs = [{"scope": "user", "version": "1.0.0"},
                {"scope": "project", "projectPath": main, "version": "2.0.0"},
                {"scope": "project", "projectPath": self.root, "version": "3.0.0"}]
        reg = {"plugins": {"harness@m": recs}}
        self.assertEqual(pluginversion.installed_version(self.root, main=main, registry=reg), "3.0.0")
        self.assertEqual(pluginversion.installed_version(self.other, main=main, registry=reg), "2.0.0")
        self.assertEqual(pluginversion.installed_version(self.other, registry=reg), "1.0.0")
        self.assertIsNone(pluginversion.installed_version(self.other, registry={"plugins": {}}))

    def test_restart_text_only_when_installed_is_newer(self):
        self.assertIsNone(pluginversion.restart_text("0.3.1", "0.3.1"))
        self.assertIsNone(pluginversion.restart_text("0.3.2", "0.3.1"))
        self.assertIsNone(pluginversion.restart_text("0.3.1", None))
        self.assertIn("0.3.2", pluginversion.restart_text("0.3.1", "0.3.2"))


if __name__ == "__main__":
    unittest.main()
