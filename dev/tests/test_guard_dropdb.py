"""guard-bash: dropdb / dropuser are judged as DROP DATABASE / DROP ROLE by the destructive-SQL rule
(ask on a local host, deny on a remote one). The host is read like psql's: -h / --host, a conninfo
`host=` argument, or PGHOST set in the same command.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_guard_dropdb.py' -v
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
HOOKS = os.path.join(PLUGIN, "hooks")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
sys.path.insert(0, HOOKS)


class DropdbTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._saved = {k: os.environ.get(k) for k in ("HOME", "CLAUDE_PLUGIN_DATA", "HARNESS_SWITCHES",
                                                     "CLAUDE_PROJECT_DIR", "HARNESS_NO_STATS")}
        cls.tmp = tempfile.mkdtemp(prefix="harness-dd-")
        os.environ["HOME"] = os.path.join(cls.tmp, "home")
        os.environ["CLAUDE_PLUGIN_DATA"] = os.path.join(cls.tmp, "data")
        os.environ["HARNESS_SWITCHES"] = "defaults"
        os.environ["HARNESS_NO_STATS"] = "1"
        os.makedirs(os.environ["HOME"])
        cls.root = os.path.realpath(os.path.join(cls.tmp, "repo"))
        os.makedirs(cls.root)
        os.environ["CLAUDE_PROJECT_DIR"] = cls.root
        spec = importlib.util.spec_from_file_location("dd_guard_bash", os.path.join(HOOKS, "guard-bash.py"))
        cls.guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.guard)

    @classmethod
    def tearDownClass(cls):
        for k, v in cls._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def decide(self, cmd):
        r = self.guard.evaluate(cmd, self.root, self.root)
        return (r[0], r[2]) if r else ("none", "")

    def test_local_asks(self):
        for cmd in ("dropdb app", "dropuser reporting", "dropdb -h localhost app", "dropdb -e -i app"):
            self.assertEqual(self.decide(cmd), ("ask", "destructive-sql"), cmd)

    def test_remote_host_denied(self):
        for cmd in ("dropdb -h db.example.com app", "dropdb --host=db.example.com app",
                    "dropuser --host db.example.com reporting"):
            self.assertEqual(self.decide(cmd), ("deny", "destructive-sql"), cmd)

    def test_conninfo_and_pghost_in_the_same_command_are_remote(self):
        for cmd in ("dropdb 'host=db.example.com dbname=app'",
                    "dropdb \"dbname=app host=db.example.com\"",
                    "PGHOST=db.example.com dropdb app",
                    "PGHOST=db.example.com dropuser reporting",
                    "export PGHOST=db.example.com; dropdb app"):
            self.assertEqual(self.decide(cmd), ("deny", "destructive-sql"), cmd)

    def test_help_and_version_are_free(self):
        for cmd in ("dropdb --help", "dropdb --version", "dropuser -V"):
            self.assertEqual(self.decide(cmd)[0], "none", cmd)


if __name__ == "__main__":
    unittest.main()
