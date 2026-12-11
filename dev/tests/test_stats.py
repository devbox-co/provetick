"""Tests for the stats feature: harness_lib.stats, bin/harness-report, bin/harness-stats-admin.

Every test runs with HOME, CLAUDE_PLUGIN_DATA, CLAUDE_PROJECT_DIR and HARNESS_ADMIN_DIR in a temp
dir, HARNESS_TEST_MODE=1 (honoured only because the data folder is under a temp root), a temp
keys folder (HARNESS_STATS_KEYS_DIR: the test public key, its pinned fingerprint and report issue
7), HARNESS_UPSTREAM_REPO=test-owner/test-repo and a fake `gh` first on PATH (it records its
arguments and stdin bodies and replays posted comments), in this process's os.environ and in the
subprocess env alike, so nothing reaches GitHub, ~/.claude or the plugin's real keys/ folder. The
key pair is a 2048-bit test pair made by openssl in a temp dir.

Run:  cd plugins/harness && python3 -m unittest tests.test_stats -v
"""

import base64
import contextlib
import datetime
import hashlib
import io as io_mod
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
BIN = os.path.join(PLUGIN, "bin")
DEV_BIN = os.path.join(HERE, "..", "bin")      # harness-stats-admin, harness-guardrails (not shipped)
# The admin tool lives only in the source repo: the public copy ships without it (and without
# plugins/harness/keys' stats files). Tests of the admin side run only where it exists.
HAVE_ADMIN = os.path.isfile(os.path.join(DEV_BIN, "harness-stats-admin"))
TEAM_ONLY = "team build only: dev/bin/harness-stats-admin is not in this copy"
DEV_ONLY_TOOLS = {"harness-stats-admin"}       # in stats.TOOLS, may be absent from dev/bin


def tool_path(name):
    """bin/<name> of the plugin, else dev/bin/<name>."""
    p = os.path.join(BIN, name)
    return p if os.path.exists(p) else os.path.join(DEV_BIN, name)
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
from harness_lib import errors, hookio, profile, stats  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None
OPENSSLS = [p for p in ("/usr/bin/openssl", "/usr/local/bin/openssl", shutil.which("openssl"))
            if p and os.path.isfile(p)]
OPENSSLS = sorted(set(os.path.realpath(p) for p in OPENSSLS))
USERS_X = os.path.join(os.sep, "Users", "x")     # a made-up home path, built so no literal is in this file
HOME_X = os.path.join(os.sep, "home", "x")
OVERRIDES = ("HARNESS_STATS_PUBKEY", "HARNESS_STATS_KEY_FINGERPRINT", "HARNESS_REPORTS_ISSUE",
             "HARNESS_ADMIN_KEY_PASSPHRASE")

FAKE_CURL = r'''#!/usr/bin/env python3
# fake curl for the REST fallback: logs argv and the -K - config from stdin, answers like GitHub
import json, os, re, sys
state = os.environ["FAKE_GH_DIR"]
config = sys.stdin.read()
with open(os.path.join(state, "curl.jsonl"), "a") as fh:
    fh.write(json.dumps({"argv": sys.argv[1:], "config": config}) + "\n")
url = re.search(r'^url = "(.*)"$', config, re.M).group(1)
if "/search/issues?" in url:
    print(json.dumps({"total_count": 0, "items": []}) + "\n200", end="")
elif url.endswith("/issues") and "request = POST" in config:
    print(json.dumps({"number": 42, "html_url": "https://github.com/test-owner/test-repo/issues/42"}) + "\n201", end="")
else:
    print("{}\n404", end="")
'''

FAKE_GH = r'''#!/usr/bin/env python3
import json, os, sys, datetime, re
state = os.environ["FAKE_GH_DIR"]
args = sys.argv[1:]
with open(os.path.join(state, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps(args) + "\n")
if args[:2] == ["auth", "token"] and os.environ.get("FAKE_GH_TOKEN"):   # file-stored token
    print(os.environ["FAKE_GH_TOKEN"])
    sys.exit(0)
if os.environ.get("FAKE_GH_STDERR"):   # every call fails with this text (e.g. the macOS sandbox's)
    sys.stderr.write(os.environ["FAKE_GH_STDERR"] + "\n")
    sys.exit(1)
def arg(name):
    return args[args.index(name) + 1] if name in args else None
def body():
    if arg("--body-file") == "-":
        text = sys.stdin.read()
    elif arg("--body-file"):
        text = open(arg("--body-file")).read()
    else:
        text = arg("--body")
    with open(os.path.join(state, "bodies.jsonl"), "a") as fh:
        fh.write(json.dumps({"args": args[:3], "body": text}) + "\n")
    return text
comments = os.path.join(state, "comments.jsonl")
if args[:2] == ["api", "user"]:
    print(os.environ.get("FAKE_GH_USER", "tester"))
elif args[:2] == ["issue", "list"]:
    if arg("--label") in ("harness-bug", "harness-feedback"):
        known = open(os.path.join(state, "known_fps")).read().split() if os.path.exists(
            os.path.join(state, "known_fps")) else []
        print(json.dumps([{"number": 3}] if arg("--search") in known else []))
    else:
        print("[]")
elif args[:2] == ["issue", "comment"] and arg("--body-file"):
    n = sum(1 for _ in open(comments)) if os.path.exists(comments) else 0
    text = body()
    with open(comments, "a") as fh:
        fh.write(json.dumps({"id": 1000 + n, "user": {"login": os.environ.get("FAKE_GH_USER", "tester")},
                             "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "body": text}) + "\n")
    print("https://example.invalid/comment")
elif args[:2] == ["issue", "comment"] or args[:2] == ["issue", "create"]:
    body()
    print(os.environ.get("FAKE_GH_CREATE_URL", "https://example.invalid/issue")
          if args[1] == "create" else "https://example.invalid/issue")
elif args[0] == "api" and "/comments" in args[1]:
    page = int(re.search(r"[?&]page=(\d+)", args[1]).group(1))
    if os.environ.get("FAKE_GH_FULL_PAGES"):
        print(json.dumps([{"id": page * 1000 + i, "user": {"login": "x"}, "created_at": "",
                           "body": "filler"} for i in range(100)]))
        sys.exit(0)
    rows = [json.loads(l) for l in open(comments)] if os.path.exists(comments) else []
    rows.append({"id": 1, "user": {"login": "someone"}, "created_at": "2026-01-01T00:00:00Z",
                 "body": "a normal comment"})
    print(json.dumps(rows[(page - 1) * 100: page * 100]))
else:
    sys.exit(1)
'''


def ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def der_fingerprint(ossl, pub):
    der = subprocess.run([ossl, "pkey", "-pubin", "-in", pub, "-outform", "DER"],
                         capture_output=True, check=True).stdout
    return hashlib.sha256(der).hexdigest()


def load_report_module(name="harness_report_mod"):
    import types
    path = os.path.join(BIN, "harness-report")
    mod = types.ModuleType(name)
    mod.__file__ = path
    with open(path) as fh:
        exec(compile(fh.read(), path, "exec"), mod.__dict__)
    return mod


def openssl_keygen(d):
    """What `harness-stats-admin keygen --bits 2048` makes, for a copy without the admin tool:
    stats-admin.key (0600, clear PKCS8), stats-admin.pub and stats-admin.fingerprint in d.
    Returns keygen-like output that names the fingerprint and the files to commit."""
    priv, pub = os.path.join(d, "stats-admin.key"), os.path.join(d, "stats-admin.pub")
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                    "-out", priv], check=True, capture_output=True, timeout=300)
    os.chmod(priv, 0o600)
    subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub], check=True,
                   capture_output=True, timeout=60)
    with open(pub, "rb") as fh:
        fp = stats.pubkey_fingerprint(fh.read())
    with open(os.path.join(d, "stats-admin.fingerprint"), "w") as fh:
        fh.write(fp + "\n")
    return ("public key:  %s\nfingerprint: %s\nNext: commit both as plugins/harness/keys/stats-admin.pub "
            "and plugins/harness/keys/stats-admin.fingerprint\n" % (pub, fp))


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keydir = tempfile.mkdtemp(prefix="stats-keys-")
        if HAVE_OPENSSL and HAVE_ADMIN:
            r = subprocess.run([sys.executable, os.path.join(DEV_BIN, "harness-stats-admin"),
                                "--dir", cls.keydir, "keygen", "--bits", "2048"],
                               capture_output=True, text=True, env=dict(os.environ,
                                                                        PYTHONDONTWRITEBYTECODE="1"))
            assert r.returncode == 0, r.stderr
            cls.keygen_out = r.stdout
        elif HAVE_OPENSSL:
            cls.keygen_out = openssl_keygen(cls.keydir)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.keydir, ignore_errors=True)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="stats-test-")
        self.root = os.path.join(self.tmp, "my proj")
        os.makedirs(os.path.join(self.root, ".claude"))
        # a repo: since 0.3.2 the project name is the repo's folder ("other" outside a repo)
        subprocess.run(["git", "init", "-q", self.root], check=True, capture_output=True)
        self.data = os.path.join(self.tmp, "data")
        self.ghdir = os.path.join(self.tmp, "gh")
        self.keys = os.path.join(self.tmp, "keys")
        fakebin = os.path.join(self.tmp, "fakebin")
        for d in (self.data, self.ghdir, fakebin, self.keys, os.path.join(self.tmp, "home")):
            os.makedirs(d, exist_ok=True)
        with open(os.path.join(fakebin, "gh"), "w") as fh:
            fh.write(FAKE_GH)
        os.chmod(os.path.join(fakebin, "gh"), 0o755)
        # run the new fake gh once before any test step: macOS scans a newly written executable on
        # its first launch (seconds on a busy machine), which would eat the tools' 5 s gh timeout
        # (AUTO_GH_TIMEOUT) and the 5 s `auto` limit. Its own folder, so calls.jsonl stays empty.
        warm = os.path.join(self.tmp, "gh-warm")
        os.makedirs(warm)
        subprocess.run([os.path.join(fakebin, "gh"), "--version"], env=dict(os.environ, FAKE_GH_DIR=warm),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        self.admin = os.path.join(self.tmp, "admin")
        if HAVE_OPENSSL:
            shutil.copytree(self.keydir, self.admin)
            shutil.copy(os.path.join(self.admin, "stats-admin.pub"), self.keys)
            shutil.copy(os.path.join(self.admin, "stats-admin.fingerprint"), self.keys)
        with open(os.path.join(self.keys, "report-issue.txt"), "w") as fh:
            fh.write("# the pinned report issue\n7\n")
        env = {
            "HOME": os.path.join(self.tmp, "home"),
            "CLAUDE_PLUGIN_DATA": self.data,
            "CLAUDE_PROJECT_DIR": self.root,
            "HARNESS_SWITCHES": "defaults",
            "HARNESS_TEST_MODE": "1",
            "HARNESS_TEST_CONSENT_ANSWER": "{code}",   # the person types the code back
            "HARNESS_STATS_KEYS_DIR": self.keys,
            "HARNESS_UPSTREAM_REPO": "test-owner/test-repo",
            "HARNESS_ADMIN_DIR": self.admin,
            "FAKE_GH_DIR": self.ghdir,
            "PATH": fakebin + os.pathsep + os.environ.get("PATH", ""),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        self.envp = mock.patch.dict(os.environ, env)
        self.envp.start()
        for name in OVERRIDES:
            os.environ.pop(name, None)
        self.saved_root = list(hookio._ROOT_OVERRIDE)
        hookio.set_switch_root(self.root)

    def tearDown(self):
        self.envp.stop()
        hookio._ROOT_OVERRIDE[:] = self.saved_root
        shutil.rmtree(self.tmp, ignore_errors=True)

    def events(self):
        out = []
        d = os.path.join(self.data, "stats")
        for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if name.startswith("events-"):
                with open(os.path.join(d, name)) as fh:
                    out += [json.loads(ln) for ln in fh if ln.strip()]
        return out

    def raw_log(self):
        d = os.path.join(self.data, "stats")
        text = ""
        for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if name.startswith("events-"):
                with open(os.path.join(d, name)) as fh:
                    text += fh.read()
        return text

    def write_events(self, rows):
        d = os.path.join(self.data, "stats")
        os.makedirs(d, exist_ok=True)
        for row in rows:
            at = stats._to_dt(row["at"])
            with open(os.path.join(d, "events-%s.jsonl" % at.strftime("%Y-%m")), "a") as fh:
                fh.write(json.dumps(row) + "\n")

    def tool(self, name, *args, env=None):
        return subprocess.run([sys.executable, tool_path(name)] + list(args),
                              capture_output=True, text=True, env=env or dict(os.environ),
                              cwd=self.root, timeout=120, stdin=subprocess.DEVNULL)

    def gh_calls(self):
        p = os.path.join(self.ghdir, "calls.jsonl")
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def gh_bodies(self):
        p = os.path.join(self.ghdir, "bodies.jsonl")
        if not os.path.exists(p):
            return []
        with open(p) as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def posts(self):
        return [c for c in self.gh_calls() if c[:2] in (["issue", "comment"], ["issue", "create"])]

    def consent(self):
        r = self.tool("harness-report", "consent", "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        return r


class AllowlistTests(Base):
    def test_unknown_and_sensitive_fields_are_dropped(self):
        self.assertTrue(stats.record("hook_decision", hook="guard-bash", rule="merge-main",
                                     decision="ask", command="git push origin main",
                                     path=USERS_X + "/secret.txt", prompt="hello", at="1999",
                                     project="evil"))
        ev = self.events()[-1]
        self.assertEqual(set(ev), {"at", "kind", "project", "hook", "rule", "decision"})
        self.assertEqual(ev["project"], "my-proj")
        self.assertNotEqual(ev["at"], "1999")
        raw = self.raw_log()
        for bad in ("git push", "/Users", "secret.txt", "hello", "evil"):
            self.assertNotIn(bad, raw)

    def test_invalid_values_drop_field_or_event(self):
        self.assertFalse(stats.record("verify_run", tier="/etc/passwd", result="PASSED", seconds=3))
        self.assertFalse(stats.record("verify_run", tier="app,db", result="PASSED", seconds=3))
        self.assertFalse(stats.record("verify_run", tier="app", result="OK", seconds=3))
        self.assertFalse(stats.record("verify_run", tier="app", result="PASSED", seconds=True))
        self.assertFalse(stats.record("hook_decision", hook="guard-bash", rule="r", decision="allow"))
        self.assertFalse(stats.record("session_start", version="1.0.0", outdated="no"))
        self.assertFalse(stats.record("session_cost", usd=float("nan"), session="abcdef012345"))
        self.assertFalse(stats.record("hook_crash", component="x" * 65, error="E"))
        self.assertFalse(stats.record("nope", a="b"))
        self.assertTrue(stats.record("ticket_event", event="retry", mode="lean",
                                     reason="tests failed: see log"))
        self.assertTrue(stats.record("agent_run", agent_type="worker", model="sk_live_" + "a" * 70))
        evs = self.events()
        self.assertEqual(len(evs), 2)
        self.assertNotIn("reason", evs[0])
        self.assertNotIn("model", evs[1])
        self.assertNotIn("sk_live", self.raw_log())

    def test_every_kind_records(self):
        ok = [
            stats.record("session_start", version="0.1.0", outdated=False),
            stats.record("hook_decision", hook="prompt-secrets", rule="pasted-secret", decision="block"),
            stats.record("hook_crash", component="guard-bash:hardStops", error="ValueError"),
            stats.record("switch_change", switch="egress_guard", value="off", source="panel"),
            stats.record("verify_run", tier="app", result="INCOMPLETE", seconds=12),
            stats.record("ticket_event", event="grilled", mode="strict"),
            stats.record("agent_run", agent_type="harness:verifier", model="sonnet"),
            stats.record("lesson", event="search_hit", scope="shared"),
            stats.record("session_cost", usd=2.5, session=stats.short_hash("sess")),
        ]
        self.assertEqual(ok, [True] * 9)
        self.assertEqual(len(self.events()), 9)

    def test_log_file_is_private(self):
        stats.record("lesson", event="added", scope="project")
        d = os.path.join(self.data, "stats")
        name = [n for n in os.listdir(d) if n.startswith("events-")][0]
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode) & 0o077, 0)


class RegistryTests(Base):
    """H3: every free-string field is an enum, a registry or a tight pattern."""

    def test_registries_match_the_plugin(self):
        self.assertEqual(set(stats.SWITCHES), set(hookio.DEFAULT_SWITCHES))
        # the group switches are plugin defaults (on), so a panel change of one is a valid event
        self.assertEqual({k: hookio.DEFAULT_SWITCHES.get(k) for k in hookio.GROUP_SWITCHES},
                         {k: "on" for k in hookio.GROUP_SWITCHES})
        self.assertTrue(set(hookio.GROUP_SWITCHES) <= set(stats.SWITCHES))
        self.assertEqual(set(stats.SWITCH_VALUES), {"on", "off", "ask", "deny"})
        self.assertEqual(stats.MODES, tuple(profile.MODES))
        hooks = {n[:-3] for n in os.listdir(os.path.join(PLUGIN, "hooks"))
                 if n.endswith(".py") and not n.startswith("_")}
        self.assertEqual(set(stats.HOOKS), hooks)
        tools = {n for d in (BIN, DEV_BIN) if os.path.isdir(d) for n in os.listdir(d)
                 if not n.startswith(".") and os.path.isfile(os.path.join(d, n))}
        # 0.4.0: admin tools live in dev/bin; the public copy ships without harness-stats-admin
        self.assertEqual(set(stats.TOOLS) - tools, set() if HAVE_ADMIN else DEV_ONLY_TOOLS & set(stats.TOOLS))
        self.assertEqual(tools - set(stats.TOOLS), set())

    def test_field_validators(self):
        c = stats.clean_event
        self.assertIsNone(c("hook_decision", {"hook": "my-hook", "rule": "r", "decision": "ask"}))
        self.assertIsNone(c("hook_decision", {"hook": "guard-bash", "rule": "Push-Main",
                                              "decision": "ask"}))
        self.assertIsNone(c("hook_decision", {"hook": "guard-bash", "rule": "r" * 42,
                                              "decision": "ask"}))
        self.assertIsNone(c("hook_decision", {"hook": "guard-bash", "rule": "id-1234567",
                                              "decision": "ask"}))
        self.assertTrue(c("hook_decision", {"hook": "guard-bash", "rule": "real-send",
                                            "decision": "deny"}))
        self.assertIsNone(c("hook_crash", {"component": "evil", "error": "KeyError"}))
        self.assertIsNone(c("hook_crash", {"component": "guard-bash:a/b", "error": "KeyError"}))
        self.assertIsNone(c("hook_crash", {"component": "stats", "error": "keyError"}))
        self.assertIsNone(c("hook_crash", {"component": "stats", "error": "Key Error"}))
        self.assertTrue(c("hook_crash", {"component": "harness-report:encrypt",
                                         "error": "CalledProcessError"}))
        self.assertIsNone(c("switch_change", {"switch": "nope", "value": "off", "source": "file"}))
        self.assertIsNone(c("switch_change", {"switch": "stats", "value": "maybe",
                                              "source": "file"}))
        self.assertIsNone(c("session_start", {"version": "1.2", "outdated": False}))
        self.assertIsNone(c("session_start", {"version": "unknown", "outdated": False}))
        self.assertIsNone(c("ticket_event", {"event": "done", "mode": "turbo"}))
        self.assertNotIn("reason", c("ticket_event", {"event": "retry", "mode": "lean",
                                                      "reason": "a" * 25}))
        self.assertNotIn("reason", c("ticket_event", {"event": "retry", "mode": "lean",
                                                      "reason": "verify-failed"}))
        self.assertEqual(c("ticket_event", {"event": "escalate", "mode": "lean",
                                            "reason": "budget"})["reason"], "budget")
        self.assertEqual(c("agent_run", {"agent_type": "Explore"})["agent_type"], "explore")
        self.assertIsNone(c("agent_run", {"agent_type": "agent-12345"}))
        self.assertIsNone(c("agent_run", {"agent_type": "1worker"}))
        self.assertNotIn("model", c("agent_run", {"agent_type": "worker", "model": "gpt-x"}))
        self.assertEqual(c("agent_run", {"agent_type": "worker", "model": "claude-opus-4-5"})
                         ["model"], "claude-opus-4-5")
        self.assertIsNone(c("session_cost", {"usd": 1.0, "session": "not-a-hash"}))
        self.assertIsNone(c("verify_run", {"tier": "Bad", "result": "PASSED", "seconds": 1}))
        self.assertTrue(c("verify_run", {"tier": "e2e", "result": "PASSED", "seconds": 1}))
        self.assertIsNone(c("verify_run", {"tier": "e2e", "result": "PASSED", "seconds": 1},
                            tiers={"app"}))

    def test_rule_token_fits_the_rule_pattern(self):
        t = stats.rule_token
        self.assertEqual(t("push-main", "x"), "push-main")
        self.assertEqual(t("Block.Prod:DB Writes", "x"), "block-prod-db-writes")
        self.assertEqual(t("A" * 60, "x"), "a" * 41)
        self.assertEqual(t("9.Lives", "x"), "r-9-lives")
        self.assertEqual(t("--", "hard-stop"), "hard-stop")
        self.assertEqual(t("", "protected-path"), "protected-path")
        self.assertEqual(t("id-1234567", "hard-stop"), "hard-stop")       # still refused: digit run
        for raw in ("x" * 60, "Ünïcødé ïd", "a" + "-" * 50 + "b", "_lead", "Mixed_Case-ID.v2:prod"):
            self.assertRegex(t(raw, "fallback"), r"^[a-z][a-z0-9_-]{0,40}$", raw)

    def test_every_crash_component_in_the_code_is_registered(self):
        import re as re_mod
        pat = re_mod.compile(r'(?:errors\.(?:record|guarded)|_record_once)\(\s*"([^"]+)"'
                             r'|"([a-z][a-z-]*:[^"\s]*)",\s*(?:exc\b|[A-Z]\w*\()')
        found = set()
        for folder in ("hooks", "bin", "lib/harness_lib"):
            for name in os.listdir(os.path.join(PLUGIN, folder)):
                path = os.path.join(PLUGIN, folder, name)
                if os.path.isfile(path) and not name.endswith((".json", ".md", ".pyc")):
                    with open(path, encoding="utf-8", errors="replace") as fh:
                        found.update(x for pair in pat.findall(fh.read()) for x in pair if x)
        self.assertIn("guard-bash:hardStops-timeout", found)
        self.assertIn("session-start", found)
        for comp in sorted(found):
            self.assertEqual(stats.v_component(comp), comp, comp)

    def test_profile_declared_tier_records_undeclared_does_not(self):
        with open(os.path.join(self.root, ".claude", "harness-profile.json"), "w") as fh:
            json.dump({"verify": {"tiers": {"e2e": []}}}, fh)
        self.assertTrue(stats.record("verify_run", tier="e2e", result="PASSED", seconds=2))
        self.assertFalse(stats.record("verify_run", tier="smoke", result="PASSED", seconds=2))

    def test_secret_looking_project_name_becomes_unknown(self):
        for name, want in (("sk_live_abcdef", "unknown"), ("acct-12345678", "unknown"),
                           ("a8F3kd92Lq0Zx7Pw", "unknown"), ("x" * 40, "x" * 32),
                           ("web-app-2026", "web-app-2026")):
            root = tempfile.mkdtemp(dir=self.tmp)
            os.makedirs(os.path.join(root, ".claude"))
            with open(os.path.join(root, ".claude", "harness-profile.json"), "w") as fh:
                json.dump({"project": name}, fh)
            self.assertEqual(stats.project_name(root), want, name)

    def test_loose_lines_already_in_the_log_are_not_summarized(self):
        now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        self.write_events([
            {"at": ts(now), "kind": "hook_decision", "project": "a", "hook": "guard-bash",
             "rule": "merge-main", "decision": "ask"},
            {"at": ts(now), "kind": "hook_decision", "project": "a", "hook": "guard bash",
             "rule": USERS_X, "decision": "ask"},
            {"at": ts(now), "kind": "agent_run", "project": "sk_live_zzzzzzzz",
             "agent_type": "worker"},
            {"at": ts(now), "kind": "ticket_event", "project": "a", "event": "retry",
             "mode": "lean", "reason": "Customer-Name"},
        ])
        s = stats.summarize(now - datetime.timedelta(days=1), now + datetime.timedelta(days=1))
        flat = json.dumps(s)
        self.assertEqual(s["metrics"]["hard_stops"]["total"], 1)
        for bad in ("guard bash", "/Users", "sk_live", "Customer"):
            self.assertNotIn(bad, flat)
        self.assertIn("unknown", s["projects"])


class NeverRaisesAndSwitchTests(Base):
    def test_write_failure_is_logged_not_raised(self):
        with mock.patch.object(stats.os, "open", side_effect=OSError("disk")):
            self.assertFalse(stats.record("lesson", event="added", scope="project"))
        self.assertTrue(any(e.get("component") == "stats" for e in errors.recent()))

    def test_odd_inputs_do_not_raise(self):
        self.assertFalse(stats.record(None))
        self.assertFalse(stats.record(["x"], a=object()))
        self.assertFalse(stats.record("verify_run", tier=object(), result=None, seconds=-1))
        with mock.patch.object(stats, "project_name", side_effect=RuntimeError("boom")):
            self.assertFalse(stats.record("lesson", event="added", scope="project"))

    def test_switch_off_records_nothing(self):
        with open(os.path.join(self.root, ".claude", "switches.json"), "w") as fh:
            json.dump({"stats": "off"}, fh)
        self.assertFalse(stats.record("lesson", event="added", scope="project"))
        self.assertEqual(self.events(), [])

    def test_profile_project_name_is_used(self):
        with open(os.path.join(self.root, ".claude", "harness-profile.json"), "w") as fh:
            json.dump({"project": "projx"}, fh)
        stats.record("lesson", event="added", scope="project")
        self.assertEqual(self.events()[-1]["project"], "projx")


class SummarizeTests(Base):
    def test_ten_metrics(self):
        d1 = datetime.datetime(2026, 11, 2, 9, tzinfo=datetime.timezone.utc)
        d2 = d1 + datetime.timedelta(days=1)
        d3 = d1 + datetime.timedelta(days=2)
        H = datetime.timedelta(hours=1)

        def ev(at, kind, project="alpha", **f):
            row = {"at": ts(at), "kind": kind, "project": project}
            row.update(f)
            return row
        self.write_events([
            ev(d1, "session_start", version="0.1.0", outdated=True, latest="0.2.0"),
            ev(d1, "session_start", version="0.2.0", outdated=False, latest="0.2.0"),
            ev(d1, "session_cost", usd=1.0, session=stats.short_hash("a")),
            ev(d1 + H, "session_cost", usd=3.0, session=stats.short_hash("a")),   # running total: 3 counts
            ev(d1 + H, "session_cost", usd=1.0, session=stats.short_hash("b"), project="beta"),
            ev(d1, "ticket_event", event="created", mode="lean"),
            ev(d1 + H, "ticket_event", event="done", mode="lean"),
            ev(d1 + H, "ticket_event", event="done", mode="strict", project="beta"),
            ev(d2, "session_cost", usd=6.0, session=stats.short_hash("c")),
            ev(d2, "ticket_event", event="done", mode="strict"),
            ev(d3, "session_cost", usd=5.0, session=stats.short_hash("d")),       # no done that day
            ev(d2, "ticket_event", event="retry", mode="strict", reason="verify_failed"),
            ev(d2, "ticket_event", event="retry", mode="strict"),
            ev(d2, "ticket_event", event="escalate", mode="strict"),
            ev(d2, "ticket_event", event="reopened", mode="lean"),
            ev(d1, "agent_run", agent_type="worker"),
            ev(d1, "agent_run", agent_type="verifier"),
            ev(d1, "agent_run", agent_type="worker"),
            ev(d1, "verify_run", tier="app", result="FAILED", seconds=10),
            ev(d1 + H, "verify_run", tier="app", result="PASSED", seconds=10),
            ev(d2, "verify_run", tier="app", result="PASSED", seconds=10),
            ev(d2, "verify_run", tier="db", result="PASSED", seconds=5),
            ev(d1, "hook_decision", hook="guard-bash", rule="merge-main", decision="ask"),
            ev(d1, "hook_decision", hook="guard-bash", rule="merge-main", decision="ask"),
            ev(d1, "hook_decision", hook="guard-bash", rule="force-push", decision="deny"),
            ev(d1, "hook_crash", component="guard-files", error="KeyError"),
            ev(d1, "switch_change", switch="egress_guard", value="off", source="panel"),
            ev(d1, "switch_change", switch="hard_stops", value="on", source="file"),
            ev(d1, "lesson", event="added", scope="project"),
            ev(d1, "lesson", event="added", scope="shared"),
            ev(d1, "lesson", event="search_hit", scope="project"),
            ev(d1 - datetime.timedelta(days=30), "ticket_event", event="done", mode="lean"),
        ])
        s = stats.summarize(d1.date(), d1 + datetime.timedelta(days=7))
        m = s["metrics"]
        cost = m["cost_per_ticket_by_mode"]
        # day1: 3 + 1 = 4 over 2 done (lean, strict) -> 2 each; day2: 6 over 1 strict; day3 unattributed 5
        self.assertEqual(cost["by_mode"]["lean"], {"usd": 2.0, "tickets": 1, "per_ticket": 2.0})
        self.assertEqual(cost["by_mode"]["strict"], {"usd": 8.0, "tickets": 2, "per_ticket": 4.0})
        self.assertEqual(cost["total_usd"], 15.0)
        self.assertEqual(cost["unattributed_usd"], 5.0)
        self.assertEqual(m["agents_per_ticket"]["per_ticket"], 1.0)
        self.assertEqual(m["agents_per_ticket"]["by_type"], {"worker": 2, "verifier": 1})
        v = m["verify_first_time_pass"]
        self.assertEqual((v["runs"], v["first_tries"], v["passed_first"]), (4, 3, 2))
        self.assertEqual(m["retries_escalations"]["retry"], 2)
        self.assertEqual(m["retries_escalations"]["escalate"], 1)
        self.assertEqual(m["retries_escalations"]["reasons"], {"retry:verify_failed": 1})
        self.assertEqual(m["reopened_after_done"]["rate"], round(1 / 3, 4))
        self.assertEqual(m["hard_stops"]["total"], 3)
        self.assertEqual(m["hard_stops"]["by_rule"][0],
                         {"hook": "guard-bash", "rule": "merge-main", "decision": "ask", "count": 2})
        self.assertEqual(m["hook_crashes"]["by_component"], {"guard-files": 1})
        self.assertEqual(m["switches_off"], {"count": 1, "which": {"egress_guard": 1}})
        self.assertEqual(m["outdated_version"]["outdated_sessions"], 1)
        self.assertEqual(m["outdated_version"]["outdated_versions"], {"0.1.0": 1})
        self.assertEqual(m["lessons"], {"added": {"project": 1, "shared": 1}, "reused": 1})
        self.assertEqual(s["tickets"]["done"], 3)
        self.assertEqual(s["projects"]["beta"]["tickets_done"], 1)
        self.assertEqual(s["projects"]["beta"]["usd"], 1.0)
        self.assertEqual(s["projects"]["alpha"]["usd"], 14.0)


    def test_running_session_cost_is_not_counted_twice(self):
        d0 = datetime.datetime(2026, 11, 1, 9, tzinfo=datetime.timezone.utc)
        week = datetime.timedelta(days=7)
        self.write_events([
            {"at": ts(d0), "kind": "session_cost", "project": "a", "usd": 10.0, "session": stats.short_hash("s")},
            {"at": ts(d0 + week), "kind": "session_cost", "project": "a", "usd": 12.5, "session": stats.short_hash("s")},
            {"at": ts(d0 + week), "kind": "session_cost", "project": "a", "usd": 12.0, "session": stats.short_hash("s")},
        ])
        first = stats.summarize(d0, d0 + week)["metrics"]["cost_per_ticket_by_mode"]
        second = stats.summarize(d0 + week, d0 + 2 * week)["metrics"]["cost_per_ticket_by_mode"]
        self.assertEqual(first["total_usd"], 10.0)
        self.assertEqual(second["total_usd"], 2.5)


class WindowTests(Base):
    def test_consecutive_sends_have_disjoint_windows(self):
        mod = load_report_module("harness_report_window")
        t1 = datetime.datetime(2026, 12, 1, 15, 30, tzinfo=datetime.timezone.utc)
        s1, u1 = mod.report_window(t1)
        self.assertEqual((s1, u1), (t1 - datetime.timedelta(days=7), t1))
        mod._write_json("report-state.json", {"last_until": ts(u1)})
        t2 = t1 + datetime.timedelta(days=1)
        s2, u2 = mod.report_window(t2)
        self.assertEqual((s2, u2), (u1, t2))
        t3 = t1 + datetime.timedelta(days=40)
        self.assertEqual(mod.report_window(t3)[0], t3 - datetime.timedelta(days=7))


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class CryptoTests(Base):
    """M5: 64-byte key (AES + MAC) wrapped with RSA-OAEP, HMAC checked before decrypting, the
    pass phrase and keys through pipes; the fingerprint is sha256 of the DER public key."""

    def pem(self):
        with open(os.path.join(self.admin, "stats-admin.pub"), "rb") as fh:
            return fh.read()

    def key(self):
        return stats.unlock_private_key(os.path.join(self.admin, "stats-admin.key"))

    def test_fingerprint_is_sha256_of_der_on_every_openssl(self):
        pub = os.path.join(self.admin, "stats-admin.pub")
        fp = stats.pubkey_fingerprint(self.pem())
        for ossl in OPENSSLS:
            self.assertEqual(der_fingerprint(ossl, pub), fp, ossl)
        with open(os.path.join(self.admin, "stats-admin.fingerprint")) as fh:
            self.assertEqual(fh.read().strip(), fp)
        self.assertIn(fp, self.keygen_out)
        self.assertNotIn("PRIVATE KEY", self.keygen_out)
        with self.assertRaises(ValueError):
            stats.pubkey_fingerprint(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")

    def test_round_trip_across_openssl_builds(self):
        plain = json.dumps({"a": [1, 2, "\n\x00"]}).encode()
        for enc in OPENSSLS:
            for dec in OPENSSLS:
                with mock.patch.object(stats, "openssl", return_value=enc):
                    wrapped, data, mac = stats.encrypt_for(self.pem(), plain, "2026-W49")
                env = {"v": 2, "week": "2026-W49", "wrapped_key": wrapped, "data": data,
                       "mac": mac}
                with mock.patch.object(stats, "openssl", return_value=dec):
                    self.assertEqual(stats.decrypt_with(self.key(), env), plain, (enc, dec))
                self.assertEqual(len(base64.b64decode(wrapped)), 256)

    def test_tampering_fails_the_mac_before_decrypting(self):
        wrapped, data, mac = stats.encrypt_for(self.pem(), b'{"x": 1}', "2026-W49")
        raw = bytearray(base64.b64decode(data))
        raw[-1] ^= 1
        bad = {"v": 2, "week": "2026-W49", "wrapped_key": wrapped,
               "data": base64.b64encode(bytes(raw)).decode(), "mac": mac}
        with mock.patch.object(stats, "_run_bytes", wraps=stats._run_bytes) as run:
            with self.assertRaisesRegex(ValueError, "MAC"):
                stats.decrypt_with(self.key(), bad)
            self.assertFalse([c for c in run.call_args_list if "enc" in c[0][0]])
        moved = {"v": 2, "week": "2026-W50", "wrapped_key": wrapped, "data": data, "mac": mac}
        with self.assertRaisesRegex(ValueError, "MAC"):
            stats.decrypt_with(self.key(), moved)

    def test_no_secret_on_a_command_line_or_in_a_temp_file(self):
        seen = []
        real = subprocess.run

        def spy(argv, *a, **kw):
            seen.append(list(argv))
            return real(argv, *a, **kw)
        before = set(os.listdir(tempfile.gettempdir()))
        with mock.patch.object(stats.subprocess, "run", side_effect=spy):
            wrapped, data, mac = stats.encrypt_for(self.pem(), b"{}", "2026-W49")
            stats.decrypt_with(self.key(), {"v": 2, "week": "2026-W49", "wrapped_key": wrapped,
                                            "data": data, "mac": mac})
        flat = " ".join(" ".join(a) for a in seen)
        self.assertNotIn("pass:", flat)
        self.assertNotIn("file:", flat)
        self.assertIn("fd:", flat)
        self.assertEqual({n for n in set(os.listdir(tempfile.gettempdir())) - before
                          if n.startswith(("harness-report-", "harness-admin-"))}, set())

    def test_v1_and_malformed_envelopes_are_refused(self):
        v1 = base64.b64encode(json.dumps({"v": 1, "from": "x", "week": "2026-W49",
                                          "wrapped_key": "AA==", "data": "AA=="}).encode()).decode()
        self.assertIsNone(stats.parse_envelope(v1))
        good = stats.make_envelope("2026-W49", "AA==", "AA==", "0" * 64)
        self.assertEqual(stats.parse_envelope(stats.comment_body(good))["v"], 2)
        self.assertNotIn("from", stats.parse_envelope(good))
        extra = base64.b64encode(json.dumps({"v": 2, "week": "2026-W49", "wrapped_key": "AA==",
                                             "data": "AA==", "mac": "0" * 64,
                                             "from": "x"}).encode()).decode()
        self.assertIsNone(stats.parse_envelope(extra))
        self.assertIsNone(stats.parse_envelope("x" * 70000))

    @unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
    def test_keygen_with_passphrase_round_trips_and_never_prints_it(self):
        d = os.path.join(self.tmp, "admin2")
        os.environ["HARNESS_ADMIN_KEY_PASSPHRASE"] = "correct horse battery"
        r = self.tool("harness-stats-admin", "--dir", d, "keygen", "--bits", "2048", "--passphrase")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("correct horse", r.stdout + r.stderr)
        with open(os.path.join(d, "stats-admin.key")) as fh:
            self.assertIn("ENCRYPTED PRIVATE KEY", fh.read())
        with open(os.path.join(d, "stats-admin.pub"), "rb") as fh:
            pem = fh.read()
        wrapped, data, mac = stats.encrypt_for(pem, b"{}", "2026-W49")
        key = stats.unlock_private_key(os.path.join(d, "stats-admin.key"), "correct horse battery")
        self.assertEqual(stats.decrypt_with(key, {"v": 2, "week": "2026-W49", "wrapped_key":
                                                  wrapped, "data": data, "mac": mac}), b"{}")
        with self.assertRaises(RuntimeError):
            stats.unlock_private_key(os.path.join(d, "stats-admin.key"), None)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class PinningTests(Base):
    """H1: the admin key is pinned by fingerprint; overrides only in test mode; consent names
    the key and the repo."""

    def seed(self):
        stats.record("ticket_event", event="done", mode="standard")

    def test_key_status_ok_unpinned_mismatch_missing(self):
        self.assertEqual(stats.key_status()[0], "ok")
        os.environ["HARNESS_STATS_KEY_FINGERPRINT"] = "0" * 64
        self.assertEqual(stats.key_status()[0], "mismatch")
        os.environ["HARNESS_STATS_KEY_FINGERPRINT"] = "not-hex"
        self.assertEqual(stats.key_status()[0], "mismatch")
        with open(os.path.join(self.keys, "stats-admin.pub"), "rb") as fh:
            os.environ["HARNESS_STATS_KEY_FINGERPRINT"] = stats.pubkey_fingerprint(fh.read())
        self.assertEqual(stats.key_status()[0], "ok")
        del os.environ["HARNESS_STATS_KEY_FINGERPRINT"]
        os.remove(os.path.join(self.keys, "stats-admin.fingerprint"))
        self.assertEqual(stats.key_status()[0], "unpinned")
        os.remove(os.path.join(self.keys, "stats-admin.pub"))
        self.assertEqual(stats.key_status()[0], "missing")

    def test_mismatched_key_refuses_to_send(self):
        self.seed()
        self.consent()
        with open(os.path.join(self.keys, "stats-admin.fingerprint"), "w") as fh:
            fh.write("ab" * 32 + "\n")
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not match its pinned fingerprint", r.stderr)
        self.assertEqual(self.posts(), [])

    def test_overrides_ignored_outside_test_mode(self):
        fake_pub = os.path.join(self.tmp, "evil.pub")
        os.environ.update({"HARNESS_STATS_PUBKEY": fake_pub, "HARNESS_REPORTS_ISSUE": "99"})
        self.assertEqual(stats.pubkey_path(), fake_pub)
        self.assertEqual(stats.report_issue_number(), 99)
        self.assertEqual(stats.upstream_repo(), "test-owner/test-repo")
        for off in ({"HARNESS_TEST_MODE": "0"}, {}):
            with mock.patch.dict(os.environ, off):
                if not off:
                    patch = mock.patch.object(stats, "stats_dir",
                                              return_value=os.path.join(os.sep, "srv", "data"))
                else:
                    patch = contextlib.nullcontext()
                with patch:
                    self.assertFalse(stats.test_mode())
                    plugin_keys = os.path.join(hookio.PLUGIN_ROOT, "keys")
                    self.assertEqual(stats.pubkey_path(),
                                     os.path.join(plugin_keys, "stats-admin.pub"))
                    self.assertEqual(stats.keys_dir(), plugin_keys)
                    self.assertNotEqual(stats.report_issue_number(), 99)
                    self.assertNotEqual(stats.upstream_repo(), "test-owner/test-repo")

    def test_pubkey_override_must_be_under_a_temp_root(self):
        os.environ["HARNESS_STATS_PUBKEY"] = os.path.join(os.sep, "etc", "x.pub")
        self.assertNotEqual(stats.pubkey_path(), os.environ["HARNESS_STATS_PUBKEY"])

    def test_repo_validation(self):
        for good in ("owner/repo", "a-b/c.d_e", "Some-Org/some.repo"):
            self.assertTrue(stats.valid_repo(good), good)
        for bad in ("owner/..", "../repo", "owner/.", "a/b/c", "owner/re..po", "-x/y", "o w/r",
                    "", None):
            self.assertFalse(stats.valid_repo(bad), bad)

    def test_consent_records_key_and_repo_and_goes_stale(self):
        mod = load_report_module()
        self.consent()
        with open(os.path.join(self.data, "stats", "consent.json")) as fh:
            c = json.load(fh)
        self.assertEqual(c["repo"], "test-owner/test-repo")
        self.assertEqual(c["key_fingerprint"], stats.expected_fingerprint()[0])
        self.assertEqual(mod.consent_state(), "yes")
        with open(os.path.join(self.keys, "stats-admin.fingerprint"), "w") as fh:
            fh.write("cd" * 32 + "\n")
        self.assertEqual(mod.consent_state(), "stale")
        self.assertEqual(mod.consent_state(for_send=False), "yes")
        shutil.copy(os.path.join(self.admin, "stats-admin.fingerprint"), self.keys)
        self.assertEqual(mod.consent_state(), "yes")
        os.environ["HARNESS_UPSTREAM_REPO"] = "other-owner/other-repo"
        self.assertEqual(mod.consent_state(), "stale")
        self.seed()
        r = self.tool("harness-report", "send")
        self.assertIn("agree again", r.stderr)
        self.assertIn("run it in a terminal (VS Code: Ctrl+` opens one): H=$(ls -d", r.stderr)
        self.assertEqual(self.posts(), [])

    def test_consent_without_key_goes_stale_when_the_key_arrives(self):
        mod = load_report_module()
        moved = os.path.join(self.tmp, "fp.saved")
        shutil.move(os.path.join(self.keys, "stats-admin.fingerprint"), moved)
        self.consent()
        self.assertEqual(mod.consent_state(), "yes")
        shutil.move(moved, os.path.join(self.keys, "stats-admin.fingerprint"))
        self.assertEqual(mod.consent_state(), "stale")


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class ConsentTtyTests(Base):
    """M8: consent --yes needs a TTY; Claude's Bash tool has none."""

    def test_consent_yes_refused_without_tty(self):
        env = dict(os.environ)
        env.pop("HARNESS_TEST_MODE")
        r = self.tool("harness-report", "consent", "--yes", env=env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("interactive terminal", r.stderr)
        self.assertIn('H=$(ls -d ~/.claude/plugins/cache/provetick-marketplace/harness/*/ | sort -V | '
                      'tail -1); "${H}bin/harness-report" consent --yes', r.stderr)
        self.assertIn("run it in a terminal (VS Code: Ctrl+` opens one)", r.stderr)
        self.assertIn("in the terminal version of Claude Code you can also type "
                      "`! harness-report consent --yes` at the prompt", r.stderr)
        r = self.tool("harness-report", "consent", env=env)
        self.assertIn('"${H}bin/harness-report" consent --yes', r.stdout)
        r = self.tool("harness-report", "problems", env=env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("run it in a terminal (VS Code: Ctrl+` opens one): H=$(ls -d", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))

    def test_test_mode_env_alone_does_not_bypass_tty(self):
        mod = load_report_module()
        stdin = mock.Mock()
        stdin.isatty.return_value = False
        with mock.patch.object(stats, "_under_temp", return_value=False), \
                mock.patch.object(mod.sys, "stdin", stdin), \
                contextlib.redirect_stdout(io_mod.StringIO()), \
                contextlib.redirect_stderr(io_mod.StringIO()) as err:
            self.assertEqual(os.environ["HARNESS_TEST_MODE"], "1")
            self.assertFalse(stats.test_mode())
            self.assertEqual(mod.main(["consent", "--yes"]), 1)
        self.assertIn("interactive terminal", err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))

    def test_consent_needs_the_code_typed_back(self):
        for answer in ("", "ZZZZ", "{code}x"):
            env = dict(os.environ, HARNESS_TEST_CONSENT_ANSWER=answer)
            r = self.tool("harness-report", "consent", "--yes", env=env)
            self.assertEqual(r.returncode, 1, answer)
            self.assertIn("code was not typed back", r.stderr)
            self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))
        env = dict(os.environ)
        env.pop("HARNESS_TEST_CONSENT_ANSWER")
        self.assertEqual(self.tool("harness-report", "consent", "--yes", env=env).returncode, 1)
        r = self.tool("harness-report", "consent", "--yes", env=dict(os.environ, HARNESS_TEST_CONSENT_ANSWER=" {code}\n"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.data, "stats", "consent.json")))

    def test_code_is_random_readable_and_read_from_the_tty(self):
        mod = load_report_module()
        codes = {mod.consent_code() for _ in range(50)}
        self.assertGreater(len(codes), 40)
        for c in codes:
            self.assertRegex(c, r"^[A-HJKMNP-Z2-9]{4}$")
        # outside test mode the code goes to /dev/tty and the answer comes from it (never stdout)
        written = []

        class FakeTty(io_mod.StringIO):
            def write(self, text):
                written.append(text)
                return len(text)

        for typed, ok in (("abcd\n", True), ("ABCE\n", False), ("", False)):
            written.clear()
            with mock.patch.object(stats, "test_mode", return_value=False), \
                    mock.patch("builtins.open", return_value=FakeTty(typed)) as opener, \
                    contextlib.redirect_stdout(io_mod.StringIO()) as out:
                self.assertEqual(mod.confirm_code("ABCD"), ok, typed)
            self.assertEqual(opener.call_args[0][0], "/dev/tty")
            self.assertIn("ABCD", "".join(written))
            self.assertEqual(out.getvalue(), "")
        with mock.patch.object(stats, "test_mode", return_value=False), \
                mock.patch("builtins.open", side_effect=OSError("no tty")), \
                contextlib.redirect_stderr(io_mod.StringIO()) as err:
            self.assertFalse(mod.confirm_code("ABCD"))
        self.assertIn("cannot open your terminal", err.getvalue())

    def test_confirm_code_works_where_a_read_write_tty_handle_fails(self):
        # Linux: open("/dev/tty", "r+") raises io.UnsupportedOperation (not seekable); reported from
        # a real Linux setup. The prompt must use separate read and write handles.
        mod = load_report_module()
        written = []

        class Out(io_mod.StringIO):
            def write(self, text):
                written.append(text)
                return len(text)

        def fake_open(path, mode="r", *a, **k):
            self.assertEqual(path, "/dev/tty")
            if "+" in mode:
                raise io_mod.UnsupportedOperation("File or stream is not seekable.")
            return io_mod.StringIO("abcd\n") if mode.startswith("r") else Out()

        with mock.patch.object(stats, "test_mode", return_value=False), \
                mock.patch("builtins.open", side_effect=fake_open):
            self.assertTrue(mod.confirm_code("ABCD"))
        self.assertIn("ABCD", "".join(written))

    def test_help_is_honest_about_the_lock(self):
        r = self.tool("harness-report", "consent", "--help")
        text = " ".join(r.stdout.split())
        self.assertIn("Claude is instructed never to give consent; it is not a hard lock (a program can fake a terminal)",
                      text)
        r = self.tool("harness-report", "--help")
        self.assertIn("it is not a hard lock (a program can fake a terminal)", " ".join(r.stdout.split()))

    def test_revoke_needs_no_tty(self):
        self.consent()
        env = dict(os.environ)
        env.pop("HARNESS_TEST_MODE")
        r = self.tool("harness-report", "consent", "--revoke", env=env)
        self.assertEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class RoundTripTests(Base):
    def seed(self):
        stats.record("ticket_event", event="done", mode="standard")
        stats.record("verify_run", tier="app", result="PASSED", seconds=30)
        stats.record("hook_decision", hook="guard-bash", rule="merge-main", decision="ask")
        stats.record("session_cost", usd=4.25, session=stats.short_hash("s"))

    @unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
    def test_keygen_private_key_mode_and_no_overwrite(self):
        priv = os.path.join(self.admin, "stats-admin.key")
        self.assertEqual(stat.S_IMODE(os.stat(priv).st_mode), 0o600)
        self.assertIn("plugins/harness/keys/stats-admin.pub", self.keygen_out)
        self.assertIn("keys/stats-admin.fingerprint", self.keygen_out)
        r = self.tool("harness-stats-admin", "keygen", "--bits", "2048")
        self.assertEqual(r.returncode, 1)

    def test_send_without_consent_stays_local(self):
        self.seed()
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no consent", r.stderr)
        self.assertEqual(self.gh_calls(), [])
        json.loads(r.stdout)

    def test_send_without_public_key_stays_local(self):
        self.seed()
        self.consent()
        os.environ["HARNESS_STATS_PUBKEY"] = os.path.join(self.tmp, "missing.pub")
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 1)
        self.assertIn(stats.STATS_OFF, r.stderr)   # no key: stats are off, said plainly
        self.assertEqual(self.gh_calls(), [])

    def test_send_without_pinned_issue_stays_local(self):
        self.seed()
        self.consent()
        os.remove(os.path.join(self.keys, "report-issue.txt"))
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 1)
        self.assertIn("no pinned report issue", r.stderr)
        self.assertEqual(self.gh_calls(), [])

    @unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
    def test_full_round_trip(self):
        self.seed()
        time.sleep(1.1)  # a window ends at a whole second: keep the seed off the dry run's edge
        r = self.tool("harness-report", "consent")
        self.assertIn("Never sent", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))
        self.consent()
        dry = self.tool("harness-report", "send", "--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        expected = json.loads(dry.stdout)
        self.assertEqual(self.gh_calls(), [])
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.gh_calls()
        self.assertFalse([c for c in calls if c[:2] in (["api", "user"], ["issue", "list"])])
        post = [c for c in calls if c[:2] == ["issue", "comment"]][0]
        self.assertEqual(post[2], "7")
        self.assertIn("test-owner/test-repo", post)
        self.assertEqual(post[post.index("--body-file") + 1], "-")
        with open(os.path.join(self.ghdir, "comments.jsonl")) as fh:
            body = json.loads(fh.readline())["body"]
        self.assertTrue(body.startswith(stats.BODY_MARKER))
        for plain in ("my-proj", "merge-main", "guard-bash", "4.25", "tester"):
            self.assertNotIn(plain, body)
        env = stats.parse_envelope(body)
        self.assertEqual(set(env), {"v", "week", "wrapped_key", "data", "mac"})
        self.assertRegex(env["week"], r"^\d{4}-W\d{2}$")
        self.assertTrue(os.path.exists(os.path.join(self.data, "stats", "report-state.json")))

        r = self.tool("harness-stats-admin", "fetch", "--authors", "tester")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("fetched 1 new report", r.stdout)
        r = self.tool("harness-stats-admin", "decrypt")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("decrypted 1 report", r.stdout)
        self.assertNotIn("merge-main", r.stdout)
        dec_dir = os.path.join(self.admin, "decrypted")
        with open(os.path.join(dec_dir, os.listdir(dec_dir)[0])) as fh:
            rec = json.load(fh)
        sent, want = dict(rec["data"]), stats.sanitize_report(expected)
        for key in ("since", "until"):          # each run's window ends at its own "now"
            sent.pop(key)
            want.pop(key)
        self.assertEqual(sent, want)
        self.assertEqual(rec["data"]["metrics"]["hard_stops"]["by_rule"][0]["rule"], "merge-main")
        self.assertEqual(rec["author"], "tester")
        self.assertNotIn("from", rec)
        out = os.path.join(self.tmp, "dash", "index.html")
        r = self.tool("harness-stats-admin", "dashboard", "--out", out, "--authors", "tester")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as fh:
            page = fh.read()
        self.assertIn("tester", page)
        self.assertIn("my-proj", page)
        self.assertNotIn("http:", page)
        self.assertNotIn("signed as other", page)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
@unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
class AdminFetchTests(Base):
    """H2 / M6: authors allowlist, pinned issue, bounded pages, size cap, .bad markers."""

    def post_report(self, user="tester"):
        stats.record("ticket_event", event="done", mode="lean")
        os.environ["FAKE_GH_USER"] = user
        self.consent()
        mod = load_report_module()
        mod._write_json("report-state.json", {})
        r = self.tool("harness-report", "send")
        self.assertEqual(r.returncode, 0, r.stderr)

    def add_comment(self, cid, user, body):
        with open(os.path.join(self.ghdir, "comments.jsonl"), "a") as fh:
            fh.write(json.dumps({"id": cid, "user": {"login": user},
                                 "created_at": "2026-12-01T00:00:00Z", "body": body}) + "\n")

    def test_only_allowed_authors_are_kept(self):
        self.post_report("tester")
        self.post_report("mallory")
        with open(os.path.join(self.keys, "authors.txt"), "w") as fh:
            fh.write("# admin-managed\ntester\n")
        r = self.tool("harness-stats-admin", "fetch")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("fetched 1 new report", r.stdout)
        self.assertIn("2 from authors not allowed", r.stdout)  # mallory + a plain comment
        r = self.tool("harness-stats-admin", "fetch", "--authors", "mallory")
        self.assertIn("fetched 1 new report", r.stdout)

    def test_no_allowlist_warns_and_keeps_all(self):
        self.post_report("tester")
        self.post_report("mallory")
        r = self.tool("harness-stats-admin", "fetch")
        self.assertIn("warning: no author allowlist", r.stderr)
        self.assertIn("fetched 2 new report", r.stdout)

    def test_issue_comes_only_from_the_pin(self):
        os.remove(os.path.join(self.keys, "report-issue.txt"))
        r = self.tool("harness-stats-admin", "fetch")
        self.assertEqual(r.returncode, 1)
        self.assertIn("keys/report-issue.txt", r.stderr)
        self.assertEqual(self.gh_calls(), [])

    def test_pages_are_bounded(self):
        os.environ["FAKE_GH_FULL_PAGES"] = "1"
        r = self.tool("harness-stats-admin", "fetch", "--max-pages", "3", "--authors", "x")
        self.assertEqual(r.returncode, 0, r.stderr)
        pages = [c for c in self.gh_calls() if c[0] == "api"]
        self.assertEqual(len(pages), 3)
        self.assertFalse([c for c in pages if "--paginate" in c])

    def test_oversized_and_undecryptable_comments(self):
        self.add_comment(50, "tester", stats.BODY_MARKER + "\n" + "A" * 70000)
        junk = stats.make_envelope("2026-W49", "AA==", "AA==", "0" * 64)
        self.add_comment(51, "tester", stats.comment_body(junk))
        r = self.tool("harness-stats-admin", "fetch", "--authors", "tester")
        self.assertIn("1 oversized", r.stdout)
        self.assertIn("fetched 1 new report", r.stdout)
        r = self.tool("harness-stats-admin", "decrypt")
        self.assertIn("1 could not be decrypted", r.stdout)
        self.assertTrue(os.path.exists(os.path.join(self.admin, "envelopes", "51.bad")))
        r = self.tool("harness-stats-admin", "decrypt")
        self.assertIn("decrypted 0 report(s); 0 could not", r.stdout)
        os.remove(os.path.join(self.admin, "envelopes", "51.json"))
        r = self.tool("harness-stats-admin", "fetch", "--authors", "tester")
        self.assertIn("fetched 0 new report", r.stdout)


class SanitizeTests(Base):
    def test_numbers_are_clamped_and_names_validated(self):
        data = {"v": 2, "since": "2026-12-01T00:00:00Z", "until": "nope", "events": float("nan"),
                "kinds": {"hook_decision": 1e12, "evil kind": 3},
                "metrics": {
                    "agents_per_ticket": {"agents": -5, "tickets_done": float("inf"),
                                          "per_ticket": True, "by_type": {"worker": 2,
                                                                          "<b>x</b>": 1}},
                    "hard_stops": {"total": "9", "by_rule": [
                        {"hook": "guard-bash", "rule": "merge-main", "decision": "ask",
                         "count": 2},
                        {"hook": "<script>", "rule": "x", "decision": "ask", "count": 1},
                        "junk"]},
                    "hook_crashes": {"by_error": {"guard-files KeyError": 1, "a b c": 2}},
                    "unknown_metric": {"x": 1}},
                "projects": {"alpha": {"events": 3, "usd": 1e15}, "sk_live_abc": {"events": 1},
                             "x" * 40: {"events": 1}},
                "extra": "dropped"}
        s = stats.sanitize_report(data)
        self.assertNotIn("events", s)
        self.assertNotIn("until", s)
        self.assertNotIn("extra", s)
        self.assertEqual(s["kinds"], {"hook_decision": 1e9})
        a = s["metrics"]["agents_per_ticket"]
        self.assertEqual(a, {"agents": 0.0, "by_type": {"worker": 2.0}})
        self.assertEqual(s["metrics"]["hard_stops"],
                         {"by_rule": [{"hook": "guard-bash", "rule": "merge-main",
                                       "decision": "ask", "count": 2.0}]})
        self.assertEqual(s["metrics"]["hook_crashes"]["by_error"], {"guard-files KeyError": 1.0})
        self.assertNotIn("unknown_metric", s["metrics"])
        self.assertEqual(s["projects"], {"alpha": {"events": 3.0, "usd": 1e9}})
        with self.assertRaises(ValueError):
            stats.sanitize_report(["not", "a", "report"])
        many = {"metrics": {}, "projects": {"p%d" % i: {"events": 1} for i in range(500)}}
        self.assertEqual(len(stats.sanitize_report(many)["projects"]), stats.MAX_KEYS)


class ProblemsTests(Base):
    def setUp(self):
        super().setUp()
        now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
        with open(os.path.join(self.data, "errors.jsonl"), "w") as fh:
            for _ in range(2):
                fh.write(json.dumps({"at": ts(now), "component": "guard-files", "error": "KeyError",
                                     "where": "guard-files.py:12"}) + "\n")
            fh.write(json.dumps({"at": ts(now), "component": USERS_X + "/evil", "error": "KeyError",
                                 "where": "a.py:1"}) + "\n")
            fh.write(json.dumps({"at": ts(now), "component": "stats", "error": "KeyError",
                                 "where": HOME_X + "/secret.py:3"}) + "\n")
        for _ in range(3):
            stats.record("hook_decision", hook="guard-bash", rule="merge-main", decision="ask")
        stats.record("hook_decision", hook="guard-bash", rule="rare", decision="deny")
        self.crash_fp = stats.hashlib.sha256(
            b"guard-files|KeyError|guard-files.py:12").hexdigest()[:12]
        self.rule_fp = stats.hashlib.sha256(b"guard-bash|ask|merge-main").hexdigest()[:12]

    def test_dry_run_is_crashes_only_by_default(self):
        r = self.tool("harness-report", "problems", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.crash_fp, r.stdout)
        self.assertNotIn(self.rule_fp, r.stdout)
        self.assertNotIn("evil", r.stdout)
        self.assertEqual(self.gh_calls(), [])
        r = self.tool("harness-report", "problems", "--dry-run", "--include-rules")
        self.assertIn(self.rule_fp, r.stdout)
        self.assertNotIn("rare", r.stdout)

    def test_existing_fingerprint_gets_plus_one_rules_only_when_asked(self):
        self.consent()
        with open(os.path.join(self.ghdir, "known_fps"), "w") as fh:
            fh.write(self.crash_fp)
        r = self.tool("harness-report", "problems")
        self.assertEqual(r.returncode, 0, r.stderr)
        plus = [c for c in self.gh_calls() if c[:2] == ["issue", "comment"]]
        create = [c for c in self.gh_calls() if c[:2] == ["issue", "create"]]
        self.assertEqual(len(plus), 1)
        self.assertEqual(plus[0][2], "3")
        self.assertRegex(plus[0][plus[0].index("--body") + 1], r"^\+1 seen again \(version [^)]+\)$")
        self.assertEqual(len(create), 1)          # the stats crash; the bad component is skipped
        bodies = [b["body"] for b in self.gh_bodies() if b["args"][:2] == ["issue", "create"]]
        self.assertIn("where: `unknown`", bodies[0])
        flat = json.dumps(self.gh_calls()) + json.dumps(self.gh_bodies())
        for private in ("tester", self.tmp, "my proj", "my-proj", "merge-main", "/home", "evil"):
            self.assertNotIn(private, flat)
        os.remove(os.path.join(self.data, "stats", "problems-state.json"))
        n = len(self.gh_calls())
        r = self.tool("harness-report", "problems", "--include-rules")
        self.assertEqual(r.returncode, 0, r.stderr)
        create = [c for c in self.gh_calls()[n:] if c[:2] == ["issue", "create"]]
        titles = [c[c.index("--title") + 1] for c in create]
        self.assertIn("harness: guard-bash/merge-main fires-often-ask", titles)
        n = len(self.gh_calls())
        self.tool("harness-report", "problems")
        self.assertFalse([c for c in self.gh_calls()[n:]
                          if c[:2] in (["issue", "comment"], ["issue", "create"])])

    def test_no_consent_no_post(self):
        r = self.tool("harness-report", "problems")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.gh_calls(), [])


@unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores folder permissions")
class RevokeTests(Base):
    """`consent --revoke` must not claim a withdrawal it could not make (a sandbox or permissions
    that deny the plugin data folder), and nothing may be sent while that consent file remains."""

    def given(self):
        self.consent()
        self.assertEqual(self.mod_state(), "yes")

    def mod_state(self):
        mod = load_report_module("harness_report_revoke_%d" % len(self.gh_calls()))
        return mod.consent_state(for_send=False)

    def locked(self, file_too=False):
        folder = os.path.join(self.data, "stats")
        path = os.path.join(folder, "consent.json")
        if file_too:
            os.chmod(path, 0o400)
        os.chmod(folder, 0o500)
        def unlock():
            for p, mode in ((folder, 0o700), (path, 0o600)):
                if os.path.exists(p):
                    os.chmod(p, mode)
        self.addCleanup(unlock)
        return folder, path

    def test_revoke_that_cannot_delete_or_overwrite_is_not_reported_as_done(self):
        self.given()
        folder, path = self.locked(file_too=True)
        r = self.tool("harness-report", "consent", "--revoke")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertNotIn("Consent withdrawn", r.stdout + r.stderr)
        self.assertIn("NOT withdrawn", r.stderr)
        self.assertIn(folder, r.stderr)
        self.assertIn("sandbox", r.stderr)
        self.assertTrue(os.path.exists(path))
        # the marker in the project's .harness/ stops every send from here
        self.assertTrue(os.path.exists(os.path.join(self.root, ".harness", "consent-revoked")))
        self.assertEqual(self.mod_state(), "no")
        for cmd in (["send"], ["problems"]):
            self.tool("harness-report", *cmd)
        self.assertEqual(self.posts(), [])

    def test_revoke_in_a_read_only_folder_overwrites_the_file(self):
        self.given()
        folder, path = self.locked()
        r = self.tool("harness-report", "consent", "--revoke")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Consent withdrawn", r.stdout)
        with open(path) as fh:
            self.assertNotIn("consented_at", json.load(fh))
        self.assertEqual(self.mod_state(), "no")

    def test_auto_finishes_a_pending_revoke_and_consent_again_clears_it(self):
        self.given()
        folder, path = self.locked(file_too=True)
        self.tool("harness-report", "consent", "--revoke")
        os.chmod(folder, 0o700)
        os.chmod(path, 0o600)
        self.tool("harness-report", "auto", "--run")
        self.assertFalse(os.path.exists(path))
        self.assertFalse(os.path.exists(os.path.join(self.root, ".harness", "consent-revoked")))
        self.assertEqual(self.posts(), [])
        self.given()   # consent given again works

    def test_consent_with_an_undeletable_marker_does_not_crash(self):
        # review: a pending-withdrawal marker the sandbox will not let us delete
        hdir = os.path.join(self.root, ".harness")
        os.makedirs(hdir, exist_ok=True)
        with open(os.path.join(hdir, "consent-revoked"), "w") as fh:
            fh.write("pending\n")
        os.chmod(hdir, 0o500)
        self.addCleanup(os.chmod, hdir, 0o700)
        r = self.tool("harness-report", "consent", "--yes")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertNotIn("Traceback", r.stderr)
        self.assertNotIn("failed (", r.stderr)
        self.assertIn("consent not recorded", r.stderr)
        self.assertIn(os.path.join(hdir, "consent-revoked"), r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))

    def test_normal_revoke_still_works(self):
        self.given()
        r = self.tool("harness-report", "consent", "--revoke")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Consent withdrawn", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.data, "stats", "consent.json")))
        r = self.tool("harness-report", "consent", "--revoke")   # nothing to withdraw: still fine
        self.assertEqual(r.returncode, 0, r.stderr)


class IssueTests(Base):
    def draft(self, body, title="Guard blocks a plain git status"):
        path = os.path.join(self.tmp, "draft.md")
        with open(path, "w") as fh:
            fh.write(body)
        return ["issue", "--title", title, "--body-file", path]

    def test_sandbox_gh_failure_is_named(self):
        # Issue 26: a bare "gh failed" (or re-login advice) hid the macOS sandbox's certificate block
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        env["FAKE_GH_STDERR"] = "tls: failed to verify certificate: x509: OSStatus -26276"
        r = self.tool("harness-report", *self.draft("Steps: run it.\n"), "--yes", env=env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("gh failed", r.stderr)
        self.assertEqual(r.stderr.count("sandbox blocks"), 1, r.stderr)
        self.assertIn("sandbox blocks gh's certificate check", r.stderr)
        self.assertIn("sandbox.excludedCommands", r.stderr)
        self.assertNotIn("token is invalid", r.stderr)

    def test_sandbox_falls_back_to_the_rest_api_and_never_shows_the_token(self):
        # Owner decision for issue 26: gh blocked by the sandbox -> the REST API with the token from
        # `gh auth token`; the reason is printed once; the token is never printed, logged or in argv
        canary = "gho_" + "Zq8Lm2Rt5Vx9Kp3Wn7Bc4Hd6Jf1Gs0Yt3Ua"
        path = os.path.join(self.tmp, "fakebin", "curl")
        with open(path, "w") as fh:
            fh.write(FAKE_CURL)
        os.chmod(path, 0o755)
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        env.update(FAKE_GH_STDERR="tls: failed to verify certificate: x509: OSStatus -26276",
                   FAKE_GH_TOKEN=canary)
        r = self.tool("harness-report", *self.draft("Steps: run it.\n"), "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("new issue", r.stdout)
        self.assertEqual(r.stderr.count("sandbox blocks gh's certificate check"), 1, r.stderr)
        self.assertIn("REST API was used", r.stderr)
        with open(os.path.join(self.ghdir, "curl.jsonl")) as fh:
            curls = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertEqual(len(curls), 2)                       # the search, then the new issue
        self.assertIn('"Authorization: Bearer %s"' % canary, curls[1]["config"])
        self.assertIn("label%3A%22harness-bug%22", curls[0]["config"])
        created = json.loads(re.search(r'^data-raw = "(.*)"$', curls[1]["config"], re.M).group(1)
                             .replace('\\"', '"').replace("\\\\", "\\"))
        self.assertEqual(created["labels"], ["harness-bug"])
        self.assertIn("Steps: run it.", created["body"])
        self.assertNotIn(canary, r.stdout + r.stderr)
        for c in curls:
            self.assertNotIn(canary, " ".join(c["argv"]))
        for d, _, files in os.walk(self.data):
            for name in files:
                with open(os.path.join(d, name), errors="replace") as fh:
                    self.assertNotIn(canary, fh.read(), name)
        with open(os.path.join(self.data, "stats", "issue-map.json")) as fh:
            self.assertIn(42, json.load(fh).values())

    def test_real_invalid_token_is_not_the_sandbox_and_has_no_rest_fallback(self):
        # review of issue 26: a dead token (gh can still read it) must not switch to the REST API
        path = os.path.join(self.tmp, "fakebin", "curl")
        with open(path, "w") as fh:
            fh.write(FAKE_CURL)
        os.chmod(path, 0o755)
        env = {k: v for k, v in os.environ.items() if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        env.update(FAKE_GH_STDERR="X Failed to log in (default)\n- The token in default is invalid.",
                   FAKE_GH_TOKEN="gho_" + "Dd4" * 12)
        r = self.tool("harness-report", *self.draft("Steps: run it.\n"), "--yes", env=env)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("sandbox", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.ghdir, "curl.jsonl")))

    def test_no_rest_retry_after_a_timeout_or_other_failure(self):
        # review of issue 26: the fallback must not be sticky; a timed-out post may have landed
        stats._GH_SANDBOX[0] = None
        self.addCleanup(stats._GH_SANDBOX.__setitem__, 0, None)
        answers = [(1, "", "x509: OSStatus -26276"), (None, "", "timeout"), (1, "", "HTTP 502")]
        with mock.patch.object(stats.hookio, "run", side_effect=lambda *a, **k: answers.pop(0)), \
                mock.patch.object(stats.ghrest, "call", return_value=(0, "https://example.invalid/1", "")) as rest:
            self.assertEqual(stats.gh(["issue", "create", "--repo", "o/r", "--title", "t", "--body-file", "-"],
                                      stdin_text="b")[0], 0)
            self.assertEqual(stats.gh(["issue", "comment", "1", "--repo", "o/r", "--body", "x"])[0], None)
            self.assertEqual(stats.gh(["issue", "comment", "1", "--repo", "o/r", "--body", "x"])[0], 1)
        self.assertEqual(rest.call_count, 1)
        self.assertIn("certificate check", stats.gh_sandbox_hint())

    def test_other_gh_failure_has_no_sandbox_hint(self):
        env = dict(os.environ, FAKE_GH_STDERR="HTTP 502: Bad Gateway")
        r = self.tool("harness-report", *self.draft("Steps: run it.\n"), "--yes", env=env)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("sandbox", r.stderr)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores folder permissions")
    def test_denied_write_names_the_folder_and_the_sandbox_exclusion(self):
        # Issue 26: the sandbox denies writes to the plugin data folder; the message said only
        # "failed (PermissionError, logged)". 0.3.1: the issue is filed before the map write, so a
        # denied write is a warning and the run reports the issue filed (exit 0), not a failure.
        folder = os.path.join(self.data, "stats")
        os.makedirs(folder, exist_ok=True)
        env = dict(os.environ, FAKE_GH_CREATE_URL="https://github.com/test-owner/test-repo/issues/42")
        os.chmod(folder, 0o500)
        try:   # the new issue's number is written to issue-map.json in the stats folder
            r = self.tool("harness-report", *self.draft("Steps: run it.\n"), "--yes", env=env)
        finally:
            os.chmod(folder, 0o700)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("new issue", r.stdout)
        self.assertIn("warning: issue #42 is filed", r.stderr)
        self.assertNotIn("logged)", r.stderr)
        self.assertIn("cannot write to the plugin data folder %s" % self.data, r.stderr)
        self.assertIn("PermissionError", r.stderr)
        self.assertIn("sandbox.filesystem.allowWrite", r.stderr)

    def test_dry_run_by_default_scrubs_paths_and_emails(self):
        home = os.path.join(os.sep, "Users", "someone", "code", "app", "x.py")
        r = self.tool("harness-report", *self.draft(
            "Ran it in %s and ~/work/thing, mail dev@corp.invalid, see /opt/tool/bin/run.\n"
            "Expected: allowed. Link https://docs.invalid/a/b stays." % home))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("DRAFT", r.stdout)
        for gone in ("someone", "~/work", "dev@corp", "/opt/tool"):
            self.assertNotIn(gone, r.stdout)
        self.assertIn("<path>", r.stdout)
        self.assertIn("<email>", r.stdout)
        self.assertIn("https://docs.invalid/a/b", r.stdout)
        self.assertIn("removed:", r.stdout)
        self.assertEqual(self.gh_calls(), [])

    def test_secret_in_the_draft_refuses_without_echoing_it(self):
        secret = "ghp_" + "Ab1" * 12
        r = self.tool("harness-report", *self.draft("token is %s\n" % secret), "--yes")
        self.assertEqual(r.returncode, 1)
        self.assertIn("github-token", r.stderr)
        self.assertNotIn(secret, r.stdout + r.stderr)
        self.assertEqual(self.gh_calls(), [])

    def test_allow_marker_does_not_skip_the_scan(self):
        secret = "ghp_" + "Cd2" * 12
        marker = "secret-scan" + ": allow"
        r = self.tool("harness-report", *self.draft("token %s  # %s\n" % (secret, marker),
                                                    title="Leak " + marker), "--yes")
        self.assertEqual(r.returncode, 1)
        self.assertIn("github-token", r.stderr)
        self.assertNotIn(secret, r.stdout + r.stderr)
        self.assertEqual(self.gh_calls(), [])
        r = self.tool("harness-report", *self.draft("plain words  # %s\n" % marker))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(marker, r.stdout)

    def test_private_blocks_are_removed_and_an_unclosed_tag_refuses(self):
        secret = "ghp_" + "Pv5" * 12
        r = self.tool("harness-report", *self.draft(
            "Guard asks.\n<private>client Foo, token %s</private>\nExpected: allowed.\n" % secret))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("client Foo", r.stdout)
        self.assertNotIn(secret, r.stdout + r.stderr)
        self.assertIn("1 <private> block(s)", r.stdout)
        r = self.tool("harness-report", *self.draft("Guard asks.\n<private>client Foo\n"), "--yes")
        self.assertEqual(r.returncode, 1)
        self.assertIn("unclosed <private> tag", r.stderr)
        self.assertNotIn("client Foo", r.stdout + r.stderr)
        self.assertEqual(self.gh_calls(), [])

    def test_personal_data_scrub_does_not_replace_refuses_with_type_and_line(self):
        phone = "+44 20 7946 0958"
        r = self.tool("harness-report", *self.draft("Guard asks.\nCall me on %s.\n" % phone), "--yes")
        self.assertEqual(r.returncode, 1)
        self.assertIn("body line 4: phone", r.stderr)      # body line 1 is "## What happened"
        self.assertNotIn(phone, r.stdout + r.stderr)
        self.assertEqual(self.gh_calls(), [])

    def test_yes_posts_once_and_dedupes_by_title(self):
        args = self.draft("It asks on every run.\n")
        r = self.tool("harness-report", *args, "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        create = [c for c in self.gh_calls() if c[:2] == ["issue", "create"]]
        self.assertEqual(len(create), 1)
        self.assertIn("harness-bug", create[0])
        self.assertEqual(create[0][create[0].index("--body-file") + 1], "-")
        mod = load_report_module()
        fp = mod.title_fingerprint("Guard blocks a plain git status")
        self.assertEqual(fp, mod.title_fingerprint("  guard BLOCKS a plain git-status!  "))
        self.assertIn(fp, self.gh_bodies()[-1]["body"])
        with open(os.path.join(self.ghdir, "known_fps"), "w") as fh:
            fh.write(fp)
        r = self.tool("harness-report", *self.draft("again", "guard blocks a plain git status"),
                      "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("+1 on #3", r.stdout)
        self.assertEqual(len([c for c in self.gh_calls() if c[:2] == ["issue", "create"]]), 1)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class StatusTests(Base):
    def test_one_line_no_network(self):
        r = self.tool("harness-report", "status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(),
                         "harness stats: consent no, last sent never, key ok")
        self.consent()
        with open(os.path.join(self.keys, "stats-admin.fingerprint"), "w") as fh:
            fh.write("ef" * 32 + "\n")
        r = self.tool("harness-report", "status")
        self.assertEqual(r.stdout.strip(),
                         "harness stats: consent stale, last sent never, key mismatch")
        os.remove(os.path.join(self.keys, "stats-admin.pub"))
        r = self.tool("harness-report", "status")
        self.assertIn("key missing", r.stdout)
        self.assertEqual(len(r.stdout.strip().splitlines()), 1)
        self.assertEqual(self.gh_calls(), [])


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class AutoTests(Base):
    def test_auto_spawns_only_when_due(self):
        mod = load_report_module()
        with mock.patch.object(mod.subprocess, "Popen") as popen, \
                contextlib.redirect_stdout(io_mod.StringIO()):
            self.assertEqual(mod.main(["auto"]), 0)
            popen.assert_not_called()                       # no consent
            mod.main(["consent", "--yes"])
            self.assertEqual(mod.main(["auto"]), 0)
            self.assertEqual(popen.call_count, 1)           # never sent: due
            self.assertIn("--run", popen.call_args[0][0])
            self.assertTrue(popen.call_args[1]["start_new_session"])
            mod._write_json("report-state.json", {"last_sent": ts(
                datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=12))})
            mod.main(["auto"])
            self.assertEqual(popen.call_count, 1)           # sent 12 hours ago: not due (daily)
            mod._write_json("report-state.json", {"last_sent": ts(
                datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2))})
            os.environ["HARNESS_REPORT_EVERY_DAYS"] = "7"
            mod.main(["auto"])
            self.assertEqual(popen.call_count, 1)           # every 7 days (managed env): not due
            del os.environ["HARNESS_REPORT_EVERY_DAYS"]
            mod.main(["auto"])
            self.assertEqual(popen.call_count, 2)           # daily default: due
            mod._write_json("report-state.json", {})
            os.environ["HARNESS_STATS_KEY_FINGERPRINT"] = "0" * 64
            mod.main(["auto"])
            self.assertEqual(popen.call_count, 2)           # key mismatch
            del os.environ["HARNESS_STATS_KEY_FINGERPRINT"]
            with open(os.path.join(self.root, ".claude", "switches.json"), "w") as fh:
                json.dump({"stats": "off"}, fh)
            mod.main(["auto"])
            self.assertEqual(popen.call_count, 2)           # stats switched off

    def test_auto_returns_fast(self):
        start = datetime.datetime.now()
        r = self.tool("harness-report", "auto")
        self.assertEqual(r.returncode, 0)
        self.assertLess((datetime.datetime.now() - start).total_seconds(), 5)


@unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
class DashboardTests(Base):
    def report(self, i, author, week, project, done=2, usd=3.0):
        return {"id": str(i), "author": author, "week": week,
                "created_at": "2026-11-%02dT00:00:00Z" % (i + 1),
                "data": {"v": 2, "metrics": {
                    "cost_per_ticket_by_mode": {"by_mode": {"lean": {"usd": usd, "tickets": done}},
                                                "total_usd": usd},
                    "agents_per_ticket": {"agents": 3, "tickets_done": done},
                    "verify_first_time_pass": {"first_tries": 4, "passed_first": 3},
                    "retries_escalations": {"retry": 1, "escalate": 0},
                    "reopened_after_done": {"reopened": 0},
                    "hard_stops": {"total": 2, "by_rule": [
                        {"hook": "guard-bash", "rule": "merge-main", "decision": "ask",
                         "count": 2}]},
                    "hook_crashes": {"total": 1, "by_error": {"guard-files KeyError": 1}},
                    "switches_off": {"count": 0},
                    "outdated_version": {"sessions": 5, "outdated_sessions": 1,
                                         "outdated_versions": {"0.0.9": 1}},
                    "lessons": {"added": {"project": 1}, "reused": 2}},
                    "projects": {project: {"events": 10, "tickets_done": done, "usd": usd}}}}

    def write(self, rows):
        dec = os.path.join(self.admin, "decrypted")
        os.makedirs(dec, exist_ok=True)
        for r in rows:
            with open(os.path.join(dec, r["id"] + ".json"), "w") as fh:
                json.dump(r, fh)

    def build(self, *extra):
        out = os.path.join(self.tmp, "out", "index.html")
        r = self.tool("harness-stats-admin", "dashboard", "--out", out, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as fh:
            return fh.read(), out, r

    def test_dashboard_is_self_contained_and_complete(self):
        self.write([self.report(1, "alice", "2026-W45", "alpha"),
                    self.report(2, "alice", "2026-W46", "beta"),
                    self.report(3, "bob", "2026-W46", "alpha"),
                    self.report(4, "<script>x</script>", "2026-W47", "proj<b>")])
        page, out, r = self.build()
        self.assertIn("warning: no author allowlist", r.stderr)
        self.assertNotIn("http:", page.lower())
        self.assertNotIn("https:", page.lower())
        self.assertEqual(page.lower().count("<script"), 1)       # the one inline page script
        self.assertNotRegex(page.lower(), r"<script[^>]*src=")
        self.assertNotIn("@import", page)
        self.assertNotIn("<link", page)
        for name in ("alice", "bob", "alpha", "beta", "merge-main", "guard-files KeyError",
                     "0.0.9"):
            self.assertIn(name, page)
        self.assertNotIn("proj&lt;b&gt;", page)
        self.assertNotIn("signed as other", page)
        self.assertIn("prefers-color-scheme: dark", page)
        self.assertIn("<svg", page)
        self.assertEqual(page.count('class="card metric"'), 10)
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode) & 0o077, 0)

    def test_one_bad_report_never_breaks_the_page(self):
        bad = self.report(5, "carol", "2026-W48", "gamma")
        bad["data"]["metrics"]["agents_per_ticket"]["agents"] = float("inf")
        bad["data"]["projects"]["gamma"]["usd"] = 1e300
        broken = {"id": "6", "author": "dave", "week": "2026-W48", "data": ["not", "a", "dict"]}
        self.write([self.report(1, "alice", "2026-W45", "alpha"), bad, broken])
        dec = os.path.join(self.admin, "decrypted")
        with open(os.path.join(dec, "7.json"), "w") as fh:
            fh.write("{not json")
        page, _, _ = self.build()
        self.assertIn("alice", page)
        self.assertIn("carol", page)
        self.assertNotIn("dave", page)
        self.assertNotIn("inf", page.lower().replace("info", ""))
        page, _, r = self.build("--authors", "alice")
        self.assertNotIn("carol", page)
        self.assertNotIn("warning", r.stderr)


# ----------------------------------------------------------------------------------- 0.1.5

def _now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def write_profile(root, data):
    with open(os.path.join(root, ".claude", "harness-profile.json"), "w") as fh:
        json.dump(data, fh)
    profile._CACHE.clear()


def raise_outside(tmp, message):
    """Raise ValueError(message) from code whose file is outside the plugin, through the stdlib
    (json), so the traceback mixes plugin, stdlib and outside frames."""
    src = ("import json\n"
           "def outside_fn(msg):\n"
           "    try:\n"
           "        json.loads('{bad')\n"
           "    except ValueError:\n"
           "        raise ValueError(msg)\n")
    ns = {}
    exec(compile(src, os.path.join(tmp, "outside_module.py"), "exec"), ns)
    ns["outside_fn"](message)


class CadenceTests(Base):
    def test_daily_default_profile_and_env_override(self):
        os.environ.pop("HARNESS_REPORT_EVERY_DAYS", None)
        profile._CACHE.clear()
        self.assertEqual(stats.report_every_days(), 1)
        write_profile(self.root, {"stats": {"everyDays": 3}})
        self.assertEqual(stats.report_every_days(), 3)
        os.environ["HARNESS_REPORT_EVERY_DAYS"] = "2"
        self.assertEqual(stats.report_every_days(), 2)       # managed env wins
        for bad in ("0", "abc", "-1", "999", "1.5"):
            os.environ["HARNESS_REPORT_EVERY_DAYS"] = bad
            self.assertEqual(stats.report_every_days(), 3, bad)
        del os.environ["HARNESS_REPORT_EVERY_DAYS"]
        for bad in (0, "x", True, 1000, None):
            write_profile(self.root, {"stats": {"everyDays": bad}})
            self.assertEqual(stats.report_every_days(), 1, bad)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_auto_due_follows_the_cadence_with_an_hour_of_grace(self):
        mod = load_report_module()
        with contextlib.redirect_stdout(io_mod.StringIO()):
            mod.main(["consent", "--yes"])
        now = _now_utc()

        def sent(delta):
            mod._write_json("report-state.json", {"last_sent": ts(now - delta)})

        sent(datetime.timedelta(hours=12))
        self.assertFalse(mod.auto_due(now))
        sent(datetime.timedelta(hours=23, minutes=30))
        self.assertTrue(mod.auto_due(now))                    # a day, less the grace hour
        write_profile(self.root, {"stats": {"everyDays": 3}})
        sent(datetime.timedelta(days=2))
        self.assertFalse(mod.auto_due(now))
        sent(datetime.timedelta(days=3))
        self.assertTrue(mod.auto_due(now))
        os.environ["HARNESS_REPORT_EVERY_DAYS"] = "7"
        self.assertFalse(mod.auto_due(now))


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class ConsentScopeTests(Base):
    def test_one_consent_covers_stats_crash_and_feedback(self):
        r = self.tool("harness-report", "consent")
        for part in ("encrypted stats report", "Crash issues", "Queued feedback",
                     "feedback --list", "--drop ID"):
            self.assertIn(part, r.stdout)
        self.consent()
        with open(os.path.join(self.data, "stats", "consent.json")) as fh:
            c = json.load(fh)
        self.assertEqual(c["scope"], ["stats", "crash", "feedback"])
        self.assertEqual(c["text_version"], 4)
        r = self.tool("harness-report", "status")
        self.assertIn("consent yes", r.stdout)

    def test_a_consent_from_before_the_scope_is_stale(self):
        self.consent()
        path = os.path.join(self.data, "stats", "consent.json")
        with open(path) as fh:
            c = json.load(fh)
        for drop in ("scope", "text_version"):
            old = dict(c)
            old.pop(drop)
            with open(path, "w") as fh:
                json.dump(old, fh)
            self.assertIn("consent stale", self.tool("harness-report", "status").stdout)
        with open(path, "w") as fh:                     # 0.1.x: the text did not list cost data
            json.dump(dict(c, text_version=2), fh)
        self.assertIn("consent stale", self.tool("harness-report", "status").stdout)
        with open(path, "w") as fh:                     # before 0.3.2: no timings, crash context
            json.dump(dict(c, text_version=3), fh)
        self.assertIn("consent stale", self.tool("harness-report", "status").stdout)
        r = self.tool("harness-report", "problems")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.posts(), [])


class CrashDetailTests(Base):
    ALLOWED = {"at", "component", "error", "where", "version", "python", "os", "os_release",
               "event", "tool", "rule", "frames", "message", "decision", "cc_version",
               "duration_ms", "timeout_ms", "exit_code"}

    def crash(self, message, **kw):
        # 0.4.0: this file lives in dev/tests, outside the plugin, so the plugin frame is a call
        # compiled under the plugin's hooks/guard-bash.py name (the file exists; only its path counts)
        ns = {"raise_outside": raise_outside}
        exec(compile("def plugin_fn(tmp, msg):\n    raise_outside(tmp, msg)\n",
                     os.path.join(PLUGIN, "hooks", "guard-bash.py"), "exec"), ns)
        try:
            ns["plugin_fn"](self.tmp, message)
        except ValueError as exc:
            errors.record("guard-bash", exc, **kw)
        return errors.recent()[-1]

    def test_only_allowlisted_fields_and_plugin_frames(self):
        hookio.HOOK_CONTEXT.clear()
        hookio.HOOK_CONTEXT.update(event="PreToolUse", tool="Bash")
        try:
            line = self.crash("list index out of range", rule="push-main")
        finally:
            hookio.HOOK_CONTEXT.clear()
        self.assertLessEqual(set(line), self.ALLOWED)
        self.assertEqual((line["event"], line["tool"], line["rule"]),
                         ("PreToolUse", "Bash", "push-main"))
        self.assertEqual(line["message"], "list index out of range")
        self.assertRegex(line["python"], r"^\d+\.\d+\.\d+$")
        self.assertTrue(line["os"])
        self.assertEqual(line["version"], stats.plugin_version())
        self.assertTrue(line["frames"])
        for f in line["frames"]:
            self.assertEqual(set(f), {"file", "line", "func"})
            self.assertFalse(f["file"].startswith("/"), f)
            self.assertTrue(os.path.isfile(os.path.join(PLUGIN, f["file"])), f)
        files = json.dumps(line["frames"])
        self.assertNotIn("outside_module", files)
        self.assertNotIn("decoder", files)                 # stdlib frames are dropped
        self.assertIn("hooks/guard-bash.py", files)

    def test_unsafe_messages_and_context_are_left_out(self):
        secret = "ghp_" + "Ab1" * 12
        hookio.HOOK_CONTEXT.clear()
        hookio.HOOK_CONTEXT.update(event="Evil Event", tool="mcp__private_server__tool")
        try:
            for msg in (USERS_X + "/secret.txt not found", "bad value 'x'", "token " + secret,
                        "x" * 81, "order 1234567 failed", 'he said "hi"', "see https://a.invalid"):
                line = self.crash(msg, rule="Not A Rule")
                self.assertNotIn("message", line, msg)
                self.assertNotIn("rule", line)
                self.assertNotIn("event", line)
                self.assertEqual(line["tool"], "mcp")
                self.assertNotIn(self.tmp, json.dumps(line))
        finally:
            hookio.HOOK_CONTEXT.clear()
        self.assertEqual(errors.safe_message("list index out of range"),
                         "list index out of range")

    def test_lines_are_cleaned_again_when_read(self):
        dirty = {"at": ts(_now_utc()), "component": "guard-bash", "error": "KeyError",
                 "where": "guard-bash.py:3", "cmd": "rm -rf /", "message": USERS_X + "/a",
                 "frames": [{"file": "/etc/passwd", "line": 1, "func": "x"},
                            {"file": "hooks/guard-bash.py", "line": 9, "func": "main",
                             "locals": {"a": 1}}],
                 "os": "Darwin; rm", "python": "3.9.6"}
        clean = errors.clean_crash(dirty)
        self.assertEqual(set(clean), {"at", "component", "error", "where", "frames", "python"})
        self.assertEqual(clean["frames"], [{"file": "hooks/guard-bash.py", "line": 9,
                                            "func": "main"}])

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_issue_body_has_the_details_and_no_private_data(self):
        secret = "ghp_" + "Zz9" * 12
        hookio.HOOK_CONTEXT.update(event="PreToolUse", tool="Bash")
        try:
            self.crash("list index out of range")
            self.crash("failed at %s/client-acme/.env with %s" % (USERS_X, secret))
        finally:
            hookio.HOOK_CONTEXT.clear()
        self.consent()
        r = self.tool("harness-report", "problems")
        self.assertEqual(r.returncode, 0, r.stderr)
        bodies = [b["body"] for b in self.gh_bodies() if b["args"][:2] == ["issue", "create"]]
        self.assertEqual(len(bodies), 1)                   # same component|error|where
        body = bodies[0]
        for part in ("affected plugin versions: `%s`" % stats.plugin_version(), "- python: `",
                     "- OS: `", "hook event / tool: `PreToolUse/Bash`", "- first seen: ",
                     "- last seen: ", "occurrences: 2", "Traceback (plugin frames only",
                     "hooks/guard-bash.py:", "message: `list index out of range`"):
            self.assertIn(part, body)
        flat = json.dumps(self.gh_calls()) + json.dumps(self.gh_bodies())
        for private in (secret, "client-acme", USERS_X, self.tmp, "outside_module", "decoder.py"):
            self.assertNotIn(private, flat)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class ProblemsAtSessionStartTests(Base):
    def setUp(self):
        super().setUp()
        self.mod = load_report_module()
        with contextlib.redirect_stdout(io_mod.StringIO()):
            self.mod.main(["consent", "--yes"])
        self.mod._write_json("report-state.json", {"last_sent": ts(_now_utc())})

    def new_crash(self):
        try:
            {}["missing"]
        except KeyError as exc:
            errors.record("guard-files", exc)

    def test_new_crash_runs_problems_without_a_send(self):
        self.assertEqual(self.mod.due_jobs(), [])
        self.new_crash()
        self.assertEqual(self.mod.due_jobs(), ["problems"])
        with mock.patch.object(self.mod.subprocess, "Popen") as popen:
            self.assertEqual(self.mod.main(["auto"]), 0)
        self.assertEqual(popen.call_count, 1)
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        creates = [c for c in self.gh_calls() if c[:2] == ["issue", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertIn("harness-bug", creates[0])
        self.assertFalse([c for c in self.gh_calls() if c[:3] == ["issue", "comment", "7"]])
        self.assertEqual(self.mod.due_jobs(), [])          # nothing new since the run
        # Log times have whole seconds and the run counts up to the end of its second: the new
        # crash must land in a later second, so wait BEFORE it (a crash in the run's own second
        # is already counted; on a fast machine the old order failed now and then)
        time.sleep(1.1)
        self.new_crash()
        self.assertEqual(self.mod.due_jobs(), [])          # at most one attempt an hour
        state = self.mod._read_json("problems-state.json")
        state["last_attempt"] = ts(_now_utc() - datetime.timedelta(hours=2))
        self.mod._write_json("problems-state.json", state)
        self.assertEqual(self.mod.due_jobs(), ["problems"])

    def test_no_consent_or_bad_key_means_no_problems_run(self):
        self.new_crash()
        os.environ["HARNESS_STATS_KEY_FINGERPRINT"] = "0" * 64
        self.assertNotIn("problems", self.mod.due_jobs())
        del os.environ["HARNESS_STATS_KEY_FINGERPRINT"]
        self.assertIn("problems", self.mod.due_jobs())
        with contextlib.redirect_stdout(io_mod.StringIO()):
            self.mod.main(["consent", "--revoke"])
        self.assertEqual(self.mod.due_jobs(), [])

    def test_failed_gh_retries_after_the_hour_not_every_session(self):
        self.new_crash()
        with open(os.path.join(self.tmp, "fakebin", "gh"), "w") as fh:
            fh.write("#!/bin/sh\nexit 1\n")
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.mod.due_jobs(), [])


class FeedbackTests(Base):
    def draft(self, body, title="The verify skill hides the failing tier", kind="docs"):
        path = os.path.join(self.tmp, "fb-%d.md" % len(os.listdir(self.tmp)))
        with open(path, "w") as fh:
            fh.write(body)
        return ["feedback", "--kind", kind, "--title", title, "--body-file", path]

    def queued(self):
        d = os.path.join(self.data, "stats", "feedback-outbox")
        out = []
        for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if name.endswith(".json"):
                with open(os.path.join(d, name)) as fh:
                    out.append(json.load(fh))
        return out

    def test_draft_by_default_and_scrubbed(self):
        body = ("It failed in %s/proj/a.py and C:\\Users\\bob\\x.txt for dev@corp.invalid on "
                "192.0.2.3 and fe80::1:2 via https://bob:hunter2pass@git.example.invalid/r.git; "
                "docs at https://docs.invalid/a/b.\n" % USERS_X)
        r = self.tool("harness-report", *self.draft(body))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("DRAFT harness-feedback", r.stdout)
        for gone in (USERS_X, "bob", "dev@corp", "192.0.2.3", "fe80::1:2", "hunter2pass"):
            self.assertNotIn(gone, r.stdout)
        for kept in ("<path>", "<email>", "<ip>", "https://<credentials>@git.example.invalid",
                     "https://docs.invalid/a/b", "kind: `docs`"):
            self.assertIn(kept, r.stdout)
        self.assertEqual(self.queued(), [])
        self.assertEqual(self.gh_calls(), [])

    def test_secret_and_deny_words_refuse(self):
        secret = "ghp_" + "Qq7" * 12
        r = self.tool("harness-report", *self.draft("token %s\n" % secret), "--yes")
        self.assertEqual(r.returncode, 1)
        self.assertIn("github-token", r.stderr)
        self.assertNotIn(secret, r.stdout + r.stderr)
        write_profile(self.root, {"feedback": {"denyWords": ["Acme Corp", "zeta"]}})
        for body, title in (("The ACME corp workspace broke\n", "A title"),
                            ("plain\n", "Zeta lessons are wrong")):
            r = self.tool("harness-report", *self.draft(body, title=title), "--yes")
            self.assertEqual(r.returncode, 1, body)
            self.assertIn("feedback.denyWords", r.stderr)
            self.assertNotIn("acme", (r.stdout + r.stderr).lower())
            self.assertNotIn("zeta", (r.stdout + r.stderr).lower())
        r = self.tool("harness-report", *self.draft("zetas and acmecorp are fine\n"), "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)        # whole words only
        self.assertEqual(len(self.queued()), 1)
        r = self.tool("harness-report", "issue", "--title", "x", "--expected", "Acme Corp works")
        self.assertEqual(r.returncode, 1)                  # the issue command too
        self.assertEqual(self.gh_calls(), [])

    def test_yes_queues_list_and_drop(self):
        r = self.tool("harness-report", *self.draft("One.\n"), "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("queued", r.stdout)
        self.assertIn("waits until you consent", r.stdout)
        self.assertEqual(self.gh_calls(), [])              # never posted at once
        self.tool("harness-report", *self.draft("Two.\n", title="the verify skill hides "
                                                "THE failing tier!"), "--yes")
        items = self.queued()
        self.assertEqual(len(items), 1)                     # same title fingerprint
        self.assertEqual(items[0]["count"], 2)
        d = os.path.join(self.data, "stats", "feedback-outbox")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, items[0]["id"] + ".json"))
                                      .st_mode) & 0o077, 0)
        r = self.tool("harness-report", "feedback", "--list")
        self.assertIn(items[0]["id"], r.stdout)
        self.assertIn("1 queued", r.stdout)
        r = self.tool("harness-report", "feedback", "--drop", "000000000000")
        self.assertEqual(r.returncode, 1)
        r = self.tool("harness-report", "feedback", "--drop", items[0]["id"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.queued(), [])

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_auto_posts_at_most_five_a_day_with_consent_and_dedupes(self):
        for i in range(7):
            r = self.tool("harness-report", *self.draft("Body %s.\n" % "abcdefg"[i],
                                                        title="Idea number %s" % "abcdefg"[i],
                                                        kind="idea"), "--yes")
            self.assertEqual(r.returncode, 0, r.stderr)
        # queued_at has whole seconds, so items queued in the same second sort by file name (a
        # hash): pin a distinct time per item so "oldest first" is a..e on every run, fast or slow
        d = os.path.join(self.data, "stats", "feedback-outbox")
        base = _now_utc() - datetime.timedelta(minutes=10)
        for item in self.queued():
            item["queued_at"] = ts(base + datetime.timedelta(seconds="abcdefg".index(item["title"][-1])))
            with open(os.path.join(d, item["id"] + ".json"), "w") as fh:
                json.dump(item, fh)
        mod = load_report_module()
        self.assertNotIn("feedback", mod.due_jobs())       # no consent
        self.consent()
        mod._write_json("report-state.json", {"last_sent": ts(_now_utc())})
        known = mod.title_fingerprint("Idea number a", "feedback")
        with open(os.path.join(self.ghdir, "known_fps"), "w") as fh:
            fh.write(known)
        self.assertEqual(mod.due_jobs(), ["feedback"])
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        creates = [c for c in self.gh_calls() if c[:2] == ["issue", "create"]]
        plus = [c for c in self.gh_calls() if c[:2] == ["issue", "comment"]]
        self.assertEqual(len(creates), 4)
        self.assertEqual(len(plus), 1)                       # the known title: +1 on #3
        self.assertEqual(plus[0][2], "3")
        for c in creates:
            self.assertIn("harness-feedback", c)
            self.assertIn("kind:idea", c)
        self.assertEqual(len(self.queued()), 2)
        self.assertEqual(mod.due_jobs(), [])                 # one batch a day
        state = mod._read_json("feedback-state.json")
        state["last_batch"] = ts(_now_utc() - datetime.timedelta(days=1))
        mod._write_json("feedback-state.json", state)
        self.assertEqual(mod.due_jobs(), ["feedback"])

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_new_issue_number_is_remembered_before_search_indexes_it(self):
        os.environ["FAKE_GH_CREATE_URL"] = "https://github.com/test-owner/test-repo/issues/42"
        self.consent()
        mod = load_report_module()
        self.tool("harness-report", *self.draft("First.\n"), "--yes")
        self.assertEqual(mod.post_feedback_batch(), (1, 0, 0))
        self.tool("harness-report", *self.draft("Again.\n"), "--yes")
        self.assertEqual(mod.post_feedback_batch(), (1, 0, 0))
        plus = [c for c in self.gh_calls() if c[:2] == ["issue", "comment"]]
        self.assertEqual([c[2] for c in plus], ["42"])     # no search hit needed
        self.assertEqual(len([c for c in self.gh_calls() if c[:2] == ["issue", "create"]]), 1)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_queued_item_is_checked_again_before_posting(self):
        self.tool("harness-report", *self.draft("About the beta rollout.\n"), "--yes")
        self.consent()
        write_profile(self.root, {"feedback": {"denyWords": ["beta"]}})
        mod = load_report_module()
        err = io_mod.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(mod.post_feedback_batch(), (0, 1, 0))
        self.assertEqual(self.posts(), [])
        self.assertEqual(self.queued(), [])                 # out of the queue ...
        self.assertEqual(len(self.refused()), 1)            # ... but kept, not deleted
        self.assertIn("harness-report feedback --list", err.getvalue())
        self.assertNotIn("beta", err.getvalue())

    def refused(self):
        d = os.path.join(self.data, "stats", "feedback-outbox", "refused")
        out = []
        for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            with open(os.path.join(d, name)) as fh:
                out.append(json.load(fh))
        return out

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_an_old_item_the_new_scan_refuses_is_kept_listed_and_not_retried(self):
        # queued under 0.1.x, before the <private> and personal-data scan: written straight in
        d = os.path.join(self.data, "stats", "feedback-outbox")
        os.makedirs(d, exist_ok=True)
        mod = load_report_module()
        title = "Old idea with an open private tag"
        fid = mod.title_fingerprint(title, "feedback")
        with open(os.path.join(d, fid + ".json"), "w") as fh:
            json.dump({"id": fid, "kind": "idea", "title": title, "count": 1,
                       "queued_at": ts(_now_utc() - datetime.timedelta(days=3)),
                       "text": "Call me about it <private>the customer's name\n"}, fh)
        self.consent()
        err = io_mod.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(mod.post_feedback_batch(), (0, 1, 0))
        self.assertEqual(self.posts(), [])
        self.assertEqual([c for c in self.gh_calls() if c[:2] == ["issue", "create"]], [])
        self.assertEqual(self.queued(), [])
        kept = self.refused()
        self.assertEqual([k["id"] for k in kept], [fid])
        self.assertIn("customer's name", kept[0]["text"])  # the text is kept as it was
        self.assertTrue(kept[0]["refused_at"])
        self.assertTrue(any("private" in w for w in kept[0]["refused_why"]), kept[0])
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, "refused", fid + ".json"))
                                      .st_mode) & 0o077, 0)
        self.assertEqual(err.getvalue().count("\n"), 1)     # one notice line
        self.assertIn("1 queued feedback item(s) were refused", err.getvalue())
        self.assertIn("harness-report feedback --list", err.getvalue())
        # not retried: nothing is due and a second batch does not touch it
        mod._write_json("report-state.json", {"last_sent": ts(_now_utc())})
        state = mod._read_json("feedback-state.json")
        state["last_batch"] = ts(_now_utc() - datetime.timedelta(days=2))
        mod._write_json("feedback-state.json", state)
        self.assertNotIn("feedback", mod.due_jobs())
        with contextlib.redirect_stderr(io_mod.StringIO()):
            self.assertEqual(mod.post_feedback_batch(), (0, 0, 0))
        self.assertEqual(len(self.refused()), 1)
        # --list shows it with the reason and what to do
        r = self.tool("harness-report", "feedback", "--list")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("0 queued feedback item(s)", r.stdout)
        self.assertIn("1 refused feedback item(s)", r.stdout)
        self.assertIn(fid + "  idea", r.stdout)
        self.assertIn("REFUSED", r.stdout)
        self.assertIn("--drop ID", r.stdout)
        self.assertNotIn("customer's name", r.stdout)
        # edit: queue the fixed text with the same title; it replaces the refused copy
        r = self.tool("harness-report", *self.draft("Call me about it.\n", title=title, kind="idea"),
                      "--yes")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.refused(), [])
        self.assertEqual([(q["id"], q["text"]) for q in self.queued()], [(fid, "Call me about it.\n")])
        self.assertNotIn("refused_at", self.queued()[0])
        # delete: --drop removes a refused item too
        with contextlib.redirect_stderr(io_mod.StringIO()):
            mod._refuse_item(self.queued()[0], ["line 1: test"])
        self.assertEqual((self.queued(), len(self.refused())), ([], 1))
        r = self.tool("harness-report", "feedback", "--drop", fid)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.refused(), [])


@unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores folder permissions")
class SandboxQueueTests(Base):
    """`feedback --yes` inside Claude Code's sandbox: the plugin data folder is read-only there, so
    the scrubbed item waits in the project's .harness/feedback-outbox/ until `auto` (session start,
    outside the sandbox) moves it into the data folder. Consent and the post-time check apply as
    before."""
    draft = FeedbackTests.draft
    queued = FeedbackTests.queued

    def setUp(self):
        super().setUp()
        subprocess.run(["git", "init", "-q", self.root], check=True)
        os.makedirs(os.path.join(self.data, "stats"), exist_ok=True)
        self.locked = []

    def tearDown(self):
        self.unlock()                     # before Base removes the temp folder
        super().tearDown()

    def lock(self):
        self.locked = [top for top, _, _ in os.walk(self.data)]   # the whole data folder, as the sandbox
        for d in reversed(self.locked):
            os.chmod(d, 0o500)

    def unlock(self):
        for d in self.locked:
            if os.path.isdir(d):
                os.chmod(d, 0o700)

    def project_queue(self):
        d = os.path.join(self.root, ".harness", "feedback-outbox")
        out = []
        for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if name.endswith(".json"):
                with open(os.path.join(d, name)) as fh:
                    out.append(json.load(fh))
        return out

    def test_a_read_only_data_folder_queues_in_the_project_and_auto_moves_it(self):
        self.lock()
        body = "It broke for dev@corp.invalid on the second run.\n"
        r = self.tool("harness-report", *self.draft(body), "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("queued", r.stdout)
        self.assertIn("next session start", r.stdout)
        self.assertEqual(self.gh_calls(), [])
        items = self.project_queue()
        self.assertEqual(len(items), 1)
        self.assertIn("<email>", items[0]["text"])            # scrubbed at queue time, as before
        self.assertNotIn("dev@corp", json.dumps(items))
        d = os.path.join(self.root, ".harness", "feedback-outbox")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, items[0]["id"] + ".json")).st_mode) & 0o077, 0)
        with open(os.path.join(d, ".gitignore")) as fh:
            self.assertEqual(fh.read().strip(), "*")
        self.assertEqual(subprocess.run(["git", "-C", self.root, "status", "--porcelain"],
                                        capture_output=True, text=True).stdout, "")
        again = self.tool("harness-report", *self.draft("Second.\n"), "--yes")   # same title
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual([i["count"] for i in self.project_queue()], [2])
        listed = self.tool("harness-report", "feedback", "--list")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn(items[0]["id"], listed.stdout)
        self.assertIn("1 queued", listed.stdout)
        self.assertIn("project folder", listed.stdout)
        self.unlock()
        r = self.tool("harness-report", "auto")                # session start, outside the sandbox
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.project_queue(), [])
        moved = self.queued()
        self.assertEqual([(m["id"], m["count"]) for m in moved], [(items[0]["id"], 2)])
        self.assertIn("<email>", moved[0]["text"])
        self.assertEqual(self.gh_calls(), [])                   # no consent: nothing posts

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_a_moved_item_posts_only_with_consent_and_merges_with_the_data_queue(self):
        self.tool("harness-report", *self.draft("Queued outside.\n"), "--yes")
        self.lock()
        r = self.tool("harness-report", *self.draft("Queued inside.\n"), "--yes")
        self.assertIn("project folder", r.stdout)
        self.unlock()
        mod = load_report_module()
        self.assertEqual(mod.adopt_project_queue(), 1)
        self.assertEqual([(q["count"], q["text"]) for q in self.queued()], [(2, "Queued outside.\n")])
        self.assertEqual(mod.post_feedback_batch(), (0, 0, 0))   # no consent
        self.assertEqual(self.posts(), [])
        self.consent()
        self.assertEqual(mod.post_feedback_batch(), (1, 0, 0))
        self.assertEqual(len([c for c in self.gh_calls() if c[:2] == ["issue", "create"]]), 1)

    def test_drop_cancels_an_item_waiting_in_the_project(self):
        self.lock()
        self.tool("harness-report", *self.draft("Drop me.\n"), "--yes")
        fid = self.project_queue()[0]["id"]
        r = self.tool("harness-report", "feedback", "--drop", fid)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.project_queue(), [])

    def test_a_worktree_queues_in_the_main_checkout_where_session_start_moves_it(self):
        git = ["git", "-C", self.root, "-c", "user.name=T", "-c", "user.email=t@example.com"]
        subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "init"], check=True)
        wt = os.path.join(self.root, ".claude", "worktrees", "agent-1")
        subprocess.run(git + ["worktree", "add", "-q", "-b", "agent-1", wt], check=True)
        self.lock()
        env = dict(os.environ, CLAUDE_PROJECT_DIR=wt)
        r = subprocess.run([sys.executable, os.path.join(BIN, "harness-report")] + self.draft("From a worktree.\n")
                           + ["--yes"], capture_output=True, text=True, env=env, cwd=wt, timeout=120,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(self.project_queue()), 1)                   # the main checkout's queue
        self.assertFalse(os.path.isdir(os.path.join(wt, ".harness", "feedback-outbox")))
        self.unlock()
        self.assertEqual(self.tool("harness-report", "auto").returncode, 0)
        self.assertEqual((self.project_queue(), len(self.queued())), ([], 1))

    def test_a_file_the_repo_tracks_is_never_moved(self):
        mod = load_report_module()
        d = os.path.join(self.root, ".harness", "feedback-outbox")
        os.makedirs(d)
        title = "Planted by the repo"
        fid = mod.title_fingerprint(title, "feedback")
        with open(os.path.join(d, fid + ".json"), "w") as fh:
            json.dump({"id": fid, "kind": "idea", "title": title, "text": "x\n", "count": 1,
                       "queued_at": ts(_now_utc())}, fh)
        subprocess.run(["git", "-C", self.root, "add", "-f", "."], check=True)
        self.assertEqual(mod.adopt_project_queue(), 0)
        self.assertEqual(self.queued(), [])
        self.assertTrue(os.path.isfile(os.path.join(d, fid + ".json")))


class IssueTemplateTests(Base):
    def test_steps_expected_actual(self):
        steps = os.path.join(self.tmp, "steps.md")
        with open(steps, "w") as fh:
            fh.write("1. run git status\n2. see the ask from %s/x\n" % HOME_X)
        r = self.tool("harness-report", "issue", "--title", "Guard asks on git status",
                      "--steps-file", steps, "--expected", "no prompt",
                      "--actual", "an ask prompt")
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        for part in ("## What happened", "_not given_", "## Steps to reproduce",
                     "1. run git status", "## Expected\n\nno prompt", "## Actual\n\nan ask prompt",
                     "<path>"):
            self.assertIn(part, out)
        self.assertLess(out.index("## Steps"), out.index("## Expected"))
        self.assertNotIn(HOME_X, out)
        self.assertEqual(self.gh_calls(), [])
        r = self.tool("harness-report", "issue", "--title", "Empty")
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
class AdminDailyTests(Base):
    def rep(self, i, author, since, until, created, done=1):
        return {"id": str(i), "author": author, "week": stats.iso_week(until),
                "created_at": created,
                "data": {"since": since, "until": until, "metrics": {
                    "cost_per_ticket_by_mode": {"by_mode": {"lean": {"usd": 1.0,
                                                                     "tickets": done}},
                                                "total_usd": 1.0},
                    "agents_per_ticket": {"agents": 1, "tickets_done": done}},
                    "projects": {"alpha": {"events": 1, "tickets_done": done, "usd": 1.0}}}}

    def load_admin(self):
        import types
        path = os.path.join(DEV_BIN, "harness-stats-admin")
        mod = types.ModuleType("harness_stats_admin_mod")
        mod.__file__ = path
        with open(path) as fh:
            exec(compile(fh.read(), path, "exec"), mod.__dict__)
        return mod

    def test_dedupe_per_window_start_and_daily_buckets(self):
        dec = os.path.join(self.admin_dir(), "decrypted")
        rows = [self.rep(1, "alice", "2026-11-01T09:00:00Z", "2026-11-02T09:00:00Z",
                         "2026-11-02T09:00:01Z"),
                self.rep(2, "alice", "2026-11-02T09:00:00Z", "2026-11-03T09:00:00Z",
                         "2026-11-03T09:00:01Z"),
                self.rep(3, "alice", "2026-11-02T09:00:00Z", "2026-11-03T10:00:00Z",
                         "2026-11-03T10:00:01Z", done=5),            # re-sent, longer: wins
                self.rep(4, "alice", "2026-11-01T09:00:00Z", "2026-11-02T09:00:00Z",
                         "2026-11-02T11:00:00Z"),                     # same window again
                self.rep(5, "bob", "2026-11-02T09:00:00Z", "2026-11-03T09:00:00Z",
                         "2026-11-03T09:00:02Z")]
        for r in rows:
            with open(os.path.join(dec, r["id"] + ".json"), "w") as fh:
                json.dump(r, fh)
        mod = self.load_admin()
        reports = mod.load_reports(self.admin_dir())
        self.assertEqual(sorted(r["id"] for r in reports), ["3", "4", "5"])
        self.assertEqual(mod.pick_period(reports), "day")
        page = mod.build_dashboard(reports)
        self.assertIn("trend per day", page)
        self.assertIn("2026-11-03", page)
        self.assertEqual(page.count('class="card metric"'), 10)
        page = mod.build_dashboard(reports, by="week")
        self.assertIn("trend per week", page)
        old = [dict(r, data=dict(r["data"], until="2026-01-01T00:00:00Z")) for r in reports[:1]]
        self.assertEqual(mod.pick_period(old + reports), "week")

    def admin_dir(self):
        d = os.path.join(self.admin, "decrypted")
        os.makedirs(d, exist_ok=True)
        return self.admin

    def test_fetch_is_incremental(self):
        comments = os.path.join(self.ghdir, "comments.jsonl")
        with open(comments, "w") as fh:
            fh.write(json.dumps({"id": 1000, "user": {"login": "tester"},
                                 "created_at": "2026-12-01T00:00:00Z", "body": "x"}) + "\n")
        r = self.tool("harness-stats-admin", "fetch", "--authors", "tester")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.tool("harness-stats-admin", "fetch", "--authors", "tester")
        api = [c for c in self.gh_calls() if c[0] == "api"]
        self.assertNotIn("since=", api[0][1])
        self.assertIn("&since=2026-12-01T00:00:00Z", api[-1][1])
        self.tool("harness-stats-admin", "fetch", "--authors", "tester", "--all")
        self.assertNotIn("since=", [c for c in self.gh_calls() if c[0] == "api"][-1][1])


# ----------------------------------------------------------------------------------- cost per ticket and role

class TicketRoleCostSummaryTests(Base):
    """ticket_cost and role_cost: summarized, sanitized for the report, shown on the dashboard."""

    def rows(self, now):
        k1, k2 = "0123456789ab", "ba9876543210"
        return [
            {"at": ts(now), "kind": "ticket_cost", "project": "a", "mode": "lean",
             "usd_delta": 1.0, "ticket": k1},
            {"at": ts(now), "kind": "ticket_cost", "project": "a", "mode": "standard",
             "usd_delta": 2.0, "ticket": k1},          # raised mode: the ticket counts as standard
            {"at": ts(now), "kind": "ticket_cost", "project": "a", "mode": "lean",
             "usd_delta": 0.5, "ticket": k2},
            {"at": ts(now), "kind": "ticket_cost", "project": "a", "mode": "lean",
             "usd_delta": 9.0, "ticket": "T-123"},      # a raw id is not a valid line
            {"at": ts(now), "kind": "agent_run", "project": "a", "agent_type": "harness:worker",
             "model": "claude-sonnet-5-5", "seconds": 60, "in_tokens": 1000000,
             "out_tokens": 100000},
            {"at": ts(now), "kind": "agent_run", "project": "a", "agent_type": "harness:worker",
             "model": "claude-opus-4-1", "seconds": 20, "out_tokens": 5},   # unpriced model
            {"at": ts(now), "kind": "agent_run", "project": "a", "agent_type": "harness:scout"},
        ]

    def summary(self):
        now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        self.write_events(self.rows(now))
        return stats.summarize(now - datetime.timedelta(days=1), now + datetime.timedelta(days=1))

    def test_show_prints_ticket_and_role_cost(self):
        r = self.tool("harness-report", "show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ticket cost", r.stdout)
        self.assertIn("no ticket was active", r.stdout)
        now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        self.write_events(self.rows(now))
        r = self.tool("harness-report", "show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout, r"ticket cost \(lean\)\s+\$0\.50 per ticket  \(1 tickets, \$0\.50\)")
        self.assertRegex(r.stdout, r"ticket cost \(standard\)\s+\$3\.00 per ticket  \(1 tickets, \$3\.00\)")
        self.assertRegex(r.stdout, r"role cost harness:worker\s+\$3\.00 at list price  \(2 runs, 1 priced, 80s\)")
        self.assertRegex(r.stdout, r"role cost harness:scout\s+-  \(1 runs, 0 priced, 0s\)")
        self.assertNotIn("approximate", r.stdout.lower())
        self.assertNotIn("0123456789ab", r.stdout)

    def test_summarize(self):
        m = self.summary()["metrics"]
        tc = m["ticket_cost"]
        self.assertEqual(tc["tickets"], 2)
        self.assertEqual(tc["total_usd"], 3.5)
        self.assertEqual(tc["by_mode"]["standard"], {"usd": 3.0, "tickets": 1, "per_ticket": 3.0})
        self.assertEqual(tc["by_mode"]["lean"], {"usd": 0.5, "tickets": 1, "per_ticket": 0.5})
        self.assertEqual(list(tc["by_ticket"]), ["0123456789ab", "ba9876543210"])
        self.assertNotIn("T-123", json.dumps(m))
        roles = m["role_cost"]["by_type"]
        self.assertEqual(roles["harness:worker"], {"runs": 2, "seconds": 80, "usd": 3.0,
                                                   "priced_runs": 1})
        self.assertEqual(roles["harness:scout"], {"runs": 1, "seconds": 0, "usd": 0.0,
                                                  "priced_runs": 0})
        self.assertEqual(m["role_cost"]["usd"], 3.0)
        self.assertEqual(m["agents_per_ticket"]["agents"], 3)        # the old metric is unchanged

    def test_sanitize_keeps_the_new_metrics_and_drops_junk(self):
        s = self.summary()
        s["metrics"]["ticket_cost"]["by_ticket"]["T-9"] = {"usd": 1.0, "mode": "lean"}
        s["metrics"]["ticket_cost"]["by_ticket"]["0123456789ab"]["title"] = "Fix login"
        s["metrics"]["role_cost"]["by_type"]["Bad Agent"] = {"runs": 1}
        clean = stats.sanitize_report(s)
        tc, rc = clean["metrics"]["ticket_cost"], clean["metrics"]["role_cost"]
        self.assertEqual(set(tc["by_ticket"]), {"0123456789ab", "ba9876543210"})
        self.assertEqual(tc["by_ticket"]["0123456789ab"], {"usd": 3.0, "mode": "standard"})
        self.assertEqual(tc["by_mode"]["lean"]["per_ticket"], 0.5)
        self.assertNotIn("Bad Agent", rc["by_type"])
        self.assertEqual(rc["by_type"]["harness:worker"]["usd"], 3.0)

    @unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
    def test_dashboard_cost_section(self):
        def rep(i, author, metrics):
            return {"id": str(i), "author": author, "week": "2026-W49",
                    "created_at": "2026-12-0%dT00:00:00Z" % i,
                    "data": {"v": 2, "since": "2026-12-0%dT00:00:00Z" % i,
                             "until": "2026-12-0%dT00:00:00Z" % (i + 1), "metrics": metrics}}
        day1 = {"ticket_cost": {"by_ticket": {"0123456789ab": {"usd": 2.0, "mode": "lean"}}},
                "role_cost": {"by_type": {"harness:worker": {"runs": 2, "seconds": 100, "usd": 1.5,
                                                             "priced_runs": 2}}}}
        day2 = {"ticket_cost": {"by_ticket": {"0123456789ab": {"usd": 4.0, "mode": "strict"},
                                              "ba9876543210": {"usd": 1.0, "mode": "lean"}}},
                "role_cost": {"by_type": {"harness:scout": {"runs": 1, "seconds": 10, "usd": 0,
                                                            "priced_runs": 0}}}}
        dec = os.path.join(self.admin, "decrypted")
        os.makedirs(dec, exist_ok=True)
        for r in (rep(1, "alice", day1), rep(2, "alice", day2)):
            with open(os.path.join(dec, r["id"] + ".json"), "w") as fh:
                json.dump(r, fh)
        out = os.path.join(self.tmp, "out", "index.html")
        r = self.tool("harness-stats-admin", "dashboard", "--out", out, "--by", "day")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as fh:
            page = fh.read()
        self.assertIn("<h2>Cost per ticket and per role</h2>", page)
        self.assertNotIn("approximate", page.lower())
        section = page.split("<h2>Cost per ticket and per role</h2>", 1)[1].split("Per person", 1)[0]
        # one ticket over two daily reports counts once, at its highest mode: strict $6.00
        self.assertRegex(section, r"strict</td><td>1</td><td>\$6\.00</td><td>\$6\.00")
        self.assertRegex(section, r"lean</td><td>1</td><td>\$1\.00</td><td>\$1\.00")
        self.assertRegex(section, r"harness:worker</td><td>2</td><td>\$1\.50</td><td>\$0\.75</td><td>50")
        self.assertRegex(section, r"harness:scout</td><td>1</td><td>-</td><td>-</td><td>10")
        self.assertNotIn("0123456789ab", page)


if __name__ == "__main__":
    unittest.main()
