"""Offline tests for bin/secret-scan (ported from an earlier in-repo test_secret_scan.py, plus the
extra token patterns, profile extraPatterns, the profile allow file and redact()) and for review finding S8:
database URLs beyond postgres, unquoted password and secret-env assignments, SendGrid keys, and
the same shapes in the hooks' built-in fallback set (hooks/_secrets.py).

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_secret_scan.py'
Every fake key is built at run time from pieces, so this file itself never matches a pattern.
The false-positive tests hold code and placeholders that must never be reported.
Most cases call main() in-process (`scan`); `cli` keeps real subprocess runs for the CLI contract
(exit codes, findings on stdout, summary on stderr, never a value).
"""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
TOOL = os.path.join(PLUGIN, "bin", "secret-scan")
HOOKS = os.path.join(PLUGIN, "hooks")
HAVE_GIT = shutil.which("git") is not None
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
sys.path.insert(0, HOOKS)

import _secrets  # noqa: E402
from harness_lib import profile  # noqa: E402

with open(TOOL, encoding="utf-8") as _fh:
    _CODE = compile(_fh.read(), TOOL, "exec")


def load_module():
    """A fresh secret-scan module (its profile patterns are module state, so one per main())."""
    mod = types.ModuleType("secret_scan_under_test")
    mod.__file__ = TOOL
    exec(_CODE, mod.__dict__)
    return mod


SCAN = load_module()
PW = "S3cr3t" + "Pw9q"
SCHEME = "://"


def url(scheme, cred, host):
    return scheme + SCHEME + cred + "@" + host


def fake_values():
    """{type: line containing a fake value of that type} (pieces joined at run time)."""
    hexs = "0123456789abcdef"
    mixed = "Ab3dE5gH7jK9mN1pQ2rS4tU6"
    jwt_head = "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    jwt_body = "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6InNlcnZpY2Vfcm9sZSJ9"
    return {
        "stripe-secret-key": "key = " + "sk_" + "live_" + mixed,
        "stripe-webhook-secret": "hook " + "whsec_" + mixed + "Zz9",
        "jwt": "auth " + jwt_head + "." + jwt_body + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
        "resend-api-key": "RESEND " + "re_" + "Ab12Cd34_" + mixed,
        "twilio-account-sid": "sid " + "AC" + hexs * 2 + " authToken here",
        "twilio-api-key-sid": "sk " + "SK" + hexs * 2,
        "elevenlabs-api-key": "eleven " + "sk_" + hexs * 3,
        "openai-api-key": "oa " + "sk-" + "proj-" + mixed + "Qq",
        "anthropic-api-key": "an " + "sk-" + "ant-" + "api03-" + mixed,
        "google-api-key": "g " + "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
        "aws-access-key-id": "aws " + "AK" + "IA" + "Q3T7W2Z5R8C4V6B9",
        "private-key-block": "-----BEGIN " + "RSA PRIVATE" + " KEY-----",
        "generic-secret-assignment": "api" + "_key = \"" + "q8Wz3Lp0Vn6Rt2Yk9" + "\"",
        # extra token patterns
        "github-token": "gh " + "gh" + "p_" + mixed + "Zz9Yy8Xw7",
        "slack-token": "sl " + "xo" + "xb-" + "2741958306-" + mixed,
        "trello-token": "tr " + "AT" + "TA" + hexs * 4,
        "npg-password": "pg " + "np" + "g_" + mixed,
        "postgres-url-password": "db " + "postgres" + "://" + "app:" + "S3cr3tPw9" + "@" + "db.internal.corp:5432/app",
    }


# S8 (expected type, line): every value is assembled here, never written whole in the source.
POSITIVES = [
    ("db-url-password", "uri " + url("mongo" + "db", "app:" + PW, "cluster0.abcde.mongodb.net/app")),
    ("db-url-password", "uri " + url("mongo" + "db+srv", "app:" + PW, "cluster0.abcde.mongodb.net/app")),
    ("db-url-password", "uri " + url("my" + "sql", "root:" + PW, "db.internal.corp:3306/app")),
    ("db-url-password", "uri " + url("red" + "is", ":" + PW, "cache.internal.corp:6379")),
    ("db-url-password", "uri " + url("red" + "iss", "default:" + PW, "cache.internal.corp:6380")),
    ("db-url-password", "uri " + url("am" + "qp", "app:" + PW, "mq.internal.corp/vhost")),
    ("db-url-password", "uri " + url("am" + "qps", "app:" + PW, "mq.internal.corp/vhost")),
    ("password-assignment", "DB_PASS" + "WORD: hunter2" + "Xy9q"),
    ("password-assignment", "p" + "wd=Abc123" + "45xyz"),
    ("password-assignment", "export DB_PASS" + "WD=Q7w" + "ErT9yU"),
    ("secret-env-assignment", "export STRIPE_SEC" + "RET=Q7wErT9" + "yUiOp2a"),
    ("secret-env-assignment", "SERVICE_ROLE_" + "KEY=Zq8Lm2Rt5" + "Vx9Kp3W"),
    ("secret-env-assignment", "MY_API_" + "KEY='Zq8Lm2Rt" + "5Vx9K'"),
    ("secret-env-assignment", "ACCESS_TOK" + "EN=Kp3Wn7Bc4" + "Hd6Jf1"),
    ("sendgrid-api-key", "key S" + "G." + "Ab3dE5gH7jK9mN1pQ2rS4t" + "." + "Uv6Wx8Yz0Ab3dE5gH7jK9mN1pQ2rS4tUv6Wx8Yz0Abc"),
]

# Code, references and placeholders: never a finding.
FALSE_POSITIVES = [
    "password = getPassword()",
    "password = form.password",
    "const password = form.values.password",
    "API_KEY=process.env.API_KEY",
    "token: string",
    "password: z.string().min(8)",
    "SERVICE_ROLE_KEY=$SERVICE_ROLE_KEY",
    "API_TOKEN=${{ secrets.API_TOKEN }}",
    "      SUPABASE_SERVICE_ROLE_KEY: ${{ secrets.SUPABASE_SERVICE_ROLE_KEY }}",
    'password=os.environ["DB_PASSWORD"]',
    "password=os.getenv('DB_PASSWORD')",
    "API_KEY=${API_KEY}",
    "password=your_password1",
    "password: changeme123",
    "PASSWORD=xxxxxxxx1",
    "password=<password1>",
    "SECRET_KEY=<your-secret-key>",
    "STRIPE_SECRET=your_stripe_secret_123",
    "pwd=$(pwd)",
    "password: Password",
    "passwordMinLength: 12345678",
    "password = hashedPassword123",
    "password = new_password_2",
    "const pwd = path.resolve(dir1)",
    "password=true",
    "SECRET_ARN=arn:aws:secretsmanager:us-east-1:123456789012:secret:app",
    "TOKEN_TTL=3600seconds1",
    url("am" + "qp", "guest:guest", "rabbitmq:5672"),
    url("red" + "is", ":redis", "redis:6379"),
    url("my" + "sql", "root:root", "mysql/app"),
    url("mongo" + "db", "user:<password>", "cluster0.abcde.mongodb.net"),
    url("mongo" + "db", "%s:%s", "%s/db"),
    url("mongo" + "db", "app:" + PW, "localhost/app"),
    url("red" + "is", "app:" + PW, "127.0.0.1:6379"),
    url("my" + "sql", "app:" + PW, "db.example.com/app"),
    "redis" + SCHEME + "localhost:6379",
    url("postgres" + "ql", "app:<password>", "db.internal.corp/app"),
    url("postgres", "app:${DB_PW}", "db.internal.corp/app"),
    url("postgres" + "ql", "%s:%s", "%s/app"),
    url("postgres", "app:" + PW, "db.example.com/app"),
    url("postgres", "postgres:postgres", "db:5432/app"),
]


def clean_env(home, **extra):
    """os.environ without harness settings; HOME and plugin data inside the test's temp dir."""
    e = {k: v for k, v in os.environ.items()
         if not k.startswith("HARNESS_")
         and k not in ("CLAUDE_PROJECT_DIR", "TICKET_STATE_ROOT", "CLAUDE_PLUGIN_ROOT", "CLAUDE_PLUGIN_DATA",
                       "CLAUDE_CODE_PLUGIN_CACHE_DIR", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL")}
    e.update(HOME=home, CLAUDE_PLUGIN_DATA=os.path.join(home, "plugin-data"), GIT_CONFIG_NOSYSTEM="1",
             GIT_TERMINAL_PROMPT="0")
    e.update(extra)
    return e


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


class ScanCase(unittest.TestCase):
    """self.cwd: an empty folder outside any repo (stdin mode reads the profile of the cwd's repo)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = os.path.realpath(self.tmp.name)
        self.home = os.path.join(self.base, "home")
        os.makedirs(self.home)
        self.cwd = os.path.join(self.base, "cwd")
        self.make_cwd()
        self.env = clean_env(self.home)

    def make_cwd(self):
        os.makedirs(self.cwd)

    def cli(self, args, stdin=None):
        """A real subprocess run: the CLI contract."""
        p = subprocess.run([sys.executable, TOOL, *args], cwd=self.cwd, input=stdin, env=self.env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        return p.returncode, p.stdout, p.stderr

    def scan(self, args, stdin=None):
        """main(args) in this process, with the same env, cwd and stdin as `cli`."""
        mod = load_module()
        out, err = io.StringIO(), io.StringIO()
        stdin_io = io.TextIOWrapper(io.BytesIO((stdin or "").encode("utf-8")), encoding="utf-8")
        old = os.getcwd()
        with mock.patch.dict(os.environ, self.env, clear=True), mock.patch.object(sys, "stdin", stdin_io), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            os.chdir(self.cwd)
            profile._CACHE.clear()
            try:
                rc = mod.main(list(args))
            finally:
                os.chdir(old)
                profile._CACHE.clear()
        return rc, out.getvalue(), err.getvalue()


class StdinTests(ScanCase):
    def test_each_type_detected_and_value_never_printed(self):
        """One CLI run over every type (fake_values and the S8 POSITIVES): exactly one
        `path:line: type` per line on stdout, the summary on stderr, no value (or its tail) anywhere."""
        rows = list(fake_values().items()) + POSITIVES
        text = "ok line\n" + "\n".join(line for _, line in rows) + "\n"
        rc, out, err = self.cli(["--stdin", "--path", "x.ts"], text)
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(out.splitlines(), ["x.ts:%d: %s" % (n, typ) for n, (typ, _) in enumerate(rows, 2)])
        self.assertIn("secret-scan: %d finding(s)" % len(rows), err)
        for typ, line in fake_values().items():
            value = line.split(" ", 1)[1] if " " in line else line
            for chunk in (value, value[-12:]):
                with self.subTest(typ=typ):
                    self.assertNotIn(chunk, out)
                    self.assertNotIn(chunk, err)
        for _, line in POSITIVES:
            secret = line.rsplit("=", 1)[-1] if "://" not in line else PW
            self.assertNotIn(secret[-8:], out + err)

    def test_clean_text(self):
        rc, out, err = self.cli(["--stdin"], "the sk_" + "live_ prefix alone is fine\npassword: \"${PASSWORD}\"\n")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out, "")
        self.assertIn("secret-scan: clean", err)

    def test_twilio_sid_without_token_context_is_not_flagged(self):
        rc, out, _ = self.scan(["--stdin"], "account " + "AC" + "0123456789abcdef" * 2 + "\n")
        self.assertEqual(rc, 0, out)

    def test_anon_jwt_skipped(self):
        anon = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "yb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0" + "." + "a" * 30
        rc, out, _ = self.scan(["--stdin"], "key " + anon + "\n")
        self.assertEqual(rc, 0, out)

    def test_local_and_placeholder_postgres_urls_skipped(self):
        pre = "postgres" + "://"
        for u in (pre + "postgres:postgres@localhost:5432/db", pre + "app:${DB_PASSWORD}@db.internal.corp/app",
                  pre + "app:" + "S3cr3tPw9" + "@db.example.com/app", pre + "app:" + "S3cr3tPw9" + "@127.0.0.1/app"):
            with self.subTest(url=u[:30]):
                rc, out, _ = self.scan(["--stdin"], "u " + u + "\n")
                self.assertEqual(rc, 0, out)

    def test_allow_marker(self):
        line = fake_values()["stripe-secret-key"] + "  # secret-scan: " + "allow"
        rc, out, _ = self.scan(["--stdin"], line + "\n")
        self.assertEqual(rc, 0, out)

    def test_placeholder_key_not_flagged(self):
        rc, out, _ = self.scan(["--stdin"], "sk_" + "test_" + "x" * 24 + "\n")
        self.assertEqual(rc, 0, out)

    def test_usage(self):
        self.assertEqual(self.cli([])[0], 2)
        self.assertEqual(self.scan(["--staged", "--worktree"])[0], 2)

    def test_env_name_on_stdin_skipped(self):
        rc, out, err = self.scan(["--stdin", "--path", ".env.local"], fake_values()["stripe-secret-key"])
        self.assertEqual(rc, 0)
        self.assertIn("skipped env file", err)


class RedactTests(unittest.TestCase):
    def test_redact_spans_and_literals(self):
        v = fake_values()
        key = v["aws-access-key-id"].split(" ", 1)[1]
        literal = "envValue" + "Q7x9Lm2Pz"
        text = "start\nusing " + key + " now\nvalue=" + literal + "\nend"
        out = SCAN.redact(text, [literal, "short"])
        self.assertNotIn(key, out)
        self.assertNotIn(literal, out)
        self.assertIn("[REDACTED aws-access-key-id]", out)
        self.assertIn("[REDACTED env value]", out)
        self.assertIn("start", out)
        self.assertIn("end", out)


@unittest.skipUnless(HAVE_GIT, "git not on PATH")
class GitModeTests(ScanCase):
    """self.cwd (= self.root) is a git repo with one commit (README.md), copied from a template
    built once per class."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._tmpl = tempfile.TemporaryDirectory()
        cls.template = os.path.join(os.path.realpath(cls._tmpl.name), "repo")
        os.makedirs(cls.template)
        env = clean_env(os.path.realpath(cls._tmpl.name))
        with open(os.path.join(cls.template, "README.md"), "w") as f:
            f.write("hello\n")
        for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "T"],
                     ["config", "commit.gpgsign", "false"], ["add", "-A"], ["commit", "-q", "-m", "base"]):
            subprocess.run(["git", *args], cwd=cls.template, env=env, check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls._tmpl.cleanup()
        super().tearDownClass()

    def make_cwd(self):
        shutil.copytree(self.template, self.cwd, symlinks=True)
        self.root = self.cwd

    def write(self, rel, text):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def profile(self, data):
        self.write(".claude/harness-profile.json", json.dumps(data))

    def test_worktree_tracked_and_untracked(self):
        v = fake_values()
        self.write("README.md", "hello\n" + v["aws-access-key-id"] + "\n")
        self.write("src/new.ts", "x\n" + v["google-api-key"] + "\n")
        self.write("node_modules/pkg/a.js", v["aws-access-key-id"] + "\n")
        self.write(".env.local", v["stripe-secret-key"] + "\n")
        rc, out, err = self.cli(["--worktree"])
        self.assertEqual(rc, 1, out + err)
        self.assertIn("README.md:2: aws-access-key-id", out)
        self.assertIn("src/new.ts:2: google-api-key", out)
        self.assertNotIn("node_modules", out)
        self.assertNotIn(".env.local:", out)
        self.assertIn(".env.local: skipped env file", err)

    def test_allow_file_globs(self):
        self.write("fixtures/a.txt", fake_values()["aws-access-key-id"] + "\n")
        self.write(".claude/secret-scan-allow.txt", "# fixtures\nfixtures/*\n")
        rc, out, _ = self.scan(["--worktree"])
        self.assertEqual(rc, 0, out)

    def test_allow_file_path_from_profile(self):
        self.write("fixtures/a.txt", fake_values()["aws-access-key-id"] + "\n")
        self.write("config/allow.txt", "fixtures/*\n")
        self.profile({"paths": {"secretAllow": "config/allow.txt"}})
        rc, out, _ = self.scan(["--worktree"])
        self.assertEqual(rc, 0, out)
        self.profile({"paths": {"secretAllow": "config/other.txt"}})
        rc, out, _ = self.scan(["--worktree"])
        self.assertEqual(rc, 1, out)
        self.assertIn("fixtures/a.txt:1: aws-access-key-id", out)

    def test_extra_patterns_from_profile(self):
        token = "acme" + "_tok_" + "Zq81Lm0Pw7Rt"
        self.profile({"secrets": {"extraPatterns": [
            {"name": "acme-token", "regex": r"\bacme_tok_[A-Za-z0-9]{12}\b"},
            {"name": "broken", "regex": "([unclosed"},
        ]}})
        rc, out, err = self.scan(["--stdin", "--path", "a.txt"], stdin="x " + token + "\n")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("a.txt:1: acme-token", out)
        self.assertNotIn(token, out + err)
        self.assertIn("extraPatterns broken has no valid regex; skipped", err)
        self.assertNotIn("unclosed", err)
        self.write("src/x.ts", "const t = '" + token + "';\n")
        rc, out, _ = self.scan(["--worktree"])
        self.assertEqual(rc, 1, out)
        self.assertIn("src/x.ts:1: acme-token", out)

    def test_staged_and_range(self):
        self.write("a.py", fake_values()["anthropic-api-key"] + "\n")
        git(self.root, "add", "a.py")
        rc, out, _ = self.scan(["--staged"])
        self.assertEqual(rc, 1)
        self.assertIn("a.py:1: anthropic-api-key", out)
        git(self.root, "commit", "-q", "-m", "add")
        rc, out, _ = self.scan(["--range", "HEAD~1..HEAD"])
        self.assertEqual(rc, 1)
        self.assertRegex(out, r"[0-9a-f]{10}:a\.py:1: anthropic-api-key")
        self.assertEqual(self.scan(["--range", "nope..HEAD"])[0], 2)

    def test_pure_rename_not_reported_but_added_line_is(self):
        v = fake_values()
        self.write("docs/old.md", "intro\n" + v["aws-access-key-id"] + "\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "history")
        os.makedirs(os.path.join(self.root, "docs", "v1"))
        git(self.root, "mv", "docs/old.md", "docs/v1/old.md")
        self.assertEqual(self.scan(["--staged"])[0], 0)
        self.assertEqual(self.scan(["--worktree", "--base", "HEAD"])[0], 0)
        git(self.root, "commit", "-q", "-m", "move")
        rc, out, _ = self.scan(["--range", "HEAD~1..HEAD"])
        self.assertEqual(rc, 0, out)
        self.write("docs/v1/old.md", "intro\n" + v["aws-access-key-id"] + "\n" + v["google-api-key"] + "\n")
        rc, out, _ = self.scan(["--worktree", "--base", "HEAD"])
        self.assertEqual(rc, 1, out)
        self.assertIn("docs/v1/old.md:3: google-api-key", out)
        self.assertNotIn("aws-access-key-id", out)

    def test_paths_skips_binary(self):
        with open(os.path.join(self.root, "b.bin"), "wb") as f:
            f.write(b"\0\1" + fake_values()["aws-access-key-id"].encode())
        rc, out, _ = self.scan(["--paths", "b.bin"])
        self.assertEqual(rc, 0, out)


# ---------------------------------------------------------------------------- S8 scanner types
class ScannerNewTypesTests(unittest.TestCase):
    def test_each_new_type_found(self):
        for typ, line in POSITIVES:
            with self.subTest(typ=typ, line=line[:14]):
                self.assertEqual(SCAN.find_types(line), [typ])

    def test_redaction_hides_each_new_value(self):
        for typ, line in POSITIVES:
            with self.subTest(typ=typ, line=line[:14]):
                out = SCAN.redact_line(line)
                self.assertIn("[REDACTED %s]" % typ, out)
                self.assertNotIn(PW, out)
                if SCHEME not in line:
                    self.assertNotIn(line[-6:], out)

    def test_fallback_postgres_still_found(self):
        line = "db " + url("postgres" + "ql", "app:" + PW, "db.internal.corp/app")
        self.assertEqual(_secrets.builtin_types(line), ["postgres-url-with-password"])

    def test_postgres_keeps_its_type_name(self):
        line = "db " + url("postgres" + "ql", "app:" + PW, "db.internal.corp/app")
        self.assertEqual(SCAN.find_types(line), ["postgres-url-password"])

    def test_one_type_per_line_when_a_sharper_type_matches(self):
        gh = "gh" + "p_" + "Zq8Lm2Rt5Vx9Kp3Wn7Bc4Hd6Jf1Gs0Yt3Ua"
        self.assertEqual(SCAN.find_types("GITHUB_TOK" + "EN=" + gh), ["github-token"])


class ScannerFalsePositiveTests(unittest.TestCase):
    def test_code_references_and_placeholders_not_reported(self):
        for line in FALSE_POSITIVES:
            with self.subTest(line=line):
                self.assertEqual(SCAN.find_types(line), [])

    def test_templated_postgres_url_not_reported(self):
        line = "`" + url("postgres" + "ql", "${u}:${cfg.Pw}", "${cfg.Host}:${p.port}/${p.db}") + "`"
        self.assertEqual(SCAN.find_types(line), [])

    def test_format_string_db_url_not_reported(self):
        self.assertEqual(SCAN.find_types(url("postgres" + "ql", "%s:%s", "%s:%d/%s")), [])


class BuiltinFallbackTests(unittest.TestCase):
    """hooks/_secrets.py BUILTIN: used when bin/secret-scan is missing or fails."""

    def test_new_types_in_fallback(self):
        for typ, line in POSITIVES:
            with self.subTest(typ=typ, line=line[:14]):
                self.assertEqual(_secrets.builtin_types(line), [typ])

    def test_resend_key_in_fallback(self):
        self.assertEqual(_secrets.builtin_types("key " + "re_" + "Ab12Cd34_" + "Ab3dE5gH7jK9mN1pQ2rS4tU6"),
                         ["resend-api-key"])

    def test_fallback_false_positives(self):
        for line in FALSE_POSITIVES:
            with self.subTest(line=line):
                self.assertEqual(_secrets.builtin_types(line), [])



# ---------------------------------------------------------------------------- C-31 pattern scope
TOKEN = "acme" + "_tok_" + "Zq81Lm0Pw7Rt"
TOKEN_RX = r"\bacme_tok_[A-Za-z0-9]{12}\b"


class ScopeTests(ScanCase):
    """secrets.extraPatterns[].scope: write, commit, prompt, egress (a name or a list)."""

    def make_cwd(self):
        os.makedirs(self.cwd)
        env = clean_env(self.base)
        for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "T"],
                     ["config", "commit.gpgsign", "false"], ["commit", "-q", "--allow-empty", "-m", "base"]):
            subprocess.run(["git", *args], cwd=self.cwd, env=env, check=True, capture_output=True)

    def profile(self, scope):
        entry = {"name": "acme-token", "regex": TOKEN_RX}
        if scope is not None:
            entry["scope"] = scope
        p = os.path.join(self.cwd, ".claude", "harness-profile.json")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            json.dump({"secrets": {"extraPatterns": [entry]}}, f)

    def found(self, *args):
        rc, out, err = self.scan(list(args), stdin="x " + TOKEN + "\n")
        self.assertNotIn(TOKEN, out + err)
        return rc == 1 and "acme-token" in out

    def test_prompt_scope_only_in_prompt(self):
        self.profile("prompt")
        self.assertTrue(self.found("--stdin", "--scope", "prompt"))
        self.assertFalse(self.found("--stdin"))                      # write by default
        self.assertFalse(self.found("--stdin", "--scope", "egress"))
        self.assertFalse(self.found("--stdin", "--scope", "commit"))

    def test_list_of_scopes(self):
        self.profile(["write", "egress"])
        self.assertTrue(self.found("--stdin"))
        self.assertTrue(self.found("--stdin", "--scope", "egress"))
        self.assertFalse(self.found("--stdin", "--scope", "prompt"))

    def test_commit_scope_in_staged_not_in_write(self):
        self.profile("commit")
        with open(os.path.join(self.cwd, "a.ts"), "w") as f:
            f.write("const t = '" + TOKEN + "';\n")
        subprocess.run(["git", "add", "a.ts"], cwd=self.cwd, env=self.env, check=True, capture_output=True)
        rc, out, _ = self.scan(["--staged"])
        self.assertEqual((rc, out.strip()), (1, "a.ts:1: acme-token"))
        self.assertFalse(self.found("--stdin"))
        rc, out, _ = self.scan(["--paths", "a.ts"])                    # an audit runs every scope
        self.assertEqual((rc, out.strip()), (1, "a.ts:1: acme-token"))

    def test_no_scope_applies_everywhere(self):
        self.profile(None)
        for scope in ("write", "commit", "prompt", "egress"):
            with self.subTest(scope=scope):
                self.assertTrue(self.found("--stdin", "--scope", scope))

    def test_unknown_scope_applies_everywhere_with_a_note(self):
        for bad in ("everywhere", ["prompt", "bogus"], [], 3):
            with self.subTest(bad=bad):
                self.profile(bad)
                rc, out, err = self.scan(["--stdin", "--scope", "prompt"], stdin="x " + TOKEN + "\n")
                self.assertEqual(rc, 1, out + err)
                self.assertIn("extraPatterns acme-token has an unknown scope; applied everywhere", err)
                self.assertTrue(self.found("--stdin"))

    def test_bad_scope_flag_is_a_usage_error(self):
        self.assertEqual(self.scan(["--stdin", "--scope", "bogus"], stdin="x\n")[0], 2)

    def test_hook_scope_from_label(self):
        self.assertEqual(_secrets.scope_of("<prompt>"), "prompt")
        self.assertEqual(_secrets.scope_of("<WebFetch-url>"), "egress")
        self.assertEqual(_secrets.scope_of("<WebSearch-query>"), "egress")
        self.assertEqual(_secrets.scope_of("<curl-args>"), "egress")
        self.assertEqual(_secrets.scope_of("<text>"), "write")

    def secret_types(self, label, scanner=None):
        extra = {"HARNESS_SECRET_SCAN": scanner} if scanner else {}
        with mock.patch.dict(os.environ, dict(self.env, **extra), clear=True):
            profile._CACHE.clear()
            try:
                return _secrets.secret_types("x " + TOKEN, self.cwd, label)
            finally:
                profile._CACHE.clear()

    def test_hooks_pass_the_scope_to_the_scanner(self):
        self.profile("prompt")
        self.assertEqual(self.secret_types("<prompt>"), ["acme-token"])
        self.assertEqual(self.secret_types("<WebFetch-url>"), [])
        self.assertEqual(self.secret_types("<curl-args>"), [])

    def test_fallback_set_honours_the_scope(self):
        self.profile("egress")
        missing = os.path.join(self.base, "no-scanner")
        self.assertEqual(self.secret_types("<WebFetch-url>", missing), ["acme-token"])
        self.assertEqual(self.secret_types("<prompt>", missing), [])

    def test_prompt_hook_and_write_hook_follow_the_scope(self):
        self.profile("prompt")
        hook_env = dict(self.env, CLAUDE_PROJECT_DIR=self.cwd, HARNESS_SWITCHES="defaults")
        p = subprocess.run([sys.executable, os.path.join(HOOKS, "prompt-secrets.py")],
                           input=json.dumps({"prompt": "use " + TOKEN, "cwd": self.cwd}), env=hook_env,
                           capture_output=True, text=True, timeout=60)
        self.assertIn("acme-token", p.stdout)
        p = subprocess.run([sys.executable, os.path.join(HOOKS, "detect-secrets.py")],
                           input=json.dumps({"tool_name": "Write", "cwd": self.cwd, "tool_input": {
                               "file_path": os.path.join(self.cwd, "a.ts"), "content": "t = " + TOKEN}}),
                           env=hook_env, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.stdout, "")
        self.assertNotIn(TOKEN, p.stdout + p.stderr)


# ---------------------------------------------------------------------------- C-50 fallback set
class FallbackKeyShapesTests(unittest.TestCase):
    def test_twilio_api_key_sid_and_trello_token_in_fallback(self):
        v = fake_values()
        for typ in ("twilio-api-key-sid", "trello-token"):
            with self.subTest(typ=typ):
                self.assertEqual(_secrets.builtin_types(v[typ]), [typ])
                self.assertEqual(SCAN.find_types(v[typ]), [typ])

    def test_look_alikes_not_in_fallback(self):
        for line in ("SK" + "0123456789abcdef" * 2 + "0", "sk " + "SK" + "0123456789ABCDEF" * 2,
                     "AT" + "TA" + "0123456789abcdef" * 3, "AT" + "TA" + "x" * 64):
            with self.subTest(line=line[:8]):
                self.assertEqual(_secrets.builtin_types(line), [])


if __name__ == "__main__":
    unittest.main()
