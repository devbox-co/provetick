"""Tests for cost per ticket, per-role cost and the context nudge: harness_lib.stats
(track_ticket_cost, ticket_key, note_session_ticket, transcript_usage, estimate_usd),
bin/harness-statusline and hooks/subagent-stop.py.

Every test runs with HOME, CLAUDE_PLUGIN_DATA and CLAUDE_PROJECT_DIR in a temp dir, so nothing
reaches ~/.claude or the real plugin data.

Run:  cd plugins/harness && python3 -m unittest tests.test_cost -v
"""

import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))   # tests live in dev/tests
BIN = os.path.join(PLUGIN, "bin")
HOOKS = os.path.join(PLUGIN, "hooks")
sys.path.insert(0, os.path.join(PLUGIN, "lib"))
from harness_lib import hookio, stats  # noqa: E402

WARN = "⚠"


def ticket_file(root, tid, owner="me", status="active", mode="standard"):
    d = os.path.join(root, "docs", "work", "active")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, tid + ".md"), "w") as fh:
        fh.write("---\nid: %s\nowner: %s\nstatus: %s\nmode: %s\n---\n# body\n" % (tid, owner, status, mode))


class CostBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cost-test-")
        self.root = os.path.join(self.tmp, "proj")
        os.makedirs(os.path.join(self.root, ".claude"))
        with open(os.path.join(self.root, ".claude", "switches.local.json"), "w") as fh:
            json.dump({"ticket_owner": "me"}, fh)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        os.makedirs(os.path.join(self.tmp, "home"))
        self.env = {"HOME": os.path.join(self.tmp, "home"), "CLAUDE_PLUGIN_DATA": self.data,
                    "CLAUDE_PROJECT_DIR": self.root, "HARNESS_SWITCHES": "defaults",
                    "PYTHONDONTWRITEBYTECODE": "1"}
        self.envp = mock.patch.dict(os.environ, self.env)
        self.envp.start()
        os.environ.pop("CLAUDE_CODE_SESSION_ID", None)
        self.saved_root = list(hookio._ROOT_OVERRIDE)
        hookio.set_switch_root(self.root)

    def tearDown(self):
        self.envp.stop()
        hookio._ROOT_OVERRIDE[:] = self.saved_root
        shutil.rmtree(self.tmp, ignore_errors=True)

    def events(self, kind=None):
        out = []
        d = os.path.join(self.data, "stats")
        for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if name.startswith("events-"):
                with open(os.path.join(d, name)) as fh:
                    out += [json.loads(ln) for ln in fh if ln.strip()]
        return [e for e in out if kind is None or e["kind"] == kind]

    def all_data_text(self):
        text = ""
        for dirpath, _, files in os.walk(self.data):
            for name in files:
                with open(os.path.join(dirpath, name), errors="replace") as fh:
                    text += fh.read()
        return text

    def statusline(self, payload, extra_env=None):
        env = dict(os.environ)
        env.update(extra_env or {})
        r = subprocess.run([sys.executable, os.path.join(BIN, "harness-statusline")],
                           input=json.dumps(payload), capture_output=True, text=True, env=env,
                           cwd=self.root, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def payload(self, usd, session="sess-1", pct=None):
        p = {"session_id": session, "model": {"display_name": "Opus"},
             "cost": {"total_cost_usd": usd}, "workspace": {"current_dir": self.root}}
        if pct is not None:
            p["context_window"] = {"used_percentage": pct}
        return p


class TicketKeyTests(CostBase):
    def test_key_is_salted_stable_and_never_the_id(self):
        a = stats.ticket_key("T-123", self.root)
        self.assertRegex(a, r"^[0-9a-f]{12}$")
        self.assertEqual(a, stats.ticket_key("T-123", self.root))
        self.assertNotEqual(a, stats.ticket_key("T-124", self.root))
        self.assertNotEqual(a, stats.short_hash("T-123"))              # not an unsalted hash
        salt = os.path.join(self.data, "stats", "ticket-salt")
        self.assertEqual(os.stat(salt).st_mode & 0o777, 0o600)
        os.remove(salt)
        self.assertNotEqual(a, stats.ticket_key("T-123", self.root))   # another install, another key
        for bad in ("", "T 1", "../T-1", "T-1; rm", None, 12, "T-" + "1" * 21):
            self.assertIsNone(stats.ticket_key(bad, self.root), bad)

    def test_ticket_cost_allowlist(self):
        c = stats.clean_event
        good = {"mode": "lean", "usd_delta": 0.5, "ticket": "0123456789ab"}
        self.assertEqual(c("ticket_cost", good), good)
        self.assertIsNone(c("ticket_cost", dict(good, ticket="T-123")))
        self.assertIsNone(c("ticket_cost", dict(good, ticket="0123456789abc")))
        self.assertIsNone(c("ticket_cost", dict(good, mode="turbo")))
        self.assertIsNone(c("ticket_cost", dict(good, usd_delta=-1)))
        self.assertIsNone(c("ticket_cost", dict(good, usd_delta=float("inf"))))
        self.assertNotIn("title", c("ticket_cost", dict(good, title="Fix login")))
        run = c("agent_run", {"agent_type": "harness:worker", "model": "claude-sonnet-5-5",
                              "seconds": 42, "in_tokens": 10, "out_tokens": 20,
                              "cache_read_tokens": 30, "cache_write_tokens": 40, "prompt": "x"})
        self.assertEqual(set(run), {"agent_type", "model", "seconds", "in_tokens", "out_tokens",
                                    "cache_read_tokens", "cache_write_tokens"})
        self.assertNotIn("in_tokens", c("agent_run", {"agent_type": "worker", "in_tokens": True}))
        self.assertNotIn("in_tokens", c("agent_run", {"agent_type": "worker", "in_tokens": 1.5}))
        self.assertNotIn("seconds", c("agent_run", {"agent_type": "worker", "seconds": -1}))


class TrackTicketCostTests(CostBase):
    """attribute_ticket_cost is the writer (the Stop hook since 0.3.2); track_ticket_cost, the
    status line's call, only reads."""

    def test_status_line_call_only_reads(self):
        self.assertIsNone(stats.track_ticket_cost("s1", 0.40, "T-1", "lean", self.root))
        self.assertEqual(self.events("ticket_cost"), [])
        stats.attribute_ticket_cost("s1", 0.40, "T-1", "lean", self.root)
        self.assertAlmostEqual(stats.track_ticket_cost("s2", 9.0, "T-1", "lean", self.root), 0.40)
        self.assertEqual(len(self.events("ticket_cost")), 1)

    def test_deltas_are_attributed_and_flushed_on_throttle(self):
        f = stats.attribute_ticket_cost
        self.assertAlmostEqual(f("s1", 0.40, "T-1", "lean", self.root), 0.40)
        evs = self.events("ticket_cost")
        self.assertEqual([(e["mode"], e["usd_delta"]) for e in evs], [("lean", 0.4)])
        self.assertAlmostEqual(f("s1", 1.00, "T-1", "lean", self.root), 1.00)   # shown at once
        self.assertEqual(len(self.events("ticket_cost")), 1)                       # throttled
        self.assertAlmostEqual(f("s1", 1.50, "T-1", "lean", self.root, min_seconds=0), 1.50)
        self.assertEqual([e["usd_delta"] for e in self.events("ticket_cost")], [0.4, 1.1])
        self.assertEqual(self.events("ticket_cost")[0]["ticket"], stats.ticket_key("T-1", self.root))

    def test_switching_ticket_flushes_the_old_one_first(self):
        f = stats.attribute_ticket_cost
        f("s1", 0.10, "T-1", "lean", self.root)
        f("s1", 0.30, "T-1", "lean", self.root)              # 0.20 pending on T-1
        self.assertAlmostEqual(f("s1", 0.50, "T-2", "strict", self.root), 0.20)
        got = [(e["ticket"], e["mode"], e["usd_delta"]) for e in self.events("ticket_cost")]
        k1, k2 = stats.ticket_key("T-1", self.root), stats.ticket_key("T-2", self.root)
        self.assertEqual(got, [(k1, "lean", 0.1), (k1, "lean", 0.2)])   # T-2's 0.20 is pending
        self.assertNotEqual(k1, k2)

    def test_two_sessions_add_up_and_a_reset_counts_from_zero(self):
        f = stats.attribute_ticket_cost
        f("s1", 1.0, "T-1", "lean", self.root)
        self.assertAlmostEqual(f("s2", 0.5, "T-1", "lean", self.root), 1.5)
        self.assertAlmostEqual(f("s1", 0.2, "T-1", "lean", self.root), 1.7)   # process restart

    def test_no_ticket_attributes_nothing(self):
        f = stats.attribute_ticket_cost
        self.assertIsNone(f("s1", 2.0, None, "lean", self.root))
        self.assertAlmostEqual(f("s1", 2.5, "T-1", "lean", self.root), 0.5)  # only the increase
        self.assertEqual([e["usd_delta"] for e in self.events("ticket_cost")], [0.5])

    def test_quiet_session_is_flushed_by_another(self):
        f = stats.attribute_ticket_cost
        f("s1", 0.10, "T-1", "lean", self.root)
        f("s1", 0.12, "T-1", "lean", self.root)                 # 0.02 pending
        later = stats._now() + datetime.timedelta(hours=2)
        with mock.patch.object(stats, "_now", return_value=later):
            f("s2", 0.01, "T-2", "lean", self.root)
        deltas = sorted(e["usd_delta"] for e in self.events("ticket_cost"))
        self.assertEqual(deltas, [0.02, 0.1])           # s2's 0.01 is under min_delta: pending

    def test_bad_input_and_stats_off(self):
        f = stats.attribute_ticket_cost
        for usd in ("1", None, True, float("nan"), -1):
            self.assertIsNone(f("s1", usd, "T-1", "lean", self.root))
        self.assertIsNone(f("", 1.0, "T-1", "lean", self.root))
        with mock.patch.object(stats, "enabled", return_value=False):     # switch stats off
            self.assertIsNone(f("s9", 3.0, "T-1", "lean", self.root))
            self.assertFalse(stats.note_session_ticket(self.root, "T-1", session_id="s9"))
        self.assertEqual(self.events("ticket_cost"), [])
        self.assertFalse(os.path.exists(os.path.join(stats.stats_dir(), stats.TICKET_COST_FILE)))
        self.assertFalse(os.path.exists(os.path.join(self.data, stats.SESSION_TICKET_FILE)))

    def test_stats_off_in_the_switch_file_writes_no_local_cost_file(self):
        with open(os.path.join(self.root, ".claude", "switches.local.json"), "w") as fh:
            json.dump({"ticket_owner": "me", "stats": "off"}, fh)
        with mock.patch.dict(os.environ, {"HARNESS_SWITCHES": ""}):
            self.assertIsNone(stats.attribute_ticket_cost("s9", 3.0, "T-1", "lean", self.root))
            self.assertFalse(stats.note_session_ticket(self.root, "T-1", session_id="s9"))
        self.assertEqual(self.all_data_text(), "")

    def test_unknown_mode_becomes_lean_and_raw_ids_never_reach_stats(self):
        stats.attribute_ticket_cost("raw-session-id", 0.3, "T-777", "turbo", self.root)
        self.assertEqual(self.events("ticket_cost")[0]["mode"], "lean")
        stats_text = ""
        for name in os.listdir(os.path.join(self.data, "stats")):
            with open(os.path.join(self.data, "stats", name), errors="replace") as fh:
                stats_text += fh.read()
        self.assertNotIn("T-777", stats_text)
        self.assertNotIn("raw-session-id", stats_text)


class SessionMarkerTests(CostBase):
    def test_marker_round_trip_and_root_match(self):
        self.assertFalse(stats.note_session_ticket(self.root, "T-5"))        # no session env
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_SESSION_ID": "sess-x"}):
            self.assertTrue(stats.note_session_ticket(self.root, "T-5"))
        self.assertEqual(stats.session_ticket("sess-x", self.root), "T-5")
        self.assertIsNone(stats.session_ticket("sess-y", self.root))
        self.assertIsNone(stats.session_ticket("sess-x", self.tmp))          # another checkout
        self.assertFalse(stats.note_session_ticket(self.root, "../etc", session_id="sess-x"))
        with open(os.path.join(self.data, stats.SESSION_TICKET_FILE)) as fh:
            self.assertNotIn("sess-x", fh.read())
        old = stats._now() + datetime.timedelta(days=4)
        with mock.patch.object(stats, "_now", return_value=old):
            self.assertIsNone(stats.session_ticket("sess-x", self.root))     # expired


class TranscriptUsageTests(CostBase):
    def write_transcript(self, rows):
        path = os.path.join(self.tmp, "agent.jsonl")
        with open(path, "w") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
            fh.write("not json\n")
        return path

    def rows(self):
        usage = {"input_tokens": 100, "output_tokens": 50, "cache_read_input_tokens": 1000,
                 "cache_creation_input_tokens": 200}
        return [
            {"type": "user", "timestamp": "2026-12-06T10:00:00.000Z",
             "message": {"role": "user", "content": "secret prompt text"}},
            {"type": "assistant", "timestamp": "2026-12-06T10:00:05.000Z",
             "message": {"id": "m1", "model": "claude-sonnet-5-5", "usage": usage,
                         "content": [{"type": "text", "text": "part 1"}]}},
            {"type": "assistant", "timestamp": "2026-12-06T10:00:06.000Z",     # same reply, split
             "message": {"id": "m1", "model": "claude-sonnet-5-5", "usage": usage,
                         "content": [{"type": "tool_use", "name": "Read"}]}},
            {"type": "assistant", "timestamp": "2026-12-06T10:01:30.000Z",
             "message": {"id": "m2", "model": "<synthetic>", "usage": usage}},
        ]

    def test_counts_once_per_message_and_keeps_no_text(self):
        u = stats.transcript_usage(self.write_transcript(self.rows()))
        # m1 counted once (sonnet 5.5: 100 x $2 + 50 x $10 + 1000 x $0.10 + 200 x $2.50 per MTok);
        # m2 is <synthetic>: its tokens count, it has no price and does not make the sum partial
        # (Claude Code writes it itself; real ones carry zero usage)
        self.assertEqual(u, {"model": "claude-sonnet-5-5", "seconds": 90, "in_tokens": 200,
                             "out_tokens": 100, "cache_read_tokens": 2000,
                             "cache_write_tokens": 400, "usd": 0.0013})
        self.assertEqual(stats.transcript_usage(os.path.join(self.tmp, "missing.jsonl")), {})
        self.assertEqual(stats.transcript_usage(None), {})

    def test_estimate_usd(self):
        e = stats.estimate_usd
        self.assertAlmostEqual(e("claude-sonnet-5-5", 1e6, 1e6, 1e6, 1e6), 2 + 10 + 0.1 + 2.5)
        self.assertAlmostEqual(e("claude-opus-4-5-20251101", out_tokens=1e6), 25.0)
        self.assertAlmostEqual(e("claude-opus-5-5[1m]", in_tokens=1e6), 4.0)
        # Mythos rows of the pricing page (read 2026-12-08): 5.2 $8 / $10 / $0.20 / $40,
        # 5.1 $10 / $12.50 / $0.25 / $50, 5 $10 / $12.50 / $1 / $50 (input, 5m write, read, output)
        self.assertAlmostEqual(e("claude-mythos-5-2", 1e6, 1e6, 1e6, 1e6), 8 + 40 + 0.20 + 10)
        self.assertAlmostEqual(e("claude-mythos-5-1[1m]", 1e6, 1e6, 1e6, 1e6), 10 + 50 + 0.25 + 12.5)
        self.assertAlmostEqual(e("claude-mythos-5", 1e6, 1e6, 1e6, 1e6), 10 + 50 + 1 + 12.5)
        self.assertEqual(stats.v_model("claude-mythos-5-2"), "claude-mythos-5-2")
        self.assertEqual(stats.v_model("mythos"), "mythos")
        self.assertIsNone(e("claude-opus-4-1", 1e6))      # not priced: older, dearer family
        self.assertIsNone(e("gpt-x", 1e6))
        self.assertIsNone(e(None, 1e6))

    def test_estimate_usd_long_prompt_tier(self):
        e = stats.estimate_usd
        # Claude Haiku 5.5: $0.10 / $0.125 / $0.01 / $0.50 up to 100,000 prompt tokens, above that
        # $0.50 / $0.625 / $0.05 / $2.50 for the whole request
        self.assertAlmostEqual(e("claude-haiku-5-5", 1e6, 1e6, 1e6, 1e6, prompt_tokens=100000),
                               0.10 + 0.50 + 0.01 + 0.125)
        self.assertAlmostEqual(e("claude-haiku-5-5", 1e6, 1e6, 1e6, 1e6, prompt_tokens=100001),
                               0.50 + 2.50 + 0.05 + 0.625)
        self.assertAlmostEqual(e("claude-haiku-5-5", in_tokens=1e6), 0.10)   # sums: base rate
        self.assertAlmostEqual(e("claude-sonnet-5-5", in_tokens=1e6, prompt_tokens=900000), 2.0)
        for key, (threshold, rates) in stats.LONG_PROMPT_PRICES.items():
            self.assertIn(key, stats.PRICES)
            self.assertEqual(len(rates), 4)
            self.assertGreater(threshold, 0)

    def test_each_request_picks_its_own_tier(self):
        """A haiku-5-5 run with one request over 100,000 prompt tokens (input + cache read +
        cache write) and one at exactly 100,000: only the first pays the long-prompt rates."""
        def msg(mid, inp, read, write, out):
            return {"type": "assistant", "timestamp": "2026-12-06T10:00:0%dZ" % len(mid),
                    "message": {"id": mid, "model": "claude-haiku-5-5",
                                "usage": {"input_tokens": inp, "cache_read_input_tokens": read,
                                          "cache_creation_input_tokens": write,
                                          "output_tokens": out}}}
        rows = [msg("big", 20000, 70000, 10001, 4000),       # prompt 100,001: long tier
                msg("base1", 20000, 70000, 10000, 4000)]     # prompt 100,000: base tier
        u = stats.transcript_usage(self.write_transcript(rows))
        big = (20000 * 0.50 + 70000 * 0.05 + 10001 * 0.625 + 4000 * 2.50) / 1e6
        base = (20000 * 0.10 + 70000 * 0.01 + 10000 * 0.125 + 4000 * 0.50) / 1e6
        self.assertAlmostEqual(u["usd"], round(big + base, 4))
        self.assertEqual(u["in_tokens"], 40000)
        self.assertGreater(u["usd"], stats.estimate_usd("claude-haiku-5-5", 40000, 8000, 140000, 20001))
        path = self.write_transcript(rows)
        payload = {"agent_type": "harness:scout", "agent_transcript_path": path,
                   "stop_hook_active": False, "cwd": self.root}
        r = subprocess.run([sys.executable, os.path.join(HOOKS, "subagent-stop.py")],
                           input=json.dumps(payload), capture_output=True, text=True,
                           env=dict(os.environ), cwd=self.root, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        run = self.events("agent_run")[-1]
        self.assertAlmostEqual(run["usd"], round(big + base, 4))
        now = datetime.datetime.now(datetime.timezone.utc)
        roles = stats.summarize(now - datetime.timedelta(days=1), now + datetime.timedelta(days=1)
                                )["metrics"]["role_cost"]["by_type"]
        self.assertAlmostEqual(roles["harness:scout"]["usd"], round(big + base, 4))
        self.assertEqual(roles["harness:scout"]["priced_runs"], 1)

    def test_a_call_on_an_unpriced_model_makes_the_run_partial(self):
        def msg(mid, model, tokens):
            return {"type": "assistant", "timestamp": "2026-12-06T10:00:01Z",
                    "message": {"id": mid, "model": model,
                                "usage": {"input_tokens": tokens, "output_tokens": tokens}}}
        mixed = [msg("a", "claude-sonnet-5-5", 1000), msg("b", "claude-opus-4-1", 1000)]
        u = stats.transcript_usage(self.write_transcript(mixed))
        self.assertNotIn("usd", u)
        self.assertIs(u["usd_partial"], True)
        self.assertEqual(u["in_tokens"], 2000)
        zero = [msg("a", "claude-sonnet-5-5", 1000), msg("b", "<synthetic>", 0)]
        u = stats.transcript_usage(self.write_transcript(zero))     # no tokens, no cost: priced
        self.assertNotIn("usd_partial", u)
        self.assertAlmostEqual(u["usd"], round((1000 * 2 + 1000 * 10) / 1e6, 4))
        path = self.write_transcript(mixed)
        payload = {"agent_type": "harness:scout", "agent_transcript_path": path,
                   "stop_hook_active": False, "cwd": self.root}
        r = subprocess.run([sys.executable, os.path.join(HOOKS, "subagent-stop.py")],
                           input=json.dumps(payload), capture_output=True, text=True,
                           env=dict(os.environ), cwd=self.root, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        run = self.events("agent_run")[-1]
        self.assertIs(run["usd_partial"], True)
        self.assertNotIn("usd", run)
        now = datetime.datetime.now(datetime.timezone.utc)
        roles = stats.summarize(now - datetime.timedelta(days=1), now + datetime.timedelta(days=1)
                                )["metrics"]["role_cost"]["by_type"]
        self.assertEqual(roles["harness:scout"], {"runs": 1, "seconds": 0, "usd": 0.0, "priced_runs": 0})

    def test_one_hour_cache_writes_pay_their_rate(self):
        usage = {"input_tokens": 1000, "output_tokens": 100, "cache_read_input_tokens": 0,
                 "cache_creation_input_tokens": 3000,
                 "cache_creation": {"ephemeral_5m_input_tokens": 1000, "ephemeral_1h_input_tokens": 2000}}
        # opus 5.5: input $4, 5-minute write $5, 1-hour write $8 (2 x $4), output $20 per MTok
        self.assertAlmostEqual(stats.request_usd("claude-opus-5-5", usage),
                               (1000 * 4 + 1000 * 5 + 2000 * 8 + 100 * 20) / 1e6)
        # haiku 5.5 over 100,000 prompt tokens: the 1-hour write is 2 x $0.50
        big = dict(usage, cache_read_input_tokens=100000)
        self.assertAlmostEqual(stats.request_usd("claude-haiku-5-5", big),
                               (1000 * 0.5 + 1000 * 0.625 + 2000 * 1.0 + 100000 * 0.05 + 100 * 2.5) / 1e6)
        odd = dict(usage, cache_creation={"ephemeral_1h_input_tokens": 99999})     # capped at the writes
        self.assertAlmostEqual(stats.request_usd("claude-opus-5-5", odd),
                               (1000 * 4 + 3000 * 8 + 100 * 20) / 1e6)
        self.assertAlmostEqual(stats.request_usd("claude-opus-5-5", dict(usage, cache_creation="x")),
                               (1000 * 4 + 3000 * 5 + 100 * 20) / 1e6)

    def test_subagent_stop_records_usage(self):
        path = self.write_transcript(self.rows())
        payload = {"agent_type": "harness:worker", "agent_transcript_path": path,
                   "stop_hook_active": False, "cwd": self.root, "last_assistant_message": "ok"}
        r = subprocess.run([sys.executable, os.path.join(HOOKS, "subagent-stop.py")],
                           input=json.dumps(payload), capture_output=True, text=True,
                           env=dict(os.environ), cwd=self.root, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        runs = self.events("agent_run")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["agent_type"], "harness:worker")
        self.assertEqual(runs[0]["model"], "claude-sonnet-5-5")
        self.assertEqual(runs[0]["seconds"], 90)
        self.assertEqual(runs[0]["out_tokens"], 100)
        self.assertNotIn("secret prompt", self.all_data_text())
        self.assertNotIn("part 1", self.all_data_text())


class StatuslineCostTests(CostBase):
    def test_ticket_cost_and_context_shown(self):
        ticket_file(self.root, "T-3", mode="standard")
        out = self.statusline(self.payload(0.25, pct=12))
        # since 0.3.2 the status line writes no cost (the Stop hook does): the ticket shows bare
        # until a stop has attributed cost to it
        self.assertEqual(out.split(" · ")[1:4], ["$0.25", "T-3", "ctx 12%"])
        stats.attribute_ticket_cost("sess-1", 1.00, "T-3", "standard", self.root)
        out = self.statusline(self.payload(1.00, pct=40))
        self.assertIn("T-3 $1.00", out)
        self.assertIn(WARN + " ctx 40% consider /compact or a scout", out)
        out = self.statusline(self.payload(1.00, pct=39.6))
        self.assertIn(WARN + " ctx 40% consider", out)
        self.assertIn("ctx 39%", self.statusline(self.payload(1.00, pct=39.4)))
        evs = self.events("ticket_cost")
        self.assertEqual([(e["mode"], e["usd_delta"]) for e in evs], [("standard", 1.0)])

    def test_context_degrades_gracefully(self):
        for cw in (None, {}, {"used_percentage": None}, {"used_percentage": "50"},
                   {"used_percentage": True}, {"used_percentage": 250}, "x"):
            p = self.payload(0.1)
            if cw is not None:
                p["context_window"] = cw
            out = self.statusline(p)
            self.assertNotIn("ctx", out, cw)
            self.assertIn("$0.10", out)

    def test_marker_beats_newest_ticket(self):
        ticket_file(self.root, "T-1", mode="strict")
        ticket_file(self.root, "T-9", mode="lean")
        self.assertIn("T-9", self.statusline(self.payload(0.1, session="sess-a")))
        stats.note_session_ticket(self.root, "T-1", session_id="sess-a")
        stats.attribute_ticket_cost("sess-a", 0.10, "T-1", "strict", self.root)
        out = self.statusline(self.payload(0.2, session="sess-a"))
        self.assertIn("T-1 $0.10", out)
        self.assertNotIn("T-9", out)
        self.assertIn("T-9", self.statusline(self.payload(0.1, session="sess-b")))
        ticket_file(self.root, "T-1", status="done", mode="strict")          # closed: fall back
        self.assertIn("T-9", self.statusline(self.payload(0.3, session="sess-a")))

    def test_no_session_or_no_cost_shows_bare_ticket(self):
        ticket_file(self.root, "T-4")
        p = self.payload(0.5)
        del p["session_id"]
        self.assertIn(" · T-4", self.statusline(p))
        self.assertEqual(self.events("ticket_cost"), [])


if __name__ == "__main__":
    unittest.main()
