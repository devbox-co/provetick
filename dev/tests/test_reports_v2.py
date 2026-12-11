"""Tests for the 0.3.2 report and stats data: crash lines the old ERROR_RE dropped, crash context
(rule, decision, Claude Code version, duration), hook timeouts and non-zero exits read from the
transcript, per-hook timings, the main-session cost recorded at Stop, the project name from the
repo, "outdated" against the newest release, the "unknown" agent runs, escalations, and the
dashboard v2 (headline cost, data gaps, version spread, report age, filters).

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_reports_v2.py' -v
"""

import datetime
import json
import os
import re
import subprocess
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_stats import (Base, BIN, PLUGIN, HAVE_OPENSSL, HAVE_ADMIN, TEAM_ONLY,  # noqa: E402
                        load_report_module, ts, _now_utc, write_profile)
from harness_lib import errors, hookio, stats  # noqa: E402

HOOKS = os.path.join(PLUGIN, "hooks")


class _PatternTimeout(Exception):
    """Same shape as hooks/_guard_bash.py's private timeout class (leading underscore)."""


def crash_fixture(at, error="_PatternTimeout"):
    """A crash line shaped like the real ones the old ERROR_RE dropped (made-up values)."""
    return {"at": at, "component": "guard-bash:hardStops-timeout", "error": error,
            "event": "PreToolUse", "tool": "Bash", "os": "Darwin", "os_release": "23.0.0",
            "python": "3.9.6", "version": "0.2.0", "where": "_guard_bash.py:525",
            "frames": [{"file": "hooks/_guard_bash.py", "func": "_search_stops", "line": 2490},
                       {"file": "hooks/_guard_bash.py", "func": "_on_alarm", "line": 525}]}


def usage(i=100, o=50, r=1000, w=200):
    return {"input_tokens": i, "output_tokens": o, "cache_read_input_tokens": r,
            "cache_creation_input_tokens": w}


def main_rows():
    """A main-session transcript: two priced replies (one split in two entries), a sidechain
    reply (an old-style subagent entry: role cost, not session cost), a guard-bash timeout, a
    completion-gate exit 1 and a project hook's exit (not a harness hook: ignored)."""
    return [
        {"type": "user", "timestamp": "2026-12-06T10:00:00.000Z", "version": "2.1.340",
         "message": {"role": "user", "content": "secret prompt text"}},
        {"type": "assistant", "timestamp": "2026-12-06T10:00:05.000Z", "version": "2.1.340",
         "message": {"id": "m1", "model": "claude-sonnet-5-5", "usage": usage(),
                     "content": [{"type": "text", "text": "part 1"}]}},
        {"type": "assistant", "timestamp": "2026-12-06T10:00:06.000Z", "version": "2.1.340",
         "message": {"id": "m1", "model": "claude-sonnet-5-5", "usage": usage(),
                     "content": [{"type": "tool_use", "name": "Bash"}]}},
        {"type": "assistant", "isSidechain": True, "timestamp": "2026-12-06T10:00:07.000Z",
         "message": {"id": "s1", "model": "claude-sonnet-5-5", "usage": usage(10 ** 6, 0, 0, 0)}},
        {"type": "attachment", "timestamp": "2026-12-06T10:00:08.000Z",
         "attachment": {"type": "hook_cancelled", "hookEvent": "PreToolUse", "hookName": "PreToolUse:Bash",
                        "command": 'python3 "${CLAUDE_PLUGIN_ROOT}/hooks/guard-bash.py"',
                        "durationMs": 15003, "timedOut": True, "timeoutMs": 15000}},
        {"type": "attachment", "timestamp": "2026-12-06T10:00:09.000Z",
         "attachment": {"type": "hook_non_blocking_error", "hookEvent": "Stop", "hookName": "Stop",
                        "command": 'python3 "${CLAUDE_PLUGIN_ROOT}/hooks/completion-gate.py"',
                        "durationMs": 120, "exitCode": 1, "stderr": "secret stderr text"}},
        {"type": "attachment", "timestamp": "2026-12-06T10:00:09.500Z",
         "attachment": {"type": "hook_non_blocking_error", "hookEvent": "Stop", "hookName": "Stop",
                        "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/mine.sh',
                        "durationMs": 10, "exitCode": 2}},
        {"type": "assistant", "timestamp": "2026-12-06T10:01:00.000Z", "version": "2.1.340",
         "message": {"id": "m2", "model": "claude-sonnet-5-5", "usage": usage()}},
    ]


# sonnet 5.5: 100 x $2 + 50 x $10 + 1000 x $0.10 + 200 x $2.50 per MTok = $0.0013 a reply
ONE_REPLY = 0.0013


def git(root, *args):
    subprocess.run(["git", "-C", root] + list(args), check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                            GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com"))


class V2Base(Base):
    def setUp(self):
        super().setUp()
        git(self.root, "init", "-q")
        os.environ.pop("AI_AGENT", None)

    def transcript(self, rows, name="main.jsonl"):
        path = os.path.join(self.tmp, name)
        with open(path, "a") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        return path

    def kinds(self, kind):
        return [e for e in self.events() if e["kind"] == kind]

    def summary(self):
        now = _now_utc()
        return stats.summarize(now - datetime.timedelta(days=2), now + datetime.timedelta(minutes=1))

    def write_errors(self, rows):
        with open(errors.log_path(), "a") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")


# ------------------------------------------------------------------------------- 1 crash drop

class CrashDropTests(V2Base):
    def test_error_class_with_a_leading_underscore_is_valid(self):
        self.assertEqual(stats.v_error("_PatternTimeout"), "_PatternTimeout")
        self.assertEqual(stats.v_error("KeyError"), "KeyError")
        for bad in ("__Dunder", "_lower", "_", "Bad Name", "_Pattern1"):
            self.assertIsNone(stats.v_error(bad), bad)

    def test_crash_lines_keep_the_underscore_crashes(self):
        self.write_errors([crash_fixture(ts(_now_utc()))])
        mod = load_report_module("rep_crashdrop")
        lines = mod.crash_lines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0][1]["error"], "_PatternTimeout")

    def test_hook_crash_event_is_recorded_for_an_underscore_class(self):
        try:
            raise _PatternTimeout()
        except _PatternTimeout as exc:
            errors.record("guard-bash:hardStops-timeout", exc)
        crashes = self.kinds("hook_crash")
        self.assertEqual([(c["component"], c["error"]) for c in crashes],
                         [("guard-bash:hardStops-timeout", "_PatternTimeout")])
        self.assertEqual(self.summary()["metrics"]["hook_crashes"]["total"], 1)


# ---------------------------------------------------------------------------- 2 crash context

class CrashContextTests(V2Base):
    def test_rule_decision_cc_version_and_duration_are_kept(self):
        os.environ["AI_AGENT"] = "claude-code_2-1-340_agent"
        try:
            raise _PatternTimeout()
        except _PatternTimeout as exc:
            errors.record("guard-bash:hardStops-timeout", exc, rule="hs-deploy", decision="ask")
        line = errors.recent()[-1]
        self.assertEqual(line["rule"], "hs-deploy")
        self.assertEqual(line["decision"], "ask")
        self.assertEqual(line["cc_version"], "2.1.340")
        self.assertIsInstance(line["duration_ms"], int)
        clean = errors.clean_crash(dict(line, decision="maybe", cc_version="2.1.x",
                                        duration_ms=-1, exit_code="1"))
        for key in ("decision", "cc_version", "duration_ms", "exit_code"):
            self.assertNotIn(key, clean)

    def test_guarded_records_the_decision_it_takes(self):
        def boom():
            raise KeyError("x")
        for fail, want in (("open", "allow"), ("closed", "ask"), (lambda: None, "block")):
            with self.assertRaises(SystemExit), \
                    mock.patch("sys.stdout", new_callable=lambda: open(os.devnull, "w")):
                errors.guarded("guard-files", boom, fail=fail)
            self.assertEqual(errors.recent()[-1]["decision"], want)

    def test_problem_body_shows_rule_decision_cc_version_and_duration(self):
        os.environ["AI_AGENT"] = "claude-code_2-1-340_agent"
        try:
            raise _PatternTimeout()
        except _PatternTimeout as exc:
            errors.record("guard-bash:hardStops-timeout", exc, rule="hs-deploy", decision="ask")
        mod = load_report_module("rep_body")
        now = _now_utc() + datetime.timedelta(seconds=2)
        probs = mod.collect_problems(now - datetime.timedelta(days=1), now)
        self.assertEqual(len(probs), 1)
        body = mod.problem_body(probs[0], "0.3.2")
        for part in ("- rule: `hs-deploy`", "- decision: `ask`", "- Claude Code: `2.1.340`",
                     "- hook duration: "):
            self.assertIn(part, body)
        r = self.tool("harness-report", "problems", "--dry-run")     # shows the body, posts nothing
        self.assertEqual(r.returncode, 0, r.stderr)
        for part in ("- rule: `hs-deploy`", "- decision: `ask`", "- Claude Code: `2.1.340`"):
            self.assertIn(part, r.stdout)
        self.assertEqual(self.posts(), [])

    def test_hand_written_issue_gets_an_environment_block(self):
        os.environ["AI_AGENT"] = "claude-code_2-1-340_agent"
        self.write_errors([crash_fixture(ts(_now_utc()))])
        body = os.path.join(self.tmp, "what.md")
        with open(body, "w") as fh:
            fh.write("the banner says nothing\n")
        r = self.tool("harness-report", "issue", "--title", "banner is empty", "--body-file", body)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("## Environment", r.stdout)
        for part in ("- plugin: %s" % stats.plugin_version(), "- python: ", "- OS: ",
                     "- Claude Code: 2.1.340", "- recent crashes: `"):
            self.assertIn(part, r.stdout)


# ------------------------------------------------------------------------- 3 timings and cost

class TimingTests(V2Base):
    def test_guarded_hooks_record_their_time_and_summary_has_p50_p95(self):
        errors.guarded("guard-files", lambda: None)          # a clean run returns
        for ms in [5] * 18 + [400, 2500]:
            stats.record_timing("guard-bash", ms)
        stats.record_timing("not-a-hook", 5)
        t = self.summary()["metrics"]["hook_timings"]["by_hook"]
        self.assertEqual(set(t), {"guard-files", "guard-bash"})
        self.assertEqual(t["guard-files"]["count"], 1)
        self.assertEqual(t["guard-bash"]["count"], 20)
        self.assertLessEqual(t["guard-bash"]["p50_ms"], 10)
        self.assertGreaterEqual(t["guard-bash"]["p95_ms"], 400)
        self.assertEqual(t["guard-bash"]["over_ms"], 1)


class StopCostTests(V2Base):
    def stop(self, path, session="sess-1"):
        stats.observe_stop({"session_id": session, "transcript_path": path,
                            "hook_event_name": "Stop", "cwd": self.root}, root=self.root)

    def test_main_session_cost_is_recorded_at_stop_once_per_new_part(self):
        path = self.transcript(main_rows())
        self.stop(path)
        costs = self.kinds("session_cost")
        self.assertEqual(len(costs), 1)
        self.assertEqual(costs[0]["basis"], "main")
        self.assertAlmostEqual(costs[0]["usd"], 2 * ONE_REPLY)    # sidechain left out
        self.stop(path)                                              # nothing new: no new line
        self.assertEqual(len(self.kinds("session_cost")), 1)
        self.transcript([{"type": "assistant", "timestamp": "2026-12-06T10:02:00.000Z",
                          "message": {"id": "m3", "model": "claude-sonnet-5-5",
                                      "usage": usage(10 ** 5)}}], name="main.jsonl")
        self.stop(path)
        costs = self.kinds("session_cost")
        self.assertEqual(len(costs), 2)
        self.assertAlmostEqual(costs[1]["usd"], 2 * ONE_REPLY + 0.2011, places=4)
        self.assertNotIn("secret", self.raw_log())

    def test_headline_cost_is_role_plus_session(self):
        self.stop(self.transcript(main_rows()))
        stats.record("agent_run", root=self.root, agent_type="harness:worker", usd=1.5)
        h = self.summary()["metrics"]["headline_cost"]
        self.assertAlmostEqual(h["session_usd"], 2 * ONE_REPLY)
        self.assertAlmostEqual(h["role_usd"], 1.5)
        self.assertAlmostEqual(h["total_usd"], 1.5 + 2 * ONE_REPLY)

    def test_hook_timeouts_and_exits_are_recorded_without_text(self):
        self.stop(self.transcript(main_rows()))
        faults = sorted((e["hook"], e["fault"]) for e in self.kinds("hook_fault"))
        self.assertEqual(faults, [("completion-gate", "exit"), ("guard-bash", "timeout")])
        lines = errors.recent()
        self.assertEqual(sorted((l["component"], l["error"]) for l in lines),
                         [("completion-gate", "HookExit"), ("guard-bash", "HookTimeout")])
        by = {l["component"]: l for l in lines}
        self.assertEqual(by["guard-bash"]["timeout_ms"], 15000)
        self.assertEqual(by["completion-gate"]["exit_code"], 1)
        self.assertEqual(by["guard-bash"]["cc_version"], "2.1.340")
        flat = json.dumps(lines) + self.raw_log()
        for private in ("stderr", "mine.sh", "CLAUDE_PLUGIN_ROOT", "secret"):
            self.assertNotIn(private, flat)
        self.assertEqual(self.summary()["metrics"]["hook_faults"]["by_hook"],
                         {"completion-gate exit": 1, "guard-bash timeout": 1})

    def test_cc_version_seen_in_a_transcript_is_used_for_later_crashes(self):
        self.stop(self.transcript(main_rows()))
        self.assertEqual(errors.cc_version(), "2.1.340")

    def test_ticket_cost_is_recorded_at_stop_for_the_marked_ticket(self):
        active = os.path.join(self.root, "docs", "work", "active")
        os.makedirs(active)
        with open(os.path.join(active, "T-1.md"), "w") as fh:
            fh.write("---\nid: T-1\nstatus: active\nmode: standard\n---\n# T-1\n")
        self.assertTrue(stats.note_session_ticket(self.root, "T-1", "sess-1"))
        self.stop(self.transcript(main_rows()))
        tc = self.kinds("ticket_cost")
        self.assertEqual(len(tc), 1)
        self.assertEqual(tc[0]["mode"], "standard")
        self.assertAlmostEqual(tc[0]["usd_delta"], 2 * ONE_REPLY)
        self.assertNotIn("T-1", self.raw_log())

    def test_the_status_line_no_longer_writes_cost(self):
        self.assertFalse(hasattr(stats, "record_session_cost"))    # retired in 0.3.1
        stats.track_ticket_cost("sess-2", 3.0, "T-1", "lean", root=self.root)
        self.assertEqual(self.kinds("session_cost") + self.kinds("ticket_cost"), [])


# ------------------------------------------------------------------------------ 4 project name

class ProjectNameTests(V2Base):
    def test_repo_folder_worktrees_fold_in_and_no_repo_is_other(self):
        self.assertEqual(stats.project_name(self.root), "my-proj")
        sub = os.path.join(self.root, "pkg")
        os.makedirs(sub)
        self.assertEqual(stats.project_name(sub), "my-proj")
        with open(os.path.join(self.root, "a.txt"), "w") as fh:
            fh.write("a\n")
        git(self.root, "add", "a.txt")
        git(self.root, "commit", "-q", "-m", "a")
        wt = os.path.join(self.tmp, "my-proj-wt", "feature-x")
        git(self.root, "worktree", "add", "-q", wt, "-b", "feature-x")
        self.assertEqual(stats.project_name(wt), "my-proj")
        loose = os.path.join(self.tmp, "loose")
        os.makedirs(os.path.join(loose, ".claude"))
        self.assertEqual(stats.project_name(loose), "other")
        write_profile(loose, {"project": "named"})
        stats._REPO_NAMES.clear()
        self.assertEqual(stats.project_name(loose), "named")


# --------------------------------------------------------------------------------- 5 outdated

class OutdatedTests(V2Base):
    def marketplace(self, version):
        plugins = os.path.join(self.tmp, "plugins")
        mf = os.path.join(plugins, "marketplaces", "some-market", "plugins", "harness",
                          ".claude-plugin")
        os.makedirs(mf, exist_ok=True)
        with open(os.path.join(mf, "plugin.json"), "w") as fh:
            json.dump({"name": "harness", "version": version}, fh)
        os.environ["CLAUDE_CODE_PLUGIN_CACHE_DIR"] = plugins

    def test_outdated_is_measured_against_the_newest_release(self):
        self.marketplace("99.0.0")
        self.assertEqual(stats.newest_release(), "99.0.0")
        stats.record("session_start", root=self.root, version=stats.plugin_version(),
                     outdated=False)
        ev = self.kinds("session_start")[-1]
        self.assertEqual(ev["latest"], "99.0.0")
        o = self.summary()["metrics"]["outdated_version"]
        self.assertEqual((o["sessions"], o["outdated_sessions"]), (1, 1))
        self.assertEqual(o["latest"], "99.0.0")

    def test_same_version_is_not_outdated_and_old_flag_is_ignored(self):
        self.marketplace(stats.plugin_version())
        stats.record("session_start", root=self.root, version=stats.plugin_version(),
                     outdated=True)
        self.write_events([{"at": ts(_now_utc()), "kind": "session_start", "project": "x",
                            "version": "0.1.0", "outdated": True}])   # before 0.3.2: no latest
        o = self.summary()["metrics"]["outdated_version"]
        self.assertEqual((o["sessions"], o["outdated_sessions"], o["unknown_sessions"]), (2, 0, 1))


# -------------------------------------------------------------------- 6 unknown agent / 7 escal.

class AgentRunTests(V2Base):
    def hook(self, payload):
        env = dict(os.environ)
        return subprocess.run([sys.executable, os.path.join(HOOKS, "subagent-stop.py")],
                              input=json.dumps(payload), capture_output=True, text=True,
                              env=env, cwd=self.root, timeout=60)

    def test_a_stop_with_no_agent_type_and_no_transcript_records_nothing(self):
        r = self.hook({"hook_event_name": "SubagentStop", "session_id": "s", "cwd": self.root})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.kinds("agent_run"), [])

    def test_agent_type_falls_back_to_the_meta_file(self):
        sub = os.path.join(self.tmp, "subagents")
        os.makedirs(sub)
        path = self.transcript([{"type": "assistant", "timestamp": "2026-12-06T10:00:05.000Z",
                                 "message": {"id": "a1", "model": "claude-sonnet-5-5",
                                             "usage": usage()}}],
                               name=os.path.join("subagents", "agent-abc.jsonl"))
        with open(os.path.join(sub, "agent-abc.meta.json"), "w") as fh:
            json.dump({"agentType": "harness:scout", "description": "private words"}, fh)
        self.hook({"hook_event_name": "SubagentStop", "session_id": "s", "cwd": self.root,
                   "agent_transcript_path": path})
        runs = self.kinds("agent_run")
        self.assertEqual([r["agent_type"] for r in runs], ["harness:scout"])
        self.assertNotIn("private", self.raw_log())

    def test_hook_timeouts_inside_a_subagent_are_recorded(self):
        path = self.transcript([r for r in main_rows() if r["type"] == "attachment"] +
                               [{"type": "assistant", "timestamp": "2026-12-06T10:00:05.000Z",
                                 "message": {"id": "a1", "model": "claude-sonnet-5-5",
                                             "usage": usage()}}], name="agent-x.jsonl")
        self.hook({"hook_event_name": "SubagentStop", "session_id": "s", "cwd": self.root,
                   "agent_type": "harness:worker", "agent_transcript_path": path})
        self.assertEqual(sorted((e["hook"], e["fault"]) for e in self.kinds("hook_fault")),
                         [("completion-gate", "exit"), ("guard-bash", "timeout")])
        self.assertNotIn("CLAUDE_PLUGIN_ROOT", json.dumps(errors.recent()))

    def test_old_unknown_runs_are_not_counted_and_are_listed_as_a_gap(self):
        now = ts(_now_utc())
        self.write_events([{"at": now, "kind": "agent_run", "project": "x",
                            "agent_type": "unknown"}] * 3 +
                          [{"at": now, "kind": "agent_run", "project": "x",
                            "agent_type": "general-purpose", "seconds": 4}])
        s = self.summary()
        self.assertEqual(s["metrics"]["agents_per_ticket"]["agents"], 1)
        self.assertEqual(s["metrics"]["data_gaps"]["unknown_agent_runs"], 3)

    def test_escalate_agent_runs_count_as_escalations(self):
        stats.record("agent_run", root=self.root, agent_type="harness:escalate", seconds=30)
        stats.record("agent_run", root=self.root, agent_type="escalate", seconds=30)
        r = self.summary()["metrics"]["retries_escalations"]
        self.assertEqual((r["escalate"], r["escalate_runs"]), (2, 2))


# ------------------------------------------------------------------------------- consent text

class ConsentTextTests(V2Base):
    def test_consent_text_names_the_new_fields_and_its_version_moved(self):
        mod = load_report_module("rep_consent")
        self.assertEqual(mod.CONSENT_TEXT_VERSION, 4)
        for part in ("per-hook timings", "timeouts", "Claude Code version", "decision"):
            self.assertIn(part, mod.SENT)


# --------------------------------------------------------------------------------- dashboard v2

@unittest.skipUnless(HAVE_ADMIN, TEAM_ONLY)
class DashboardV2Tests(V2Base):
    def report(self, i, author, day, project, version="0.3.2", **metrics):
        m = {"cost_per_ticket_by_mode": {"total_usd": 2.0},
             "headline_cost": {"session_usd": 2.0, "role_usd": 3.0, "total_usd": 5.0},
             "role_cost": {"usd": 3.0, "by_type": {"harness:worker": {"runs": 2, "usd": 3.0,
                                                                     "priced_runs": 2}}},
             "hard_stops": {"total": 5, "by_rule": [
                 {"hook": "guard-bash", "rule": "merge-main", "decision": "ask", "count": 2},
                 {"hook": "completion-gate", "rule": "done-claim", "decision": "block",
                  "count": 3}]},
             "outdated_version": {"sessions": 4, "outdated_sessions": 0,
                                  "versions": {version: 4}, "cc_versions": {"2.1.340": 4},
                                  "latest": "0.3.2"},
             "hook_timings": {"by_hook": {"guard-bash": {"count": 40, "p50_ms": 50,
                                                         "p95_ms": 200}}},
             "hook_crashes": {"total": 1, "by_error": {"guard-bash:hardStops-timeout _PatternTimeout": 1}}}
        m.update(metrics)
        return {"id": str(i), "author": author, "week": "2026-W49",
                "created_at": day + "T01:00:00Z",
                "data": {"v": 1, "since": day + "T00:00:00Z", "until": day + "T23:00:00Z",
                         "plugin_version": version, "metrics": m,
                         "projects": {project: {"events": 9, "tickets_done": 1, "usd": 2.0}}}}

    def build(self, rows):
        dec = os.path.join(self.admin, "decrypted")
        os.makedirs(dec, exist_ok=True)
        for r in rows:
            with open(os.path.join(dec, r["id"] + ".json"), "w") as fh:
                json.dump(r, fh)
        out = os.path.join(self.tmp, "out", "index.html")
        r = self.tool("harness-stats-admin", "dashboard", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as fh:
            return fh.read()

    def test_v2_panels_script_and_csp(self):
        page = self.build([self.report(1, "alice", "2026-12-01", "alpha", version="0.3.0"),
                           self.report(2, "alice", "2026-12-08", "alpha"),
                           self.report(3, "bob", "2026-12-02", "beta", version="0.3.1"),
                           self.report(4, "<script>x</script>", "2026-12-08", "beta")])
        self.assertEqual(page.count("<script"), 1)
        self.assertNotRegex(page, r"<script[^>]*\bsrc=")
        self.assertIn('http-equiv="Content-Security-Policy"', page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("<script>x", page)
        self.assertNotIn("http:", page.lower())
        self.assertNotIn("https:", page.lower())
        self.assertIn("Total cost (role + session)", page)
        self.assertIn("$20.00", page)                       # 4 reports x (3 role + 2 session)
        self.assertIn("Data gaps", page)
        self.assertIn("before 0.3.1", page)
        self.assertIn("Versions per person", page)
        self.assertIn("2.1.340", page)
        self.assertIn("Report age", page)
        self.assertIn("Hard stops per session", page)
        self.assertIn("Completion-gate blocks", page)
        self.assertIn("Hook timings", page)
        self.assertIn('data-person="alice"', page)
        self.assertIn('data-project="alpha"', page)
        self.assertIn('data-day="2026-12-08"', page)
        self.assertIn('class="sortable"', page)
        self.assertIn('id="f-person"', page)
        self.assertIn("private: per-person data, do not share", page)

    def test_completion_gate_blocks_are_not_hard_stops(self):
        page = self.build([self.report(1, "alice", "2026-12-08", "alpha")])
        m = re.search(r'Hard stops</div><div class="value">([^<]+)<', page)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "2")

    def test_sanitize_keeps_the_new_fields(self):
        data = self.report(1, "alice", "2026-12-08", "alpha")["data"]
        data["metrics"]["data_gaps"] = {"unknown_agent_runs": 3}
        data["metrics"]["hook_faults"] = {"by_hook": {"guard-bash timeout": 2, "evil x": 1}}
        data["metrics"]["retries_escalations"] = {"retry": 0, "escalate": 2, "escalate_runs": 2}
        clean = stats.sanitize_report(data)["metrics"]
        self.assertEqual(clean["headline_cost"]["total_usd"], 5.0)
        self.assertEqual(clean["hook_timings"]["by_hook"]["guard-bash"]["p95_ms"], 200)
        self.assertEqual(clean["outdated_version"]["cc_versions"], {"2.1.340": 4})
        self.assertEqual(clean["outdated_version"]["latest"], "0.3.2")
        self.assertEqual(clean["data_gaps"], {"unknown_agent_runs": 3})
        self.assertEqual(clean["hook_faults"]["by_hook"], {"guard-bash timeout": 2})
        self.assertEqual(clean["retries_escalations"]["escalate_runs"], 2)


if __name__ == "__main__":
    unittest.main()
