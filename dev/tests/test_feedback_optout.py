"""#84 point 3: a separate opt-out for the automatic posting of queued feedback and lessons.

The switch `auto_post_feedback` (default on, so nothing changes without it) set to "off" keeps the
daily run (`harness-report auto`) from posting the feedback queue; the stats report and crash
issues are not affected, and queued items stay in the queue (`feedback --list`, `--drop`).

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_feedback_optout.py' -v
"""

import json
import os
import unittest

import test_stats as ts


class AutoPostFeedbackSwitchTests(ts.Base):
    def queue_one(self):
        path = os.path.join(self.tmp, "fb.md")
        with open(path, "w") as fh:
            fh.write("The deliver reference does not say where the PR body file goes.\n")
        return self.tool("harness-report", "feedback", "--kind", "docs", "--title",
                         "Deliver reference: PR body file location", "--body-file", path, "--yes")

    def switch_off(self):
        with open(os.path.join(self.root, ".claude", "switches.json"), "w") as fh:
            json.dump({"auto_post_feedback": "off"}, fh)

    def queued(self):
        d = os.path.join(self.data, "stats", "feedback-outbox")
        return [n for n in os.listdir(d) if n.endswith(".json")] if os.path.isdir(d) else []

    @unittest.skipUnless(ts.HAVE_OPENSSL, "openssl not available")
    def test_off_keeps_the_daily_run_from_posting_the_queue(self):
        self.consent()
        self.assertEqual(self.queue_one().returncode, 0)
        mod = ts.load_report_module("harness_report_optout")
        self.assertIn("feedback", mod.due_jobs())           # default: on, unchanged
        self.switch_off()
        self.assertNotIn("feedback", mod.due_jobs())
        r = self.tool("harness-report", "auto", "--run")
        self.assertEqual(r.returncode, 0, r.stderr)
        feedback = [c for c in self.gh_calls() if c[:2] == ["issue", "create"]
                    or (c[:2] == ["issue", "comment"] and c[2] != "7")]   # 7: the pinned report issue
        self.assertEqual(feedback, [])
        self.assertEqual(len(self.queued()), 1)               # kept, not dropped

    def test_queueing_says_automatic_posting_is_off(self):
        self.switch_off()
        r = self.queue_one()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("auto_post_feedback", r.stdout)
        self.assertNotIn("posts at the next daily run", r.stdout)


if __name__ == "__main__":
    unittest.main()
