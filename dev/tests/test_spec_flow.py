"""A spec's children reach `done`, so the frontier advances (0.4.0 review fix B1).

`/harness:implement` on a spec claims the frontier tickets, merges each worker's change and then
must close the child itself: only `done` satisfies `depend` and `ready`, and done-check needs the
child's own verify record and review on the current code. These tests pin that contract twice:

- the skill text: step 5 of "A spec" names the child-closing commands in order, step 6 the frontier
  query and step 7 the spec's integration verify and review, recorded on the spec;
- the same commands, run in that order on a spec with two children (T-3 depends on T-2): T-3 becomes
  ready only after T-2 is done, and the spec's done-check passes only after both are done.

`verify` runs as the real bin/verify (record-verify accepts only its run id); ticket-state runs in
this process like test_verify does.

Run:  cd plugins/harness && python3 -m unittest discover -s ../../dev/tests -p 'test_spec_flow.py'
"""

import json
import os
import re
import unittest

from test_verify import RepoCase, git

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.normpath(os.path.join(HERE, "..", "..", "plugins", "harness"))
IMPLEMENT = os.path.join(PLUGIN, "skills", "implement", "SKILL.md")

# The commands as the skill writes them, in the order the lead runs them.
CHILD_CLOSE = ["verify --ticket <child>",
               "ticket-state review <child>",
               "ticket-state check-ac <child> AC<k> --evidence <ref>",
               "ticket-state done-check <child>",
               "ticket-state set <child> status=done"]
FRONTIER = ["ticket-state ready --parent <spec-id>"]
SPEC_CLOSE = ["verify --ticket <spec-id>",
              "ticket-state review <spec-id>",
              "ticket-state done-check <spec-id>"]


def spec_steps():
    """{step number: text} of the numbered steps under `## A spec` in implement/SKILL.md."""
    with open(IMPLEMENT, encoding="utf-8") as fh:
        text = fh.read()
    sec = text[text.index("## A spec"):]
    parts = re.split(r"(?m)^(\d+)\. ", sec)
    return {int(parts[i]): parts[i + 1] for i in range(1, len(parts) - 1, 2)}


class ImplementSpecContract(unittest.TestCase):
    """Red before the fix: step 5 only checked the criteria and released the claim, so no child
    ever reached done and the frontier stalled after the first wave."""

    def assert_in_order(self, text, commands):
        at = -1
        for cmd in commands:
            i = text.find("`%s" % cmd, at + 1)
            self.assertGreater(i, at, "missing or out of order: `%s`" % cmd)
            at = i

    def test_step_5_closes_each_child(self):
        step = spec_steps()[5]
        self.assert_in_order(step, CHILD_CLOSE)
        self.assertIn("Skill tool with \"harness:review\"", step)   # how a child's review is met
        self.assertIn("never reviews its own", step)

    def test_step_6_advances_the_frontier_and_step_7_records_on_the_spec(self):
        steps = spec_steps()
        self.assert_in_order(steps[6], FRONTIER)
        self.assert_in_order(steps[7], SPEC_CLOSE)
        self.assertIn("on the spec", steps[7])


class SpecFlow(RepoCase):
    """The documented sequence on a real repo: spec T-1, children T-2 and T-3, T-3 depends on T-2."""

    def setUp(self):
        super().setUp()
        prof = json.loads(open(os.path.join(self.root, ".claude/harness-profile.json")).read())
        self.assertEqual(prof["reviewRequiredFrom"], "")   # reviews required on every ticket
        git(self.root, "checkout", "-q", "-b", "spec/T-1")  # step 3: the integration branch

    def ok(self, *args):
        rc, out, err = self.ts(*args)
        self.assertEqual(rc, 0, "%s -> %s %s" % (args, out, err))
        return out

    def ready(self):
        return [r["id"] for r in json.loads(self.ok("ready", "--json", "--parent", "T-1"))]

    def run_step(self, template, tid):
        """One documented command, filled in the way the skill says."""
        if template.startswith("verify --ticket"):
            rc, out, err = self.verify("--ticket", tid)
            self.assertEqual(rc, 0, out + err)
        elif template.startswith("ticket-state review"):
            # harness:review's step 6, for each reviewer the ticket's mode needs (lean: code-reviewer)
            self.ok("review", tid, "--reviewer", "code-reviewer", "--round", "1", "--verdict", "no-blocking",
                    "--findings", "none")
        elif template.startswith("ticket-state check-ac"):
            for n in re.findall(r"(?m)^- \[ \] AC(\d+):", self.ok("show", tid)):
                self.ok("check-ac", tid, "AC" + n, "--evidence", "verify --ticket %s PASSED" % tid)
        elif template.startswith("ticket-state done-check"):
            self.ok("done-check", tid)
        elif template.startswith("ticket-state set"):
            self.ok("set", tid, "status=done")
        else:
            self.fail("no runner for %r" % template)

    def worker_change(self, rel, text, tid):
        """A worker's change, committed and merged by the lead (here: committed on the branch)."""
        self.write(rel, text)
        git(self.root, "add", rel)
        git(self.root, "commit", "-q", "-m", "%s: %s" % (tid, rel))

    def test_children_close_the_frontier_advances_and_the_spec_closes(self):
        self.ok("create", "T-1", "--title", "Spec", "--kind", "spec")
        self.ok("create", "T-2", "--title", "First slice", "--kind", "task", "--parent", "T-1",
                "--ac", "the first slice works", "--scope", "src/one.ts")
        self.ok("create", "T-3", "--title", "Second slice", "--kind", "task", "--parent", "T-1",
                "--ac", "the second slice works", "--scope", "src/two.ts")
        self.ok("depend", "T-3", "--on", "T-2")
        self.assertEqual(self.ready(), ["T-2"])

        self.ok("claim", "T-2")                                        # step 4
        self.worker_change("src/one.ts", "export const one = 1;\n", "T-2")
        for template in CHILD_CLOSE:                                   # step 5
            self.run_step(template.replace("<child>", "T-2"), "T-2")
        self.assertEqual(self.ts("show", "T-2", "--field", "status")[1], "done")
        self.assertEqual(self.ready(), ["T-3"])                        # step 6: the frontier moved
        rc, out, _ = self.ts("done-check", "T-1")
        self.assertEqual(rc, 1)
        self.assertIn("child T-3 is active", out)

        self.ok("claim", "T-3")
        self.worker_change("src/two.ts", "export const two = 2;\n", "T-3")
        for template in CHILD_CLOSE:
            self.run_step(template.replace("<child>", "T-3"), "T-3")
        self.assertEqual(self.ready(), [])

        for template in SPEC_CLOSE:                                    # step 7, records on the spec
            self.run_step(template.replace("<spec-id>", "T-1"), "T-1")
        spec = self.ok("show", "T-1")
        self.assertIn("code-review round 1 by code-reviewer", spec)
        self.ok("set", "T-1", "status=done")


if __name__ == "__main__":
    unittest.main()


class WayfinderDecisionNodeTests(unittest.TestCase):
    """A wayfinder decision ticket must close on its answer: a no-scope map node, never a task."""

    def test_decision_tickets_are_no_scope_map_nodes(self):
        with open(os.path.join(PLUGIN, "skills", "wayfinder", "SKILL.md"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn("`--kind map --parent <map-id>`, never `--scope`", text)
        self.assertNotIn("`--kind task --parent <map-id>`", text)
