---
id: L-check-not-run-is-unknown
title: A check that did not run is unknown, never a negative
source: internal harness lessons (two production projects)
---

**What happened.** A batch of verifier agents all failed on a session limit and the harness defaulted each to "refuted", reporting "46 refuted / 0 confirmed".

**Do instead.** An errored, timed-out or never-started check is reported as not run (UNKNOWN / NOT AVAILABLE). It is never a pass and never a refutation. Count what ran against what was expected.
