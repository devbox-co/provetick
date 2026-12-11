---
id: L-pin-the-timezone-in-golden-tests-that-render-dates
title: Pin the timezone in golden tests that render dates
source: shared harness lesson (feedback from a project session)
---

**What happened.** Golden (snapshot) files were recorded on a machine in a non-UTC zone, and the template rendered a timestamp in the machine's local zone. The tests failed in CI (UTC). Setting `TZ=UTC` in the CI command fixed CI, but the tests still failed for anyone who ran them bare on a non-UTC machine.

**Do instead.** Set the timezone inside the test file itself, before the first render (for example `TZ=UTC` in the test setup), not only in the run command. Before trusting new goldens, run the test under two zones: UTC and one far from it.
