---
id: L-suspect-the-checker
title: When everything fails at once, suspect the checker
source: internal harness lessons (two production projects)
---

**What happened.** A list check printed `PASS: false` for every list because it compared against an undefined field; raw numbers were right. Separately, a stale repro suite failed on mock errors and made a fix look proven.

**Do instead.** Include the raw numbers behind every verdict. A failing repro counts only if it fails on the assertion describing the bug: read the failure message, a TypeError or 500 from the harness proves nothing. Update mocks before trusting an inverted repro.
