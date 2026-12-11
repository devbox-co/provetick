---
id: L-test-library-behaviour-not-config-text
title: Test a library's real behaviour, not its configuration text
source: internal harness lessons (two production projects)
---

**What happened.** A regex test over source text passed while the auth library ignored the setting on one code path.

**Do instead.** Verify a setting by running the real library through the path in question; a text match proves only that the text exists.
