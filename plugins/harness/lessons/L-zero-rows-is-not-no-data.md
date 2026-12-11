---
id: L-zero-rows-is-not-no-data
title: Zero rows can mean blocked, not empty
source: internal harness lessons (two production projects)
---

**What happened.** A query returned zero rows and was reported as "no data" when permissions filtered everything.

**Do instead.** Distinguish empty from filtered: check the caller's role and run a count the caller is allowed to see before reporting absence.
